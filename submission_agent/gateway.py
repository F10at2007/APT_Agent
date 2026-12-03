"""Contest model pricing, deadline allocation and bounded gateway retries."""
import asyncio
from collections import deque
from dataclasses import dataclass, field, replace
from email.utils import parsedate_to_datetime
import json
import math
import os
import random
import threading
import time

import httpx


@dataclass(frozen=True)
class Model:
    name: str
    input_rate: float
    output_rate: float
    effort: str
    supported_efforts: tuple[str, ...]

    def cost(self, prompt, completion):
        return (prompt * self.input_rate + completion * self.output_rate) / 1_000_000


ALL_EFFORTS = ("none", "low", "medium", "high", "max")
MODELS = (
    Model("deepseek-v4.1-flash", 2, 8, "low", ALL_EFFORTS),
    Model("glm-5.3-flash", 0.8, 2.8, "low", ALL_EFFORTS[1:]),
    Model("hy4-flash", 0.5, 2, "low", ALL_EFFORTS),
    Model("hy4", 6, 18, "low", ALL_EFFORTS),
    Model("glm-5.3", 8, 28, "low", ALL_EFFORTS[1:]),
)
STRONG_ROUTE = (
    ("glm-5.3", "low"), ("hy4", "low"), ("deepseek-v4.1-flash", "low"),
    ("glm-5.3-flash", "low"), ("hy4-flash", "low"),
)
OUTPUT_TOKENS = 8192
TRIAGE_OUTPUT_TOKENS = 8192
VERIFIER_OUTPUT_TOKENS = 8192
RESERVE_OUTPUT_TOKENS = 4096
ATTEMPTS_PER_MODEL = 4
MAX_REQUEST_SECONDS = 60
STRONG_REQUEST_SECONDS = 90
VERIFIER_SECONDS = 90
VERIFIER_PROMPT_TOKENS = 10000
TRANSIENT = {408, 429}
RETRY_DELAYS = (2, 5, 10)


def retry_delay(headers, attempt, jitter):
    value = headers.get("Retry-After")
    if value:
        try:
            seconds = float(value)
        except ValueError:
            try:
                seconds = parsedate_to_datetime(value).timestamp() - time.time()
            except (ValueError, TypeError, OverflowError):
                seconds = None
        if seconds is not None and math.isfinite(seconds):
            return min(15, max(0, seconds))
    return RETRY_DELAYS[attempt] * jitter(.7, 1.3)


def parse_models(raw):
    try:
        names = json.loads(raw)
    except json.JSONDecodeError:
        names = raw.strip()
    if isinstance(names, str):
        names = [names]
    if not isinstance(names, list):
        return []
    matched = [model for model in MODELS if model.name in names]
    if matched:
        return matched
    if os.environ.get("ALLOW_CUSTOM_MODEL", "").strip().lower() in {"1", "true", "yes"}:
        custom = []
        efforts = ALL_EFFORTS if os.environ.get("AGENT_CUSTOM_MODEL_NONTHINKING") == "1" else ALL_EFFORTS[1:]
        for item in dict.fromkeys(item for item in names if isinstance(item, str)):
            if isinstance(item, str) and item.strip():
                custom.append(Model(item.strip(), 2.0, 8.0, "low", efforts))
        return custom
    return []


def env_float(name, default, ceiling=None):
    try:
        value = float(os.environ.get(name, default))
    except ValueError:
        return default
    if not math.isfinite(value) or value < 0:
        return default
    return min(value, ceiling) if ceiling else value


@dataclass
class Counters:
    prompt: int = 0
    completion: int = 0
    estimated_prompt: int = 0
    estimated_completion: int = 0
    failed_requests: int = 0
    timeouts: int = 0
    truncated: int = 0
    calls: int = 0
    injected_429: int = 0


@dataclass
class BudgetPool:
    cap: float = 3.0
    seconds: float = 3300
    clock: object = time.monotonic
    spent: float = 0.0
    scene_count: int = 1
    in_flight: float = field(default=0.0, init=False)
    started_scenes: int = field(default=0, init=False)
    deadline: float = field(init=False)
    lock: threading.RLock = field(default_factory=threading.RLock, init=False, repr=False)

    def __post_init__(self):
        self.deadline = self.clock() + self.seconds

    def allocate(self, remaining, concurrency=1):
        with self.lock:
            self.started_scenes += 1
            now = self.clock()
            avail_time = max(0, self.deadline - now)
            share = min(360, avail_time * min(1, max(1, concurrency) / max(1, remaining)))
            avail_cap = max(0, self.cap - self.spent)
            scene_cap = min(avail_cap, avail_cap / max(1, remaining) * 1.5)
            return SceneBudget(
                self, scene_cap,
                now + share, now + max(0, share - min(8, share * .10)),
                remaining_scenes=remaining,
            )


@dataclass
class SceneBudget:
    pool: BudgetPool
    cap: float
    deadline: float
    model_deadline: float
    spent: float = 0
    counters: Counters = field(default_factory=Counters)
    stages: dict[str, Counters] = field(default_factory=dict)
    model_usage: dict[tuple[str, str], Counters] = field(default_factory=dict)
    stage_seconds: dict[str, float] = field(default_factory=dict)
    stage_errors: dict[str, int] = field(default_factory=dict)
    verifier_reserve: float = 0
    verifier_seconds: float = VERIFIER_SECONDS
    remaining_scenes: int = 1
    _in_flight: float = field(default=0.0, init=False, repr=False)
    _lock: threading.RLock = field(default_factory=threading.RLock, init=False, repr=False)
    _local: threading.local = field(default_factory=threading.local, init=False, repr=False)

    @property
    def request_deadline(self):
        return getattr(self._local, "request_deadline", None)

    @request_deadline.setter
    def request_deadline(self, value):
        self._local.request_deadline = value

    def remaining_time(self, model=False, protect=False):
        end = self.model_deadline if model else self.deadline
        if protect:
            end = min(end, self.model_deadline - self.verifier_seconds)
        if model and self.request_deadline is not None:
            end = min(end, self.request_deadline)
        return max(0, end - self.pool.clock())

    def check(self):
        if not self.remaining_time():
            raise TimeoutError("Scenario time budget expired")

    def admits(self, cost, protect=False):
        with self.pool.lock, self._lock:
            available = min(self.cap - self.spent - self._in_flight,
                            self.pool.cap - self.pool.spent - self.pool.in_flight)
            return (cost + (self.verifier_reserve if protect else 0) <= available
                    and self.remaining_time(True, protect) > 1)

    def begin_request(self, reserve, protect, stats):
        with self.pool.lock, self._lock:
            if not self.admits(reserve, protect):
                return False
            self._in_flight += reserve
            self.pool.in_flight += reserve
            self.count(stats, "calls")
            return True

    def projected_cost(self, extra=0.0):
        with self.pool.lock, self._lock:
            observed = self.pool.spent + self.pool.in_flight + extra
            started = max(1, self.pool.started_scenes, self.pool.scene_count - self.remaining_scenes + 1)
            remaining = max(0, self.pool.scene_count - started)
            per_scene = max(observed / started, self.spent + self._in_flight + extra)
            return observed + per_scene * remaining

    def admits_second_vote(self, first_cost, second_cost):
        with self.pool.lock, self._lock:
            return (self.admits(first_cost + second_cost)
                    and self.projected_cost(first_cost + second_cost) <= .85 * self.pool.cap)

    def end_request(self, reserve):
        with self.pool.lock, self._lock:
            self._in_flight = max(0.0, self._in_flight - reserve)
            self.pool.in_flight = max(0.0, self.pool.in_flight - reserve)

    def count(self, stats, name):
        with self._lock:
            for counters in (self.counters, stats):
                setattr(counters, name, getattr(counters, name) + 1)

    def charge(self, model, prompt, completion, measured, stats, stage):
        cost = model.cost(prompt, completion)
        with self.pool.lock, self._lock:
            self.spent += cost
            self.pool.spent += cost
            usage = self.model_usage.setdefault((stage, model.name), Counters())
            for counters in (self.counters, stats, usage):
                if measured:
                    counters.prompt += prompt
                    counters.completion += completion
                else:
                    counters.estimated_prompt += prompt
                    counters.estimated_completion += completion


class Gateway:
    _semaphore_lock = threading.Lock()
    _semaphores = {}
    _fast_semaphores = {}

    def __init__(self, base_url, key, models, *, send=None, sleep=time.sleep, jitter=random.uniform):
        self.endpoint = base_url.rstrip("/") + "/chat/completions"
        self.key = key
        self.models = models if key and base_url else []
        by_name = {model.name: model for model in self.models}
        strong = [replace(by_name[name], effort=effort) for name, effort in STRONG_ROUTE if name in by_name]
        self.routes = {"fast": self.models, "strong": strong or [
            replace(model, effort="low") if model.effort != "low" and "low" in model.supported_efforts else model
            for model in self.models
        ]}
        self.routes["verdict"] = self.routes["strong"]
        for tier, preferred in {
            "tactics": ("hy4", "deepseek-v4.1-flash"),
            "skeptic": ("glm-5.3-flash", "deepseek-v4.1-flash"),
            "hunter": ("deepseek-v4.1-flash", "glm-5.3-flash"),
            "economy": ("glm-5.3-flash", "hy4-flash", "deepseek-v4.1-flash"),
        }.items():
            order = {name: position for position, name in enumerate(preferred)}
            self.routes[tier] = sorted(self.routes["strong"],
                                       key=lambda model: order.get(model.name, len(order)))
        self.verifier_output_tokens = max(VERIFIER_OUTPUT_TOKENS, int(env_float(
            "AGENT_VERIFIER_OUTPUT_TOKENS", VERIFIER_OUTPUT_TOKENS, 16384)))
        self.send = send or self._send
        self.sleep = sleep
        self.jitter = jitter
        self._congestion = threading.Condition()
        self._rate_limits = deque(maxlen=3)
        self._active = self._successes = 0
        self._congested = False
        self._inject_verifier_429 = (
            os.environ.get("ALLOW_CUSTOM_MODEL") == "1" and
            os.environ.get("AGENT_LOCAL_INJECT_VERIFIER_429") == "1"
        )
        try:
            limit = max(1, min(32, int(os.environ.get('AGENT_MAX_INFLIGHT', '4'))))
        except ValueError:
            limit = 4
        with self._semaphore_lock:
            self._fast_slots = self._fast_semaphores.setdefault(limit,threading.BoundedSemaphore(max(1,limit-1)))
            self._semaphore = self._semaphores.setdefault(limit, threading.BoundedSemaphore(limit))

    def _enter(self, budget, protect):
        with self._congestion:
            while self._congested and self._active >= 2:
                remaining = budget.remaining_time(True, protect)
                if remaining <= 1:
                    return False
                self._congestion.wait(timeout=remaining)
            self._active += 1
            return True

    def _leave(self):
        with self._congestion:
            self._active -= 1
            self._congestion.notify_all()

    def _observe_response(self, status, now):
        with self._congestion:
            if status == 429:
                self._rate_limits.append(now)
                self._congested |= len(self._rate_limits) == 3 and now - self._rate_limits[0] <= 60
            self._successes = self._successes + 1 if status == 200 else 0
            if self._congested and self._successes >= 3:
                self._congested = False
                self._rate_limits.clear()
                self._congestion.notify_all()

    def reserve_verifier(self, budget):
        route = self.routes["strong"]
        if route:
            with budget._lock:
                budget.verifier_reserve = min(budget.cap * .35, max(
                    model.cost(VERIFIER_PROMPT_TOKENS, min(self.verifier_output_tokens, RESERVE_OUTPUT_TOKENS))
                    for model in route
                ))

    @classmethod
    def from_env(cls):
        return cls(
            os.environ.get("OPENAI_BASE_URL", "").strip(),
            os.environ.get("OPENAI_API_KEY", "").strip(),
            parse_models(os.environ.get("OPENAI_MODEL", "[]")),
        )

    def _send(self, body, deadline_seconds):
        async def request():
            async with httpx.AsyncClient(timeout=deadline_seconds, follow_redirects=False) as client:
                response = await client.post(
                    self.endpoint,
                    headers={"Authorization": "Bearer " + self.key},
                    json=body,
                )
                response.raise_for_status()
                return response.json()

        async def bounded():
            return await asyncio.wait_for(request(), deadline_seconds)

        return asyncio.run(bounded())

    def _request_body(self, model, messages, tools, json_mode, tier, default_output, effort):
        max_output = default_output
        if tier == "verdict" and model.effort != "none":
            max_output = max(max_output, self.verifier_output_tokens)
        body = {
            "model": model.name, "messages": messages,
            "max_tokens": max_output, "reasoning_effort": effort if effort in model.supported_efforts else model.effort,
        }
        if (tier in {"verdict", "tactics"} and "none" in model.supported_efforts
                and os.environ.get("ALLOW_CUSTOM_MODEL") == "1"
                and os.environ.get("AGENT_CUSTOM_MODEL_NONTHINKING") == "1"
                and all(model.name != official.name for official in MODELS)):
            body["reasoning_effort"] = "none"
        if tools:
            body["tools"] = tools
        elif json_mode:
            body["response_format"] = {"type": "json_object"}
        return body

    @staticmethod
    def _reservation(model, body, tier):
        prompt = max(128, len(json.dumps(body, ensure_ascii=False).encode("utf-8")) // 2 + 256)
        output = 6144 if tier in {"verdict", "strong"} else RESERVE_OUTPUT_TOKENS
        return prompt, model.cost(prompt, min(body["max_tokens"], output))

    def reserve_cost(self, model, messages, *, tier, output_tokens, effort=None, tools=(), json_mode=True):
        body = self._request_body(model, messages, tools, json_mode, tier, output_tokens, effort)
        return self._reservation(model, body, tier)[1]

    def complete(self, messages, tools, budget, model_hint=None, json_mode=False, *, tier="fast", stage=None,
                 effort=None, single_attempt=False, model_limit=None, truncation_retry_seconds=None,
                 truncation_retry_messages=None, output_tokens=None, exclude_models=(), stop_on_truncation=False):
        route = self.routes[tier]
        start = 0 if model_hint is None else model_hint
        stage = stage or tier
        with budget._lock:
            stats = budget.stages.setdefault(stage, Counters())
        protect = stage in {"triage", "explorer", "gap", "second_chance", "skeptic"}
        max_seconds = 95 if tier == "verdict" else STRONG_REQUEST_SECONDS if tier == "strong" else MAX_REQUEST_SECONDS
        default_output = output_tokens or (TRIAGE_OUTPUT_TOKENS if stage == "triage" else
                          self.verifier_output_tokens if stage in {"verifier", "audit"} else OUTPUT_TOKENS)
        end = len(route) if model_limit is None else min(len(route), start + model_limit)
        if single_attempt:
            end = min(end, start + 1)
        indices = [i for i in range(start, end) if route[i].name not in exclude_models]
        wait_left = 30
        while indices:
            index = indices.pop(0)
            model = route[index]
            body = self._request_body(model, messages, tools, json_mode, tier, default_output, effort)
            max_output = body["max_tokens"]
            attempt = 0
            while attempt < ATTEMPTS_PER_MODEL:
                headers = {}
                truncated = False
                backoff = False
                reserved_prompt, reserve = self._reservation(model, body, tier)
                fast_slot = False
                if tier in {"fast", "economy", "hunter", "skeptic"}:
                    fast_slot = self._fast_slots.acquire(timeout=budget.remaining_time(True, protect))
                    if not fast_slot:
                        break
                if not self._semaphore.acquire(timeout=budget.remaining_time(True, protect)):
                    if fast_slot:
                        self._fast_slots.release()
                    break
                entered = self._enter(budget, protect)
                if not entered or not budget.begin_request(reserve, protect, stats):
                    if entered:
                        self._leave()
                    self._semaphore.release()
                    if fast_slot:
                        self._fast_slots.release()
                    break
                active_reserve = reserve
                try:
                    timeout = max_seconds
                    if attempt and body.get("messages") is truncation_retry_messages:
                        timeout = max(timeout, truncation_retry_seconds or 0)
                    if stage == "verifier":
                        with self._congestion:
                            inject, self._inject_verifier_429 = self._inject_verifier_429, False
                        if inject:
                            budget.count(stats, "injected_429")
                            request = httpx.Request("POST", self.endpoint)
                            raise httpx.HTTPStatusError("local test injection", request=request,
                                response=httpx.Response(429, request=request, headers={"Retry-After": "2"}))
                    response = self.send(body.copy(), min(timeout, budget.remaining_time(True, protect)))
                except httpx.HTTPStatusError as error:
                    status = error.response.status_code
                    self._observe_response(status, budget.pool.clock())
                    headers = error.response.headers
                    if "response_format" in body and status in {400, 422}:
                        body.pop("response_format")
                        budget.count(stats, "failed_requests")
                        continue
                    if status in {408, 504}:
                        budget.count(stats, "timeouts")
                    retry = status in TRANSIENT or status >= 500
                    backoff = retry
                    # A gateway timeout/error can occur after the upstream billed the request.
                    if status == 408 or status >= 500:
                        budget.charge(model, reserved_prompt, min(max_output, 1024), False, stats, stage)
                except (httpx.RequestError, TimeoutError, ValueError) as error:
                    self._observe_response(0, budget.pool.clock())
                    if isinstance(error, (TimeoutError, httpx.TimeoutException)):
                        budget.count(stats, "timeouts")
                    retry = True
                    backoff = True
                    if isinstance(error, (httpx.ReadTimeout, TimeoutError)):
                        budget.charge(model, reserved_prompt, min(max_output, 1024), False, stats, stage)
                else:
                    self._observe_response(200, budget.pool.clock())
                    usage = response.get("usage") if isinstance(response, dict) else None
                    prompt = usage.get("prompt_tokens") if isinstance(usage, dict) else None
                    completion = usage.get("completion_tokens") if isinstance(usage, dict) else None
                    measured = all(type(value) is int and value >= 0 for value in (prompt, completion))
                    budget.charge(model, prompt if measured else reserved_prompt,
                                  completion if measured else max_output, measured, stats, stage)
                    choices = response.get("choices") if isinstance(response, dict) else None
                    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
                        choice = choices[0]
                        if choice.get("finish_reason") == "length":
                            budget.count(stats, "truncated")
                            truncated = True
                            body["reasoning_effort"] = "none" if "none" in model.supported_efforts else "low"
                            if stage in {"verifier", "audit", "triage"}:
                                max_output = min(16384, max(default_output if output_tokens else 12288,
                                                           int(max_output * 1.5)))
                                body["max_tokens"] = max_output
                            if truncation_retry_messages is not None:
                                body["messages"] = truncation_retry_messages
                            if truncation_retry_seconds and budget.request_deadline is not None:
                                # The first response may consume almost the entire request window.
                                # Give the longer retry its own window within the scene deadline.
                                budget.request_deadline = min(
                                    budget.model_deadline, budget.pool.clock() + truncation_retry_seconds)
                        elif isinstance(choice.get("message"), dict):
                            return index, choice["message"]
                    retry = True
                finally:
                    self._leave()
                    if fast_slot:
                        self._fast_slots.release()
                    budget.end_request(active_reserve)
                    self._semaphore.release()
                budget.count(stats, "failed_requests")
                if truncated and stop_on_truncation:
                    return None
                if truncated and tier == "verdict" and indices:
                    indices.sort(key=lambda i: "none" not in route[i].supported_efforts)
                    if "none" in route[indices[0]].supported_efforts or "none" not in model.supported_efforts:
                        effort = "none"
                        break
                if single_attempt or not retry or attempt >= len(RETRY_DELAYS):
                    break
                delay = retry_delay(headers, attempt, self.jitter) if backoff else 0
                attempt += 1
                if wait_left < delay or budget.remaining_time(True, protect) < delay + 1:
                    break
                if delay:
                    self.sleep(delay)
                    wait_left -= delay
        return None
