"""Contest model pricing, deadline allocation and bounded gateway retries."""
import asyncio
from dataclasses import dataclass, field, replace
import json
import math
import os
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
ATTEMPTS_PER_MODEL = 2
MAX_REQUEST_SECONDS = 60
STRONG_REQUEST_SECONDS = 90
VERIFIER_SECONDS = 90
VERIFIER_PROMPT_TOKENS = 10000
TRANSIENT = {408, 429}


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
        for item in dict.fromkeys(item for item in names if isinstance(item, str)):
            if isinstance(item, str) and item.strip():
                custom.append(Model(item.strip(), 2.0, 8.0, "low", ALL_EFFORTS[1:]))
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


@dataclass
class BudgetPool:
    cap: float = 3.0
    seconds: float = 3300
    clock: object = time.monotonic
    spent: float = 0.0
    in_flight: float = field(default=0.0, init=False)
    deadline: float = field(init=False)
    lock: threading.RLock = field(default_factory=threading.RLock, init=False, repr=False)

    def __post_init__(self):
        self.deadline = self.clock() + self.seconds

    def allocate(self, remaining, concurrency=1):
        with self.lock:
            now = self.clock()
            avail_time = max(0, self.deadline - now)
            share = min(360, avail_time * min(1, max(1, concurrency) / max(1, remaining)))
            avail_cap = max(0, self.cap - self.spent)
            scene_cap = min(avail_cap, avail_cap / max(1, remaining) * 1.5)
            return SceneBudget(
                self, scene_cap,
                now + share, now + max(0, share - min(8, share * .10)),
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
    stage_seconds: dict[str, float] = field(default_factory=dict)
    stage_errors: dict[str, int] = field(default_factory=dict)
    verifier_reserve: float = 0
    verifier_seconds: float = VERIFIER_SECONDS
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

    def end_request(self, reserve):
        with self.pool.lock, self._lock:
            self._in_flight = max(0.0, self._in_flight - reserve)
            self.pool.in_flight = max(0.0, self.pool.in_flight - reserve)

    def count(self, stats, name):
        with self._lock:
            for counters in (self.counters, stats):
                setattr(counters, name, getattr(counters, name) + 1)

    def charge(self, model, prompt, completion, measured, stats):
        cost = model.cost(prompt, completion)
        with self.pool.lock, self._lock:
            self.spent += cost
            self.pool.spent += cost
            for counters in (self.counters, stats):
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

    def __init__(self, base_url, key, models, *, send=None, sleep=time.sleep):
        self.endpoint = base_url.rstrip("/") + "/chat/completions"
        self.key = key
        self.models = models if key and base_url else []
        by_name = {model.name: model for model in self.models}
        strong = [replace(by_name[name], effort=effort) for name, effort in STRONG_ROUTE if name in by_name]
        self.routes = {"fast": self.models, "strong": strong or [
            replace(model, effort="low") if model.effort != "low" and "low" in model.supported_efforts else model
            for model in self.models
        ]}
        self.verifier_output_tokens = max(VERIFIER_OUTPUT_TOKENS, int(env_float(
            "AGENT_VERIFIER_OUTPUT_TOKENS", VERIFIER_OUTPUT_TOKENS, 16384)))
        self.send = send or self._send
        self.sleep = sleep
        try:
            limit = max(1, min(32, int(os.environ.get('AGENT_MAX_INFLIGHT', '4'))))
        except ValueError:
            limit = 4
        with self._semaphore_lock:
            self._fast_slots = self._fast_semaphores.setdefault(limit,threading.BoundedSemaphore(max(1,limit-1)))
            self._semaphore = self._semaphores.setdefault(limit, threading.BoundedSemaphore(limit))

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

    def complete(self, messages, tools, budget, model_hint=None, json_mode=False, *, tier="fast", stage=None,
                 effort=None, single_attempt=False, model_limit=None, truncation_retry_seconds=None,
                 truncation_retry_messages=None):
        route = self.routes[tier]
        start = 0 if model_hint is None else model_hint
        with budget._lock:
            stats = budget.stages.setdefault(stage or tier, Counters())
        protect = stage in {"triage", "explorer"}
        max_seconds = STRONG_REQUEST_SECONDS if tier == "strong" else MAX_REQUEST_SECONDS
        default_output = (TRIAGE_OUTPUT_TOKENS if stage == "triage" else
                          self.verifier_output_tokens if stage in {"verifier", "audit"} else OUTPUT_TOKENS)
        end = len(route) if model_limit is None else min(len(route), start + model_limit)
        if single_attempt:
            end = min(end, start + 1)
        for index in range(start, end):
            model = route[index]
            max_output = default_output
            body = {
                "model": model.name, "messages": messages,
                "max_tokens": max_output, "reasoning_effort": effort if effort in model.supported_efforts else model.effort,
            }
            if tools:
                body["tools"] = tools
            elif json_mode:
                body["response_format"] = {"type": "json_object"}
            attempt = 0
            while attempt < ATTEMPTS_PER_MODEL:
                reserved_prompt = max(128, len(json.dumps(body, ensure_ascii=False).encode("utf-8")) // 2 + 256)
                reserve = model.cost(reserved_prompt, min(max_output, RESERVE_OUTPUT_TOKENS))
                queued = budget.pool.clock()
                deadline = budget.request_deadline
                budget.request_deadline = None
                fast_slot = False
                try:
                    if tier != 'strong':
                        fast_slot = self._fast_slots.acquire(timeout=budget.remaining_time(True,protect))
                        if not fast_slot:
                            break
                    if not self._semaphore.acquire(timeout=budget.remaining_time(True,protect)):
                        if fast_slot:
                            self._fast_slots.release()
                        break
                finally:
                    if deadline is not None:
                        budget.request_deadline = deadline + (budget.pool.clock()-queued)
                if not budget.begin_request(reserve, protect, stats):
                    self._semaphore.release()
                    if fast_slot:
                        self._fast_slots.release()
                    break
                active_reserve = reserve
                try:
                    timeout = max_seconds
                    if attempt and body.get("messages") is truncation_retry_messages:
                        timeout = max(timeout, truncation_retry_seconds or 0)
                    response = self.send(body.copy(), min(timeout, budget.remaining_time(True, protect)))
                except httpx.HTTPStatusError as error:
                    status = error.response.status_code
                    if "response_format" in body and status in {400, 422}:
                        body.pop("response_format")
                        budget.count(stats, "failed_requests")
                        continue
                    if status in {408, 504}:
                        budget.count(stats, "timeouts")
                    retry = status in TRANSIENT or status >= 500
                    # A gateway timeout/error can occur after the upstream billed the request.
                    if status in {408} or status >= 500:
                        budget.charge(model, reserved_prompt, max_output, False, stats)
                except (httpx.RequestError, TimeoutError, ValueError) as error:
                    if isinstance(error, (TimeoutError, httpx.TimeoutException)):
                        budget.count(stats, "timeouts")
                    retry = True
                    budget.charge(model, reserved_prompt, max_output, False, stats)
                else:
                    usage = response.get("usage") if isinstance(response, dict) else None
                    prompt = usage.get("prompt_tokens") if isinstance(usage, dict) else None
                    completion = usage.get("completion_tokens") if isinstance(usage, dict) else None
                    measured = all(type(value) is int and value >= 0 for value in (prompt, completion))
                    budget.charge(model, prompt if measured else reserved_prompt,
                                  completion if measured else max_output, measured, stats)
                    choices = response.get("choices") if isinstance(response, dict) else None
                    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
                        choice = choices[0]
                        if choice.get("finish_reason") == "length":
                            budget.count(stats, "truncated")
                            body["reasoning_effort"] = "none" if "none" in model.supported_efforts else "low"
                            if stage in {"verifier", "audit", "triage"}:
                                max_output = min(16384, max(12288, int(max_output * 1.5)))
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
                    if fast_slot:
                        self._fast_slots.release()
                    budget.end_request(active_reserve)
                    self._semaphore.release()
                budget.count(stats, "failed_requests")
                delay = 0.5 * 2 ** attempt
                attempt += 1
                if single_attempt or not retry or attempt == ATTEMPTS_PER_MODEL or budget.remaining_time(True, protect) < delay + 1:
                    break
                self.sleep(delay)
        return None
