"""Contest model pricing, deadline allocation and bounded gateway retries."""
import asyncio
from dataclasses import dataclass, field
import json
import math
import os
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
    Model("deepseek-v4.1-flash", 2, 8, "none", ALL_EFFORTS),
    Model("hy4-flash", 0.5, 2, "low", ALL_EFFORTS),
    Model("glm-5.3-flash", 0.8, 2.8, "low", ALL_EFFORTS[1:]),
    Model("hy4", 6, 18, "none", ALL_EFFORTS),
    Model("glm-5.3", 8, 28, "low", ALL_EFFORTS[1:]),
)
OUTPUT_TOKENS = 3000
THINKING_OUTPUT_TOKENS = 8192
MAX_OUTPUT_TOKENS = 12000
ATTEMPTS_PER_MODEL = 2
MAX_REQUEST_SECONDS = 90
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
        for item in dict.fromkeys(names):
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


def contest_budget():
    """Use an explicit track: platform data does not reliably identify A/B."""
    track = os.environ.get("AGENT_TRACK", "A").strip().upper()
    limits = {"A": 3.0, "B": 20.0}
    if track not in limits:
        raise ValueError("AGENT_TRACK must be A or B")
    limit = limits[track]
    return env_float("AGENT_BUDGET_CNY", limit, limit)


@dataclass
class Counters:
    prompt: int = 0
    completion: int = 0
    estimated_prompt: int = 0
    estimated_completion: int = 0
    failed_requests: int = 0
    truncated_responses: int = 0
    calls: int = 0


@dataclass
class BudgetPool:
    cap: float = 3.0
    seconds: float = 3300
    clock: object = time.monotonic
    spent: float = 0.0
    deadline: float = field(init=False)

    def __post_init__(self):
        self.deadline = self.clock() + self.seconds

    def allocate(self, remaining):
        now = self.clock()
        share = max(0, self.deadline - now) / remaining
        return SceneBudget(
            self, max(0, self.cap - self.spent) / remaining,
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

    def remaining_time(self, model=False):
        end = self.model_deadline if model else self.deadline
        return max(0, end - self.pool.clock())

    def check(self):
        if not self.remaining_time():
            raise TimeoutError("Scenario time budget expired")

    def admits(self, cost):
        return cost <= min(self.cap - self.spent, self.pool.cap - self.pool.spent) and self.remaining_time(True) > 1

    def charge(self, model, prompt, completion, measured):
        cost = model.cost(prompt, completion)
        self.spent += cost
        self.pool.spent += cost
        if measured:
            self.counters.prompt += prompt
            self.counters.completion += completion
        else:
            self.counters.estimated_prompt += prompt
            self.counters.estimated_completion += completion


class Gateway:
    def __init__(self, base_url, key, models, *, send=None, sleep=time.sleep):
        self.endpoint = base_url.rstrip("/") + "/chat/completions"
        self.key = key
        self.models = models if key and base_url else []
        self.send = send or self._send
        self.sleep = sleep
        self.preferred = 0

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

    def complete(self, messages, tools, budget, model_hint=None, json_mode=False):
        start = self.preferred if model_hint is None else model_hint
        for index in range(start, len(self.models)):
            model = self.models[index]
            body = {
                "model": model.name, "messages": messages,
                "max_tokens": OUTPUT_TOKENS if model.effort == 'none' else THINKING_OUTPUT_TOKENS,
                "reasoning_effort": model.effort,
            }
            if tools:
                body["tools"] = tools
            elif json_mode:
                body["response_format"] = {"type": "json_object"}
            # UTF-8 bytes bound normal text tokenizers; halve for JSON/ASCII overhead.
            reserved_prompt = max(128, len(json.dumps(body, ensure_ascii=False).encode("utf-8")) // 2 + 256)
            attempt = 0
            while attempt < ATTEMPTS_PER_MODEL:
                output_tokens = body['max_tokens']
                reserve = model.cost(reserved_prompt, output_tokens)
                if not budget.admits(reserve):
                    break
                budget.counters.calls += 1
                truncated = False
                try:
                    response = self.send(body, min(MAX_REQUEST_SECONDS, budget.remaining_time(True)))
                except httpx.HTTPStatusError as error:
                    status = error.response.status_code
                    if "response_format" in body and status in {400, 422}:
                        body.pop("response_format")
                        budget.counters.failed_requests += 1
                        continue
                    retry = status in TRANSIENT or status >= 500
                    # A gateway timeout/error can occur after the upstream billed the request.
                    if status in {408} or status >= 500:
                        budget.charge(model, reserved_prompt, output_tokens, False)
                except (httpx.RequestError, TimeoutError, ValueError):
                    retry = True
                    budget.charge(model, reserved_prompt, output_tokens, False)
                else:
                    usage = response.get("usage") if isinstance(response, dict) else None
                    prompt = usage.get("prompt_tokens") if isinstance(usage, dict) else None
                    completion = usage.get("completion_tokens") if isinstance(usage, dict) else None
                    measured = all(type(value) is int and value >= 0 for value in (prompt, completion))
                    budget.charge(model, prompt if measured else reserved_prompt,
                                  completion if measured else output_tokens, measured)
                    choices = response.get("choices") if isinstance(response, dict) else None
                    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
                        choice = choices[0]
                        if choice.get('finish_reason') == 'length':
                            truncated = True
                            budget.counters.truncated_responses += 1
                            body['max_tokens'] = min(MAX_OUTPUT_TOKENS, output_tokens * 2)
                        if choice.get("finish_reason") != "length" and isinstance(choice.get("message"), dict):
                            self.preferred = index
                            return index, choice["message"]
                    retry = True
                budget.counters.failed_requests += 1
                delay = 0.5 * 2 ** attempt
                attempt += 1
                if not retry or attempt == ATTEMPTS_PER_MODEL or budget.remaining_time(True) < delay + 1:
                    break
                if not truncated:
                    self.sleep(delay)
        return None
