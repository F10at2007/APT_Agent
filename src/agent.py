"""Bounded function-calling loop and report evidence verification."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from datetime import datetime, timedelta
from time import perf_counter, sleep
from typing import Iterable, cast
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
from openai import APIConnectionError, APIError, APIStatusError, OpenAI
from openai.types.chat import ChatCompletion, ChatCompletionChunk, ChatCompletionMessage, ChatCompletionMessageParam
from pydantic import ValidationError

from .attack_taxonomy import validate_technique_tactic
from .config import DEFAULT_QUERY_LIMIT, Settings
from .log_engine import LogEngine, LogRow
from .prompts import FINAL_REPORT_PROMPT, SYSTEM_PROMPT
from .schema import AttackChainReport, InitialAlert, LogRecord, parse_timestamp
from .tools import RAW_LOG_TOOLS, TOOLS_SCHEMA, LogTools

TOOL_TEXT_LIMIT = 2000
MAX_REQUEST_RETRIES = 2
SAME_HOST_SKEW = timedelta(seconds=5)
JSON_FENCE = re.compile(r"\A\x60{3}(?:json)?[ \t]*\r?\n(.*?)\r?\n\x60{3}\Z", re.IGNORECASE | re.DOTALL)


class IncompleteStreamError(Exception):
    """The connection ended before the provider marked the choice complete."""


def _collect_stream(stream: Iterable[ChatCompletionChunk]) -> tuple[ChatCompletion, int]:
    content: list[str] = []
    reasoning: list[str] = []
    calls: dict[int, dict] = {}
    first = usage = finish_reason = None
    count = 0
    try:
        for chunk in stream:
            count += 1
            if first is None:
                first = chunk
            if chunk.usage is not None:
                usage = chunk.usage
            for choice in chunk.choices:
                if choice.index != 0:
                    continue
                finish_reason = choice.finish_reason or finish_reason
                delta = choice.delta
                if delta is None:
                    continue
                if delta.content is not None:
                    content.append(delta.content)
                fragment = getattr(delta, "reasoning_content", None)
                if fragment is not None:
                    reasoning.append(fragment)
                for part in delta.tool_calls or []:
                    call = calls.setdefault(part.index, {"id": "", "type": "function", "function": {"name": "", "arguments": ""}})
                    call["id"] += part.id or ""
                    if part.type is not None:
                        call["type"] = part.type
                    if part.function is not None:
                        call["function"]["name"] += part.function.name or ""
                        call["function"]["arguments"] += part.function.arguments or ""
    finally:
        if close := getattr(stream, "close", None):
            close()
    if first is None or finish_reason is None:
        raise IncompleteStreamError("model stream ended before a finish reason was received")
    message = ChatCompletionMessage.model_validate({
        "role": "assistant", "content": "".join(content) if content else None,
        "reasoning_content": "".join(reasoning) if reasoning else None,
        "tool_calls": [calls[index] for index in sorted(calls)] or None,
    })
    return ChatCompletion.model_validate({
        "id": first.id, "created": first.created, "model": first.model, "object": "chat.completion",
        "choices": [{"index": 0, "message": message, "finish_reason": finish_reason}], "usage": usage,
    }), count


def _assistant_turn(message: ChatCompletionMessage) -> ChatCompletionMessageParam:
    # Some providers require their thinking-mode state on subsequent requests.
    turn = message.model_dump(
        include={"role", "content", "tool_calls", "reasoning_content"}, exclude_none=True
    )
    if not message.tool_calls:
        turn.setdefault("content", "")
    return cast(ChatCompletionMessageParam, turn)


def _tool_context(row: LogRow, *, include_raw: bool = False) -> dict[str, str | bool]:
    context: dict[str, str | bool] = {}
    for key, value in row.items():
        if value is None or (key == "raw_msg" and not include_raw):
            continue
        if key not in {"log_id", "host", "timestamp"} and len(value) > TOOL_TEXT_LIMIT:
            value = value[:TOOL_TEXT_LIMIT - 1] + "\u2026"
        context[key] = value
    if not include_raw:
        context["has_raw_msg"] = bool(row["raw_msg"])
    return context


class APTHunterAgent:
    def __init__(
        self, log_engine: LogEngine, settings: Settings, client: OpenAI | None = None
    ) -> None:
        if not settings.model_name:
            raise ValueError("请在 .env 配置 MODEL_NAME")
        self.settings = settings
        self.tools = LogTools(log_engine)
        self.client = client
        self.trace: dict[str, object] = {}
        self._tool_trace: list[dict[str, object]] = []
        self._model_trace: list[dict[str, object]] = []
        self._validation_retries: list[str] = []
        self._stream_usage_supported = True

    def run(self, alert: InitialAlert, extra_alerts: Sequence[InitialAlert] = ()) -> AttackChainReport:
        self._tool_trace = []
        self._model_trace = []
        self._validation_retries = []
        self._stream_usage_supported = True
        self.trace = {
            "model": self.settings.model_name,
            "initial_alert": alert.model_dump(mode="json"),
            "tool_calls": self._tool_trace,
            "model_requests": self._model_trace,
            "validation_retries": self._validation_retries,
        }
        triggers = [alert, *extra_alerts]
        evidence = {}
        raw_context = []
        for trigger in triggers:
            if trigger.matched_log_id not in evidence:
                arguments = {"log_id": trigger.matched_log_id}
                started = perf_counter()
                records = self.tools.execute_tool("get_log_by_id", arguments)
                self._record_tool(0, "get_log_by_id", arguments, len(records), started)
                if not records:
                    raise ValueError(f"找不到初始告警引用的日志 ID：{trigger.matched_log_id}")
                anchor = LogRecord.model_validate(records[0])
                evidence[anchor.log_id] = anchor
                raw_context.append(_tool_context(records[0], include_raw=True))
            anchor = evidence[trigger.matched_log_id]
            if anchor.host != trigger.host or parse_timestamp(anchor.timestamp) != parse_timestamp(trigger.timestamp):
                raise ValueError("初始告警的主机或时间与原始日志不一致")
        seen_log_ids = set(evidence)
        seen_raw_log_ids = set(evidence)
        trigger_context = {
            "initial_alert": alert.model_dump(),
            "get_log_by_id_result": raw_context,
        }
        if extra_alerts:
            trigger_context["trigger_alerts"] = [trigger.model_dump(mode="json") for trigger in triggers]
            self.trace["trigger_alerts"] = trigger_context["trigger_alerts"]
        messages: list[ChatCompletionMessageParam] = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {
                "role": "user",
                "content": json.dumps(trigger_context, ensure_ascii=False),
            },
        ]
        print(f"[线索] get_log_by_id -> 返回 {len(evidence)} 条", flush=True)
        if self.client is not None:
            report = self._investigate(self.client, messages, evidence, seen_log_ids, seen_raw_log_ids)
        else:
            report = self._run_with_configured_client(messages, evidence, seen_log_ids, seen_raw_log_ids)
        self.trace["report"] = report.model_dump(mode="json")
        return report

    def _run_with_configured_client(
        self,
        messages: list[ChatCompletionMessageParam],
        evidence: dict[str, LogRecord],
        seen_log_ids: set[str],
        seen_raw_log_ids: set[str],
    ) -> AttackChainReport:
        api_key = self.settings.api_key.get_secret_value()
        if not api_key or not self.settings.base_url:
            raise ValueError("请在 .env 配置 API_KEY 和 BASE_URL")
        headers = {"User-Agent": "apt-hunter-agent/0.1"}
        if urlsplit(self.settings.base_url).hostname == "opencode.ai":
            # Keep routing and prompt caching stable throughout this investigation.
            headers["x-opencode-session"] = str(uuid4())
        with OpenAI(
            api_key=api_key, base_url=self.settings.base_url,
            timeout=self.settings.request_timeout, max_retries=0,
            default_headers=headers,
        ) as client:
            return self._investigate(client, messages, evidence, seen_log_ids, seen_raw_log_ids)

    def _complete(
        self, client: OpenAI, messages: list[ChatCompletionMessageParam],
        phase: str, step: int, **kwargs: object,
    ) -> ChatCompletion:
        if self.settings.disable_thinking:
            thinking = "enabled" if phase == "finalize" and self.settings.finalize_thinking else "disabled"
            kwargs["extra_body"] = {"thinking": {"type": thinking}}
        if self.settings.stream_completions:
            kwargs["stream"] = True
            if self._stream_usage_supported:
                kwargs["stream_options"] = {"include_usage": True}
        attempt = retries = 0
        while True:
            attempt += 1
            started = perf_counter()
            entry = {"phase": phase, "step": step, "attempt": attempt, "stream_requested": bool(kwargs.get("stream"))}
            try:
                completion = client.chat.completions.create(
                    model=self.settings.model_name, messages=messages, **kwargs
                )
                chunks = 0
                if not hasattr(completion, "choices"):
                    completion, chunks = _collect_stream(completion)
            except (APIError, httpx.TransportError, IncompleteStreamError) as exc:
                status = exc.status_code if isinstance(exc, APIStatusError) else None
                failure = {
                    **entry, "duration_ms": round((perf_counter() - started) * 1000, 3),
                    "error_type": type(exc).__name__, "status": status,
                }
                self._model_trace.append(failure)
                if getattr(exc, "code", None) in {"context_length_exceeded", "max_context_length_exceeded"}:
                    failure["context_limit"] = True
                    raise
                if "stream_options" in kwargs and status in {400, 422} and (
                    re.search(r"stream[_ -]?options|include[_ -]?usage", str(exc), re.IGNORECASE)
                    or "response_format" not in kwargs
                ):
                    failure["fallback"] = "stream_options_unsupported"
                    self._stream_usage_supported = False
                    del kwargs["stream_options"]
                    print(f"[Fallback] {phase} HTTP {status}，移除 stream_options 后重试", flush=True)
                    continue
                transient = isinstance(exc, (APIConnectionError, httpx.TransportError, IncompleteStreamError)) or (
                    status is not None and (status in {408, 429} or status >= 500)
                )
                if not transient or retries == MAX_REQUEST_RETRIES:
                    raise
                delay = 0.5 * 2 ** retries
                print(f"[Retry] {phase} 第 {attempt} 次失败（{type(exc).__name__}），{delay}s 后重试", flush=True)
                retries += 1
                sleep(delay)
            else:
                usage = getattr(completion, "usage", None)
                self._model_trace.append({
                    **entry, "duration_ms": round((perf_counter() - started) * 1000, 3),
                    "stream_chunks": chunks,
                    "finish_reason": getattr(completion.choices[0], "finish_reason", None),
                    "usage": usage.model_dump(mode="json", exclude_none=True) if usage is not None else None,
                })
                return completion

    def _record_tool(
        self, step: int, name: str, arguments: dict[str, object] | None, count: int, started: float,
    ) -> None:
        self._tool_trace.append({
            "step": step, "tool": name, "arguments": arguments, "returned_count": count,
            "duration_ms": round((perf_counter() - started) * 1000, 3),
        })

    def _investigate(
        self,
        client: OpenAI,
        messages: list[ChatCompletionMessageParam],
        evidence: dict[str, LogRecord],
        seen_log_ids: set[str],
        seen_raw_log_ids: set[str],
    ) -> AttackChainReport:
        for step in range(1, self.settings.max_steps + 1):
            completion = self._complete(client, messages, "investigate", step, tools=TOOLS_SCHEMA)
            message = completion.choices[0].message
            calls = message.tool_calls or []
            messages.append(_assistant_turn(message))
            if not calls:
                print(f"[Step {step}] 模型结束检索", flush=True)
                break
            if any(call.type != "function" for call in calls):
                raise ValueError("模型返回了不支持的工具调用类型")
            for call in calls:
                name = call.function.name
                result = self._execute_call(
                    name, call.function.arguments, evidence, step, seen_log_ids, seen_raw_log_ids
                )
                messages.append(
                    {"role": "tool", "tool_call_id": call.id, "content": result}
                )
        else:
            print(f"[Step {self.settings.max_steps}] 达到最大检索轮数，生成报告", flush=True)
        return self._finalize(client, messages, evidence)

    def _execute_call(
        self, name: str, raw_arguments: str, evidence: dict[str, LogRecord], step: int,
        seen_log_ids: set[str], seen_raw_log_ids: set[str],
    ) -> str:
        started = perf_counter()
        try:
            arguments = json.loads(raw_arguments)
            if not isinstance(arguments, dict):
                raise ValueError("tool arguments must be a JSON object")
            result = self.tools.execute_tool(name, arguments)
        except (ValueError, OverflowError) as exc:
            self._record_tool(step, name, None, 0, started)
            print(f"[Step {step}] {name} -> 返回 0 条（参数错误）", flush=True)
            return json.dumps({"error": str(exc)}, ensure_ascii=False)
        if isinstance(result, dict):
            group_count = sum(map(len, result.values()))
            self._record_tool(step, name, arguments, group_count, started)
            print(f"[Step {step}] {name} -> 返回 {group_count} 项分组", flush=True)
            return json.dumps({"groups": result}, ensure_ascii=False)
        self._record_tool(step, name, arguments, len(result), started)
        include_raw = name in RAW_LOG_TOOLS
        seen = seen_raw_log_ids if include_raw else seen_log_ids
        context = []
        duplicates = []
        for row in result:
            record = LogRecord.model_validate(row)
            evidence[record.log_id] = record
            if record.log_id in seen:
                duplicates.append(record.log_id)
                continue
            context.append(_tool_context(row, include_raw=include_raw))
            seen.add(record.log_id)
            seen_log_ids.add(record.log_id)
        print(f"[Step {step}] {name} -> \u8fd4\u56de {len(result)} \u6761", flush=True)
        page_size = arguments.get("limit") or min(DEFAULT_QUERY_LIMIT, self.tools.log_engine.max_query_limit)
        return json.dumps(
            {
                "records": context,
                "previously_returned_log_ids": duplicates,
                "limit_reached": not include_raw and len(result) == page_size,
            },
            ensure_ascii=False,
        )

    def _finalize(
        self,
        client: OpenAI,
        messages: list[ChatCompletionMessageParam],
        evidence: dict[str, LogRecord],
    ) -> AttackChainReport:
        messages.append({"role": "user", "content": FINAL_REPORT_PROMPT})
        json_mode = True
        for attempt in range(2):
            print(f"[Finalize] 生成结构化报告（尝试 {attempt + 1}/2）...", flush=True)
            options = {"response_format": {"type": "json_object"}} if json_mode else {}
            try:
                result = self._complete(client, messages, "finalize", attempt + 1, **options)
            except APIStatusError as exc:
                if not json_mode or exc.status_code not in {400, 422} or self._model_trace[-1].get("context_limit"):
                    raise
                json_mode = False
                self._model_trace[-1]["fallback"] = "json_mode_unsupported"
                print(f"[Fallback] finalize HTTP {exc.status_code}，关闭 json_mode 后重试", flush=True)
                result = self._complete(client, messages, "finalize", attempt + 1)
            message = result.choices[0].message
            content = (message.content or "").strip()
            fenced = JSON_FENCE.fullmatch(content)
            try:
                report = AttackChainReport.model_validate_json(fenced[1] if fenced else content)
                self._verify_report(report, evidence)
            except ValidationError as exc:
                problem = str(exc.errors(include_input=False, include_url=False, include_context=False))
            except ValueError as exc:
                problem = str(exc)
            else:
                return report
            if attempt == 0:
                self._validation_retries.append(problem)
                print(f"[Retry] finalize 报告校验失败，生成修正版。原因：{problem}", flush=True)
                messages.append(_assistant_turn(message))
                messages.append(
                    {"role": "user", "content": f"报告校验失败，请修正后仅返回 JSON。错误：{problem}"}
                )
        raise ValueError(f"报告两次校验失败：{problem}")

    @staticmethod
    def _verify_report(
        report: AttackChainReport, evidence: dict[str, LogRecord], *, require_tactics: bool = True,
    ) -> None:
        if report.verdict == "benign" and (report.timeline or report.affected_hosts):
            raise ValueError("benign 研判要求 timeline 和 affected_hosts 均为空数组")
        if report.verdict == "malicious" and require_tactics and not any(node.tactic_id for node in report.timeline):
            raise ValueError("malicious 研判要求非空 timeline，且至少一个节点填写 tactic_id")
        latest_by_host: dict[str, datetime] = {}
        mismatched_anchors = []
        for index, node in enumerate(report.timeline, start=1):
            if node.tactic_id and not validate_technique_tactic(node.mitre_technique, node.tactic_id):
                raise ValueError(f"step {index}: {node.mitre_technique} 与 tactic_id {node.tactic_id.value} 不匹配")
            if node.step_index != index:
                raise ValueError("时间线 step_index 必须从 1 连续递增")
            ids = set(node.supporting_log_ids)
            if len(ids) != len(node.supporting_log_ids):
                raise ValueError(f"step {index} contains duplicate supporting_log_ids")
            if ids - evidence.keys():
                raise ValueError(f"第 {index} 个节点引用了工具未返回的 log_id")
            timestamp = parse_timestamp(node.timestamp)
            if not any(
                evidence[log_id].host == node.host
                and parse_timestamp(evidence[log_id].timestamp) == timestamp
                for log_id in ids
            ):
                candidates = [
                    {"log_id": log_id, "host": evidence[log_id].host, "timestamp": evidence[log_id].timestamp}
                    for log_id in node.supporting_log_ids
                ]
                mismatched_anchors.append({"step_index": index, "candidates": candidates})
                continue
            # Clocks on different hosts need not agree. Bound inversions against
            # each host's latest timestamp, even when hosts alternate in the chain.
            latest = latest_by_host.get(node.host, timestamp)
            if latest - timestamp > SAME_HOST_SKEW:
                raise ValueError(f"step {index} exceeds the 5-second same-host clock skew allowance")
            latest_by_host[node.host] = max(latest, timestamp)
        if mismatched_anchors:
            raise ValueError(
                "节点的主机和时间无法对应到同一条引用日志。"
                "请为每个列出的节点从同一个候选项逐字复制 host 和 timestamp，"
                "再根据该日志重排节点，或删除证据不足的节点："
                + json.dumps(mismatched_anchors, ensure_ascii=False)
            )
        if len(set(report.affected_hosts)) != len(report.affected_hosts):
            raise ValueError("affected_hosts contains duplicates")
        if set(report.affected_hosts) - {node.host for node in report.timeline}:
            raise ValueError("affected_hosts 含有时间线未引用的主机")
