"""Bounded function-calling loop and report evidence verification."""

from __future__ import annotations

import json
from datetime import datetime
from typing import cast

from openai import OpenAI
from openai.types.chat import ChatCompletionMessage, ChatCompletionMessageParam
from pydantic import ValidationError

from .config import DEFAULT_QUERY_LIMIT, Settings
from .log_engine import LogEngine, LogRow
from .prompts import FINAL_REPORT_PROMPT, SYSTEM_PROMPT
from .schema import AttackChainReport, InitialAlert, LogRecord, parse_timestamp
from .tools import RAW_LOG_TOOLS, TOOLS_SCHEMA, LogTools

TOOL_TEXT_LIMIT = 2000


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

    def run(self, alert: InitialAlert) -> AttackChainReport:
        records = self.tools.execute_tool("get_log_by_id", {"log_id": alert.matched_log_id})
        if not records:
            raise ValueError(f"找不到初始告警引用的日志 ID：{alert.matched_log_id}")
        anchor = LogRecord.model_validate(records[0])
        if anchor.host != alert.host or parse_timestamp(anchor.timestamp) != parse_timestamp(alert.timestamp):
            raise ValueError("初始告警的主机或时间与原始日志不一致")

        evidence = {anchor.log_id: anchor}
        seen_log_ids = {anchor.log_id}
        seen_raw_log_ids = {anchor.log_id}
        messages: list[ChatCompletionMessageParam] = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "initial_alert": alert.model_dump(),
                        "get_log_by_id_result": [_tool_context(records[0], include_raw=True)],
                    },
                    ensure_ascii=False,
                ),
            },
        ]
        print("[线索] get_log_by_id -> 返回 1 条", flush=True)
        if self.client is not None:
            return self._investigate(self.client, messages, evidence, seen_log_ids, seen_raw_log_ids)
        api_key = self.settings.api_key.get_secret_value()
        if not api_key or not self.settings.base_url:
            raise ValueError("请在 .env 配置 API_KEY 和 BASE_URL")
        with OpenAI(api_key=api_key, base_url=self.settings.base_url, timeout=60.0) as client:
            return self._investigate(client, messages, evidence, seen_log_ids, seen_raw_log_ids)

    def _investigate(
        self,
        client: OpenAI,
        messages: list[ChatCompletionMessageParam],
        evidence: dict[str, LogRecord],
        seen_log_ids: set[str],
        seen_raw_log_ids: set[str],
    ) -> AttackChainReport:
        for step in range(1, self.settings.max_steps + 1):
            completion = client.chat.completions.create(
                model=self.settings.model_name, messages=messages, tools=TOOLS_SCHEMA
            )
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
        try:
            arguments = json.loads(raw_arguments)
            if not isinstance(arguments, dict):
                raise ValueError("tool arguments must be a JSON object")
            result = self.tools.execute_tool(name, arguments)
        except (ValueError, OverflowError) as exc:
            print(f"[Step {step}] {name} -> 返回 0 条（参数错误）", flush=True)
            return json.dumps({"error": str(exc)}, ensure_ascii=False)
        if isinstance(result, dict):
            return json.dumps({"groups": result}, ensure_ascii=False)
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
        for attempt in range(2):
            result = client.chat.completions.create(
                model=self.settings.model_name, messages=messages
            )
            message = result.choices[0].message
            content = message.content or ""
            try:
                report = AttackChainReport.model_validate_json(content)
                self._verify_report(report, evidence)
            except ValidationError as exc:
                problem = str(exc.errors(include_input=False, include_url=False, include_context=False))
            except ValueError as exc:
                problem = str(exc)
            else:
                return report
            if attempt == 0:
                messages.append(_assistant_turn(message))
                messages.append(
                    {"role": "user", "content": f"报告校验失败，请修正后仅返回 JSON。错误：{problem}"}
                )
        raise ValueError(f"报告两次校验失败：{problem}")

    @staticmethod
    def _verify_report(report: AttackChainReport, evidence: dict[str, LogRecord]) -> None:
        previous: datetime | None = None
        for index, node in enumerate(report.timeline, start=1):
            if node.step_index != index:
                raise ValueError("时间线 step_index 必须从 1 连续递增")
            ids = set(node.supporting_log_ids)
            if ids - evidence.keys():
                raise ValueError(f"第 {index} 个节点引用了工具未返回的 log_id")
            timestamp = parse_timestamp(node.timestamp)
            if not any(
                evidence[log_id].host == node.host
                and parse_timestamp(evidence[log_id].timestamp) == timestamp
                for log_id in ids
            ):
                raise ValueError(f"第 {index} 个节点的主机和时间无法对应到同一条引用日志")
            if previous is not None and timestamp < previous:
                raise ValueError("时间线必须按时间升序排列")
            previous = timestamp
        if set(report.affected_hosts) - {node.host for node in report.timeline}:
            raise ValueError("affected_hosts 含有时间线未引用的主机")
