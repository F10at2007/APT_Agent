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
from .prompts import AUTHENTICATION_POLICY, FINAL_REPORT_PROMPT, MEMORY_TARGET_POLICY, SYSTEM_PROMPT
from .schema import AttackChainReport, InitialAlert, LogRecord, parse_timestamp
from .tools import RAW_LOG_TOOLS, TOOLS_SCHEMA, LogTools
from .timeline import order_report
from .corroboration import expand_evidence
from .evidence_audit import AuditResult, candidates, review_messages, apply_review
from .tactic_consistency import repair_tactics
from .authentication_evidence import verify_authentication_evidence
from .memory_evidence import dump_pid,lsass_proof,unsupported_memory_claims,verify_memory_evidence
from .report_evidence import normalize_observations,separate_observations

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
        self._memory_checked: set[str] = set()

    def run(self, alert: InitialAlert, extra_alerts: Sequence[InitialAlert] = ()) -> AttackChainReport:
        self._memory_checked = set()
        self._tool_trace = []
        self._model_trace = []
        self._validation_retries = []
        self._stream_usage_supported = True
        self.trace = {
            "data_view_version":self.tools.log_engine.data_view_version,
            "model": self.settings.model_name,
            "configuration": {
                "max_steps": self.settings.max_steps,
                "repair_timeline": self.settings.repair_timeline,
                "compact_report_context": self.settings.compact_report_context,
                "corroborate_evidence": self.settings.corroborate_evidence,
                "audit_evidence": self.settings.audit_evidence,
                "anchor_context": self.settings.anchor_context,
                "repair_tactics": self.settings.repair_tactics,
                "strict_auth_evidence": self.settings.strict_auth_evidence,
                "strict_memory_evidence": self.settings.strict_memory_evidence,
                "disable_thinking": self.settings.disable_thinking,
                "finalize_thinking": self.settings.finalize_thinking,
            },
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
                self._tool_trace[-1]['returned_log_ids']=[row['log_id'] for row in records]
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
        if self.settings.anchor_context:
            trigger_context['execution_context'] = []
            for trigger in triggers:
                began = perf_counter()
                arguments = {'log_id':trigger.matched_log_id}
                context = self.tools.execute_tool('inspect_execution',arguments)
                self._record_tool(0,'inspect_execution',arguments,sum(map(len,context.values())),began)
                trigger_context['execution_context'].append(context)
        if extra_alerts:
            trigger_context["trigger_alerts"] = [trigger.model_dump(mode="json") for trigger in triggers]
            self.trace["trigger_alerts"] = trigger_context["trigger_alerts"]
        messages: list[ChatCompletionMessageParam] = [
            {"role": "system", "content": SYSTEM_PROMPT+(AUTHENTICATION_POLICY if self.settings.strict_auth_evidence else '')
                +(MEMORY_TARGET_POLICY if self.settings.strict_memory_evidence else '')},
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
        self._tool_trace[-1]['returned_log_ids']=[row['log_id'] for row in result]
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
                "limit_reached": name!='get_action_evidence' and not include_raw and len(result) == page_size,
            },
            ensure_ascii=False,
        )

    def _finalize(
        self,
        client: OpenAI,
        messages: list[ChatCompletionMessageParam],
        evidence: dict[str, LogRecord],
    ) -> AttackChainReport:
        if self.settings.compact_report_context:
            messages = self._report_context(messages, evidence)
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
            saved_attempt = {"attempt": attempt + 1, "content": content}
            self.trace.setdefault("finalize_attempts", []).append(saved_attempt)
            fenced = JSON_FENCE.fullmatch(content)
            try:
                report = AttackChainReport.model_validate_json(fenced[1] if fenced else content)
                report,moved=separate_observations(report)
                if moved:
                    self.trace.setdefault('observation_separations',[]).append({'log_ids':moved,'verdict':'inconclusive'})
                report,observation_changes=normalize_observations(report,evidence)
                if observation_changes:
                    self.trace.setdefault('observation_repairs',[]).extend(observation_changes)
                if self.settings.repair_tactics:
                    report,changes=repair_tactics(report,evidence)
                    if changes:
                        self.trace.setdefault('tactic_repairs',[]).extend(changes)
                if self.settings.repair_timeline:
                    ordered = order_report(report, evidence)
                    if ordered != report:
                        self.trace.setdefault("timeline_repairs", []).append({
                            "before": [node.supporting_log_ids for node in report.timeline],
                            "after": [node.supporting_log_ids for node in ordered.timeline],
                        })
                    report = ordered
                if self.settings.strict_memory_evidence:
                    self._enrich_memory_context(report,evidence,messages)
                self._verify_final_report(report, evidence)
                if self.settings.corroborate_evidence:
                    report = self._corroborate(report, evidence)
                    self._verify_final_report(report, evidence)
                if self.settings.audit_evidence:
                    report = self._audit_evidence(client, report, evidence)
                    self._verify_final_report(report,evidence)
                if self.settings.strict_memory_evidence and report.verdict=='malicious':
                    report=self._attach_memory_proof(report,evidence)
                    self._verify_final_report(report,evidence)
            except ValidationError as exc:
                problem = str(exc.errors(include_input=False, include_url=False, include_context=False))
            except ValueError as exc:
                problem = str(exc)
            else:
                saved_attempt["status"] = "accepted"
                return report
            saved_attempt.update(status="rejected", validation_error=problem)
            if attempt == 0:
                self._validation_retries.append(problem)
                print(f"[Retry] finalize 报告校验失败，生成修正版。原因：{problem}", flush=True)
                messages.append(_assistant_turn(message))
                messages.append(
                    {"role": "user", "content": f"报告校验失败，请修正后仅返回 JSON。错误：{problem}"}
                )
        raise ValueError(f"报告两次校验失败：{problem}")

    def _verify_final_report(self,report,evidence):
        problems=[]
        try:
            self._verify_report(report,evidence)
        except ValueError as exc:
            problems.append(str(exc))
        if report.observations:
            try:
                self._verify_report(report.model_copy(update={'timeline':report.observations,
                    'observations':[],'verdict':'malicious','affected_hosts':list(dict.fromkeys(n.host for n in report.observations))}),
                    evidence,require_tactics=False)
            except ValueError as exc:
                problems.append('调查观察引用校验失败：'+str(exc))
        if self.settings.strict_auth_evidence:
            try:
                verify_authentication_evidence(report,evidence)
            except ValueError as exc:
                problems.append(str(exc))
        if self.settings.strict_memory_evidence:
            try:
                verify_memory_evidence(report,evidence)
            except ValueError as exc:
                problems.append(str(exc))
        if problems:
            raise ValueError('\n'.join(problems))

    def _enrich_memory_context(self,report,evidence,messages):
        candidates=unsupported_memory_claims(report,evidence)
        if report.verdict=='malicious':
            candidates.append({'log_ids':[identity for n in report.timeline for identity in n.supporting_log_ids
                if identity in evidence and dump_pid(evidence[identity]) is not None]})
        for problem in candidates:
            for identity in problem['log_ids']:
                if len(self._memory_checked)>=2:
                    return
                if identity in self._memory_checked or identity not in evidence or dump_pid(evidence[identity]) is None:
                    continue
                if any(c['tool']=='get_memory_target' and (c.get('arguments') or {}).get('log_id')==identity for c in self._tool_trace):
                    continue
                self._memory_checked.add(identity)
                result=self._execute_call('get_memory_target',json.dumps({'log_id':identity}),evidence,
                    self.settings.max_steps+1,set(evidence),set())
                self.trace.setdefault('memory_context_queries',[]).append(identity)
                messages.append({'role':'user','content':'只读补查的内存目标证据。目标进程生命周期是上下文，不自动属于攻击：'+result})

    def _attach_memory_proof(self,report,evidence):
        nodes=[]
        for node in report.timeline:
            if node.mitre_technique=='T1003.001':
                extra=[key for key in lsass_proof(node,evidence) if key not in node.supporting_log_ids
                       and evidence[key].event_id=='10']
                if extra:
                    node=node.model_copy(update={'supporting_log_ids':node.supporting_log_ids+extra})
                    self.trace.setdefault('memory_evidence_additions',[]).append({
                        'step_index':node.step_index,'log_ids':extra,'basis':'Verified same-caller access to system LSASS'})
            nodes.append(node)
        return report.model_copy(update={'timeline':nodes})

    def _corroborate(self, report, evidence):
        seen = set(evidence)
        def lookup(**arguments):
            value=json.loads(self._execute_call('get_action_evidence',json.dumps(arguments),evidence,
                self.settings.max_steps+1,seen,set()))
            if 'error' in value:
                raise ValueError(value['error'])
            ids=[r['log_id'] for r in value['records']]+value['previously_returned_log_ids']
            return [evidence[key].model_dump() for key in ids]
        result,details=expand_evidence(report,evidence,lookup)
        self.trace['corroboration'] = details
        return result

    def _audit_evidence(self, client, report, evidence):
        if report.verdict != 'malicious':
            return report
        rows = candidates(report,evidence)
        if not rows:
            return report
        audit = {'candidate_ids':[row.log_id for row in rows], 'status':'started'}
        self.trace['evidence_audit'] = audit
        try:
            try:
                response=self._complete(client,review_messages(report,rows),'evidence_audit',1,
                                        response_format={'type':'json_object'})
            except APIStatusError as exc:
                if exc.status_code not in {400,422}:
                    raise
                response=self._complete(client,review_messages(report,rows),'evidence_audit',1)
            content=(response.choices[0].message.content or '').strip()
            audit['response']=content
            fence=JSON_FENCE.fullmatch(content)
            reviewed=AuditResult.model_validate_json(fence[1] if fence else content)
            updated,changes=apply_review(report,rows,reviewed)
            self._verify_report(updated,evidence)
        except (ValueError,APIError,httpx.TransportError,IncompleteStreamError) as exc:
            audit.update(status='failed',error_type=type(exc).__name__)
            return report
        audit.update(status='accepted',decisions=reviewed.model_dump()['decisions'],additions=changes)
        return updated

    def _report_context(self, messages, evidence):
        """Rebuild the report input from observed evidence, without query history.

        Keep every fetched record and every distinct aggregate. Raw payloads are
        included only when they were actually requested during investigation.
        The feature is experimental and off by default pending paired evaluation.
        """
        raw_ids = set()
        groups = {}
        for item in self._tool_trace:
            arguments = item.get('arguments') or {}
            if item['tool'] == 'get_log_by_id':
                raw_ids.add(arguments.get('log_id'))
            elif item['tool'] == 'get_logs_by_ids':
                raw_ids.update(arguments.get('log_ids', []))
        for message in messages:
            if message.get('role') != 'tool':
                continue
            try:
                data = json.loads(message.get('content', ''))
            except (ValueError, TypeError):
                continue
            if isinstance(data, dict) and 'groups' in data:
                key = json.dumps(data['groups'], sort_keys=True, ensure_ascii=False)
                groups[key] = data['groups']
        packet = {'records': [_tool_context(record.model_dump(), include_raw=key in raw_ids)
                              for key, record in evidence.items()], 'aggregates': list(groups.values())}
        first_user = next(message for message in messages if message.get('role') == 'user')
        compact = [messages[0], first_user, {'role': 'user', 'content': json.dumps(packet, ensure_ascii=False)}]
        self.trace['report_context'] = {
            'mode': 'evidence_packet', 'records': len(evidence), 'raw_records': len(raw_ids & evidence.keys()),
            'history_bytes': len(json.dumps(messages, ensure_ascii=False).encode('utf-8')),
            'packet_bytes': len(json.dumps(compact, ensure_ascii=False).encode('utf-8')),
        }
        return compact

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
