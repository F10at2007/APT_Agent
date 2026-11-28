"""OpenAI function definitions and per-investigation tool dispatch."""

from __future__ import annotations

from typing import Literal

from openai.types.chat import ChatCompletionToolParam
from pydantic import Field

from .log_engine import MAX_QUERY_LIMIT, LogEngine, LogGroups, LogRow
from .schema import NonEmptyStr, StrictModel, Timestamp


class FilterArguments(StrictModel):
    event_ids: list[NonEmptyStr] | None = None
    exclude_event_ids: list[NonEmptyStr] | None = None
    limit: int | None = Field(default=None, ge=1, le=MAX_QUERY_LIMIT)


class RangeArguments(FilterArguments):
    host: NonEmptyStr | None = None
    start_time: Timestamp | None = None
    end_time: Timestamp | None = None


class TimeWindowArguments(FilterArguments):
    host: NonEmptyStr
    center_time: Timestamp = Field(description="ISO 8601 datetime from a known record")
    minutes_before: int = Field(default=10, ge=0, le=1440)
    minutes_after: int = Field(default=10, ge=0, le=1440)
    direction: Literal["before", "after", "around"] = "around"
    offset: int = Field(default=0, ge=0)


class ProcessTreeArguments(FilterArguments):
    host: NonEmptyStr
    process_guid: NonEmptyStr | None = None
    pid: NonEmptyStr | None = None
    process_name: NonEmptyStr | None = None
    center_time: Timestamp | None = Field(default=None, description="Anchor time for PID lookups; required for GUID-less or reused PIDs")


class SearchArguments(RangeArguments):
    keyword: NonEmptyStr
    offset: int = Field(default=0, ge=0)


class FlowArguments(StrictModel):
    src_ip: NonEmptyStr | None = None
    dst_ip: NonEmptyStr | None = None
    src_port: NonEmptyStr | None = None
    dst_port: NonEmptyStr | None = None
    protocol: Literal["tcp", "udp", "icmp"] | None = None
    network_uid: NonEmptyStr | None = None
    center_time: Timestamp | None = None
    window_minutes: int = Field(default=5, ge=0, le=1440)
    offset: int = Field(default=0, ge=0)
    limit: int | None = Field(default=None, ge=1, le=MAX_QUERY_LIMIT)


class StructuredQueryArguments(RangeArguments):
    channel: NonEmptyStr | None = None
    user: NonEmptyStr | None = None
    process_name: NonEmptyStr | None = None
    parent_process: NonEmptyStr | None = None
    src_ip: NonEmptyStr | None = None
    dst_ip: NonEmptyStr | None = None
    src_port: NonEmptyStr | None = None
    dst_port: NonEmptyStr | None = None
    network_uid: NonEmptyStr | None = None
    target_filename: NonEmptyStr | None = None
    pipe_name: NonEmptyStr | None = None
    query_name: NonEmptyStr | None = None
    offset: int = Field(default=0, ge=0)


class BaselineArguments(StrictModel):
    host: NonEmptyStr | None = None
    start_time: Timestamp | None = None
    end_time: Timestamp | None = None
    limit: int | None = Field(default=None, ge=1, le=MAX_QUERY_LIMIT)


class LogIdArguments(StrictModel):
    log_id: NonEmptyStr


class SessionArguments(FilterArguments):
    log_id: NonEmptyStr
    window_minutes: int = Field(default=5, ge=1, le=60)
    offset: int = Field(default=0, ge=0)


class ExecutionContextArguments(StrictModel):
    log_id: NonEmptyStr
    history_minutes: int = Field(default=1440, ge=1, le=10080)
    exclusion_minutes: int = Field(default=5, ge=0, le=10079)
    limit: int = Field(default=5, ge=1, le=10)


class MemoryTargetArguments(StrictModel):
    log_id: NonEmptyStr
    lookback_minutes: int = Field(default=1440, ge=1, le=10080)
    limit: int = Field(default=20, ge=1, le=100)


class BatchLogIdArguments(StrictModel):
    log_ids: list[NonEmptyStr] = Field(min_length=1, max_length=MAX_QUERY_LIMIT)


class ActionEvidenceArguments(BatchLogIdArguments):
    limit: int = Field(default=100,ge=1,le=MAX_QUERY_LIMIT)


RAW_LOG_TOOLS = frozenset({"get_log_by_id", "get_logs_by_ids"})
QUERY_SIZE_GUIDANCE = (
    "Use a limit of 20–30 by default. Unless needed, exclude noisy Sysmon IDs 7, 10, 12 and 13 "
    "with exclude_event_ids."
)

TOOL_DEFINITIONS: dict[str, tuple[type[StrictModel], str]] = {
    "get_action_evidence": (ActionEvidenceArguments,
        "Find exact cross-channel process/service counterparts of known log IDs, including possible conflicting matches. "
        "Scans a bounded local neighborhood and returns complete identity matches or an error, never a truncated uniqueness claim. "
        "A match does not establish maliciousness; use only after reviewing the action."),
    "get_memory_target": (MemoryTargetArguments,
        "For an actual comsvcs MiniDump process log_id, retrieve target PID creation/termination records and same-caller "
        "Sysmon 10 access evidence. Resolves observed process identity without guessing PID 768 is LSASS. "
        "Target process creation and termination are context, not automatically attack records. Commands are never executed."),
    "inspect_execution": (ExecutionContextArguments,
        "Inspect one observed process: decode PowerShell EncodedCommand without execution and count prior Sysmon creations "
        "with the same host, image, parent and account, excluding the incident window. "
        "No automatic benign/malicious verdict. Sample IDs must be fetched before citation."),
    "summarize_logs": (
        RangeArguments, "Count logs by channel, host, event ID, process and destination IP. "
        "Call without filters on the first step to discover all hosts and channels (Sysmon, Security, System).",
    ),
    "query_time_window": (
        TimeWindowArguments, "Find nearest logs around or on either side of a timestamp. " + QUERY_SIZE_GUIDANCE,
    ),
    "get_process_tree": (
        ProcessTreeArguments, "Trace ancestors and descendants on a host. Prefer process_guid. "
        + QUERY_SIZE_GUIDANCE,
    ),
    "search_entity_across_hosts": (SearchArguments, "Find a literal keyword with optional host, time and event filters."),
    "query_logs": (StructuredQueryArguments, "Find log records using exact structured filters. Ports are strings."),
    "correlate_network_flow": (
        FlowArguments, "Find related Sysmon, Security and Zeek logs in either direction by Zeek UID or IP pair. "
        "Use a center time for IP-pair lookups and provide known ports to narrow the matches.",
    ),
    "profile_baselines": (
        BaselineArguments, "Group common and rare executions and destinations, unusual execution paths, and "
        "same-source failed-then-successful logons. Counts and sample IDs are leads. "
        "Fetch the records by ID to inspect and cite them.",
    ),
    "get_log_by_id": (LogIdArguments, "Retrieve raw text for one exact log_id."),
    "get_logon_session": (SessionArguments, "Find Security records with the anchor's same host, non-system logon ID and account SID. "
                          "Use 4624/4697/5140/5145 anchors to trace a session. Session membership alone does not prove maliciousness."),
    "get_logs_by_ids": (BatchLogIdArguments, "Retrieve raw text for a batch of exact log IDs."),
}

TOOLS_SCHEMA: list[ChatCompletionToolParam] = [
    {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": arguments_model.model_json_schema(),
        },
    }
    for name, (arguments_model, description) in TOOL_DEFINITIONS.items()
]


class LogTools:
    def __init__(self, log_engine: LogEngine) -> None:
        self.log_engine = log_engine

    def execute_tool(self, name: str, arguments: dict[str, object]) -> list[LogRow] | LogGroups:
        if name not in TOOL_DEFINITIONS:
            raise ValueError(f"unknown tool: {name}")
        arguments_model, _ = TOOL_DEFINITIONS[name]
        validated = arguments_model.model_validate(arguments)
        method = getattr(self.log_engine, name)
        return method(**validated.model_dump())
