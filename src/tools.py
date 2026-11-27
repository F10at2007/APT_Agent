"""OpenAI function definitions and per-investigation tool dispatch."""

from __future__ import annotations

from typing import Literal

from openai.types.chat import ChatCompletionToolParam
from pydantic import Field

from .log_engine import MAX_QUERY_LIMIT, LogEngine, LogRow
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


class SearchArguments(RangeArguments):
    keyword: NonEmptyStr
    offset: int = Field(default=0, ge=0)


class LogIdArguments(StrictModel):
    log_id: NonEmptyStr


class BatchLogIdArguments(StrictModel):
    log_ids: list[NonEmptyStr] = Field(min_length=1, max_length=MAX_QUERY_LIMIT)


RAW_LOG_TOOLS = frozenset({"get_log_by_id", "get_logs_by_ids"})
Summary = dict[str, list[dict[str, str | int | None]]]
QUERY_SIZE_GUIDANCE = (
    "Use a limit of 20–30 by default. Unless needed, exclude noisy Sysmon IDs 7, 10, 12 and 13 "
    "with exclude_event_ids."
)

TOOL_DEFINITIONS: dict[str, tuple[type[StrictModel], str]] = {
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
    "get_log_by_id": (LogIdArguments, "Retrieve raw text for one exact log_id."),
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

    def execute_tool(self, name: str, arguments: dict[str, object]) -> list[LogRow] | Summary:
        if name not in TOOL_DEFINITIONS:
            raise ValueError(f"unknown tool: {name}")
        arguments_model, _ = TOOL_DEFINITIONS[name]
        validated = arguments_model.model_validate(arguments)
        method = getattr(self.log_engine, name)
        return method(**validated.model_dump())
