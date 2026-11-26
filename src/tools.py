"""OpenAI function definitions and per-investigation tool dispatch."""

from __future__ import annotations

from typing import cast

from openai.types.chat import ChatCompletionToolParam
from pydantic import Field

from .log_engine import LogEngine, LogRow
from .schema import NonEmptyStr, StrictModel


class TimeWindowArguments(StrictModel):
    host: NonEmptyStr
    center_time: NonEmptyStr = Field(description="ISO 8601 datetime from a known record")
    minutes_before: int = Field(default=10, ge=0, le=1440)
    minutes_after: int = Field(default=10, ge=0, le=1440)


class ProcessTreeArguments(StrictModel):
    host: NonEmptyStr
    process_name: NonEmptyStr


class SearchArguments(StrictModel):
    keyword: NonEmptyStr


class LogIdArguments(StrictModel):
    log_id: NonEmptyStr


TOOL_DEFINITIONS: dict[str, tuple[type[StrictModel], str]] = {
    "query_time_window": (TimeWindowArguments, "Find logs from one host around a known timestamp."),
    "get_process_tree": (ProcessTreeArguments, "Find events for a process or its direct children on a host."),
    "search_entity_across_hosts": (SearchArguments, "Find a literal keyword across local logs from all hosts."),
    "get_log_by_id": (LogIdArguments, "Retrieve a log with an exact log_id."),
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

    def execute_tool(self, name: str, arguments: dict[str, object]) -> list[LogRow]:
        if name not in TOOL_DEFINITIONS:
            raise ValueError(f"unknown tool: {name}")
        arguments_model, _ = TOOL_DEFINITIONS[name]
        validated = arguments_model.model_validate(arguments)
        if isinstance(validated, TimeWindowArguments):
            return self.log_engine.query_time_window(
                validated.host, validated.center_time, validated.minutes_before, validated.minutes_after
            )
        if isinstance(validated, ProcessTreeArguments):
            return self.log_engine.get_process_tree(validated.host, validated.process_name)
        if isinstance(validated, SearchArguments):
            return self.log_engine.search_entity_across_hosts(validated.keyword)
        return self.log_engine.get_log_by_id(cast(LogIdArguments, validated).log_id)
