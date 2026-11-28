"""Typed input and output contracts shared by the investigation modules."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints, WithJsonSchema

from .attack_taxonomy import TacticId

NonEmptyStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
TIMESTAMP_PATTERN = (
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}"
    r"(:[0-9]{2}(\.[0-9]{1,6})?)?(Z|[+-][0-9]{2}:[0-9]{2})?"
)


def parse_timestamp(value: str) -> datetime:
    """Parse an ISO 8601 datetime, interpreting a missing offset as UTC."""
    if not re.fullmatch(TIMESTAMP_PATTERN, value):
        raise ValueError("timestamp must be an ISO 8601 datetime")
    parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _validate_timestamp(value: str) -> str:
    parse_timestamp(value)
    return value


Timestamp = Annotated[
    str,
    AfterValidator(_validate_timestamp),
    WithJsonSchema({
        "type": "string", "pattern": f"^{TIMESTAMP_PATTERN}$",
        "examples": ["2025-01-01T00:02:00.123000+00:00"],
    }),
]


class StrictModel(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")


class LogRecord(StrictModel):
    log_id: NonEmptyStr
    timestamp: Timestamp
    host: NonEmptyStr
    event_id: str | None = None
    user: str | None = None
    process_name: str | None = None
    parent_process: str | None = None
    command_line: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    channel: str | None = None
    image: str | None = None
    parent_image: str | None = None
    share_name: str | None = None
    relative_target_name: str | None = None
    service_name: str | None = None
    process_guid: str | None = None
    parent_process_guid: str | None = None
    pid: str | None = None
    parent_pid: str | None = None
    target_image: str | None = None
    src_port: str | None = None
    dst_port: str | None = None
    pipe_name: str | None = None
    query_name: str | None = None
    target_filename: str | None = None
    network_uid: str | None = None
    protocol: str | None = None
    logon_id: str | None = None
    user_sid: str | None = None
    logon_type: str | None = None
    logon_role: str | None = None
    session_user: str | None = None
    raw_msg: str


class InitialAlert(StrictModel):
    rule_name: NonEmptyStr
    severity: NonEmptyStr
    matched_log_id: NonEmptyStr
    host: NonEmptyStr
    timestamp: Timestamp
    summary: NonEmptyStr


class EvidenceNode(StrictModel):
    step_index: int = Field(ge=1)
    stage: NonEmptyStr
    mitre_technique: Annotated[str, StringConstraints(pattern=r"^T[0-9]{4}(\.[0-9]{3})?$")] | None = None
    timestamp: Timestamp
    host: NonEmptyStr
    description: NonEmptyStr
    supporting_log_ids: list[NonEmptyStr] = Field(min_length=1)
    confidence: Literal["high", "medium", "low"]
    clock_skew_note: NonEmptyStr | None = None
    tactic_id: Annotated[TacticId, Field(strict=False)] | None = None


class AttackChainReport(StrictModel):
    incident_summary: NonEmptyStr
    affected_hosts: list[NonEmptyStr]
    timeline: list[EvidenceNode]
    observations: list[EvidenceNode] = Field(default_factory=list,
        description='Investigation observations, not confirmed attack steps or submitted attack evidence. '
                    'Host/time identify one representative cited record when an observation aggregates context.')
    unverified_hypotheses: list[NonEmptyStr]
    verdict: Literal["malicious", "benign", "inconclusive"] = "malicious"
    verdict_rationale: NonEmptyStr | None = None


class FoldedAlert(StrictModel):
    alert: InitialAlert
    duplicate_count: int = Field(ge=0)
    folded_log_ids: list[NonEmptyStr] = Field(min_length=1)


class IncidentReport(StrictModel):
    incident_id: int = Field(ge=1)
    report: AttackChainReport
    trigger_alerts: list[FoldedAlert] = Field(min_length=1)
    absorbed_alerts: list[FoldedAlert]


class ClusterAssessment(StrictModel):
    cluster_id: int = Field(ge=1)
    report: AttackChainReport


class MultiIncidentReport(StrictModel):
    total_raw_alerts: int = Field(ge=0)
    folded_alert_count: int = Field(ge=0)
    cluster_count: int = Field(ge=0)
    investigated_count: int = Field(ge=0)
    skipped_covered_count: int = Field(ge=0)
    merged_count: int = Field(ge=0)
    truncated_cluster_count: int = Field(ge=0)
    incidents: list[IncidentReport]
    benign_dismissed_count: int = Field(default=0, ge=0)
    dismissed_clusters: list[ClusterAssessment] = Field(default_factory=list)
    inconclusive_clusters: list[ClusterAssessment] = Field(default_factory=list)
