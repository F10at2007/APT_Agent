"""Score reports against evidence and fixed OTRF investigation expectations."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from statistics import mean

import duckdb
from pydantic import BaseModel, Field, TypeAdapter

ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    sys.path.insert(0, str(ROOT))

from main import main as investigate
from src.agent import APTHunterAgent
from src.log_engine import LogEngine
from src.schema import AttackChainReport, InitialAlert, LogRecord, parse_timestamp
from src.sigma_scanner import SigmaScanner

CASES_PATH = ROOT / "eval" / "cases.json"
RULES_PATH = ROOT / "data" / "sigma_rules"
RESULTS_PATH = ROOT / "eval" / "results"


class ExpectedEvent(BaseModel):
    channel: str
    event_id: str


class Case(BaseModel):
    id: str
    log_path: Path
    report_path: Path
    rule_name: str
    anchor_log_id: str
    expected_hosts: list[str] = Field(min_length=1)
    expected_entities: list[str] = Field(min_length=1)
    expected_channels: list[str] = Field(min_length=1)
    expected_events: list[ExpectedEvent] = Field(min_length=1)
    mitre_candidates: set[str] = Field(min_length=1)
    max_validation_retries: int = Field(ge=0)


class Usage(BaseModel):
    total_tokens: int = Field(ge=0)


class ModelRequest(BaseModel):
    phase: str
    duration_ms: float = Field(ge=0, allow_inf_nan=False)
    usage: Usage | None = None
    error_type: str | None = None
    finish_reason: str | None = None
    context_limit: bool = False


class Trace(BaseModel):
    initial_alert: InitialAlert
    report: AttackChainReport
    model_requests: list[ModelRequest] = Field(min_length=1)
    validation_retries: list[str]


@dataclass
class Score:
    reference_hit: float
    coordinate_hit: float
    host_recall: float
    entity_recall: float
    channel_coverage: float
    event_coverage: float
    mitre_reasonable: float
    request_seconds: float
    tokens: int | None
    validation_retries: int
    request_retries: int
    issues: list[str]


def resolve_alert(case: Case, engine: LogEngine) -> InitialAlert:
    for alert in SigmaScanner(RULES_PATH).scan(engine):
        if alert.rule_name == case.rule_name and alert.matched_log_id == case.anchor_log_id:
            return alert
    raise ValueError(f"Ground-truth alert did not match {case.rule_name!r} at {case.anchor_log_id!r}")


def _recall(expected: list[str], observed: set[str], label: str, issues: list[str]) -> float:
    missing = [value for value in expected if value.casefold() not in observed]
    if missing:
        issues.append(f"Missing {label}: {', '.join(missing)}")
    return (len(expected) - len(missing)) / len(expected)


def score_report(case: Case, engine: LogEngine, report: AttackChainReport, trace: Trace) -> Score:
    issues: list[str] = []
    references = [log_id for node in report.timeline for log_id in node.supporting_log_ids]
    unique_ids = list(dict.fromkeys(references))
    evidence: dict[str, LogRecord] = {}
    batch_size = engine.max_query_limit
    for offset in range(0, len(unique_ids), batch_size):
        for row in engine.get_logs_by_ids(unique_ids[offset:offset + batch_size]):
            record = LogRecord.model_validate(row)
            evidence[record.log_id] = record
    missing_ids = set(unique_ids) - evidence.keys()
    if missing_ids:
        issues.append(f"Unknown log IDs: {', '.join(sorted(missing_ids))}")
    try:
        APTHunterAgent._verify_report(report, evidence)
    except ValueError as exc:
        issues.append(str(exc))

    anchored = [
        node for node in report.timeline if any(
            log_id in evidence and evidence[log_id].host == node.host
            and parse_timestamp(evidence[log_id].timestamp) == parse_timestamp(node.timestamp)
            for log_id in node.supporting_log_ids
        )
    ]
    cited = {
        log_id: evidence[log_id]
        for node in anchored for log_id in node.supporting_log_ids if log_id in evidence
    }
    if case.anchor_log_id not in cited:
        issues.append("Report omits the investigation anchor")
    verified_hosts = {node.host for node in anchored}.intersection(report.affected_hosts)
    report_text = "\n".join([
        report.incident_summary,
        *(f"{node.stage}\n{node.description}" for node in anchored),
    ]).casefold()
    source_text = "\n".join(
        value for row in cited.values() for value in row.model_dump().values() if value is not None
    ).casefold()
    observed_entities = {
        entity.casefold() for entity in case.expected_entities
        if entity.casefold() in report_text and entity.casefold() in source_text
    }
    observed_channels = {row.channel.casefold() for row in cited.values() if row.channel}
    observed_events = {
        f"{row.channel}/{row.event_id}".casefold() for row in cited.values() if row.channel and row.event_id
    }
    codes = [node.mitre_technique for node in report.timeline if node.mitre_technique is not None]
    unexpected_codes = set(codes) - case.mitre_candidates
    if not codes:
        issues.append("Report assigns no MITRE technique")
    elif unexpected_codes:
        issues.append(f"Unexpected MITRE codes: {', '.join(sorted(unexpected_codes))}")

    anchor = engine.get_log_by_id(case.anchor_log_id)
    actual_alert = trace.initial_alert
    if (actual_alert.matched_log_id != case.anchor_log_id or actual_alert.rule_name != case.rule_name
            or not anchor or actual_alert.host != anchor[0]["host"]
            or parse_timestamp(actual_alert.timestamp) != parse_timestamp(anchor[0]["timestamp"])):
        issues.append("Trace alert differs from the ground-truth anchor")
    if trace.report != report:
        issues.append("Trace and report JSON disagree")
    if not any(request.phase == "finalize" and not request.error_type for request in trace.model_requests):
        issues.append("Trace has no successful finalize request")
    if any(request.finish_reason == "length" or request.context_limit
           for request in trace.model_requests):
        issues.append("Trace shows a context or output length limit")
    validation_retries = len(trace.validation_retries)
    if validation_retries > case.max_validation_retries:
        issues.append(f"Validation retries exceed limit ({validation_retries}/{case.max_validation_retries})")
    completed = [request for request in trace.model_requests if not request.error_type]
    tokens = (
        sum(request.usage.total_tokens for request in completed if request.usage is not None)
        if completed and all(request.usage is not None for request in completed) else None
    )
    return Score(
        reference_hit=sum(log_id in evidence for log_id in references) / max(len(references), 1),
        coordinate_hit=len(anchored) / max(len(report.timeline), 1),
        host_recall=_recall(case.expected_hosts, {host.casefold() for host in verified_hosts}, "hosts", issues),
        entity_recall=_recall(case.expected_entities, observed_entities, "entities", issues),
        channel_coverage=_recall(case.expected_channels, observed_channels, "channels", issues),
        event_coverage=_recall([f"{event.channel}/{event.event_id}" for event in case.expected_events],
                              observed_events, "events", issues),
        mitre_reasonable=sum(code in case.mitre_candidates for code in codes) / max(len(codes), 1),
        request_seconds=sum(request.duration_ms for request in trace.model_requests) / 1000,
        tokens=tokens,
        validation_retries=validation_retries,
        request_retries=sum(request.error_type is not None for request in trace.model_requests),
        issues=issues,
    )


def run_case(case: Case, *, live: bool) -> Score:
    log_path = ROOT / case.log_path
    report_path = ROOT / case.report_path
    if live:
        with LogEngine(log_path) as engine:
            alert = resolve_alert(case, engine)
        RESULTS_PATH.mkdir(parents=True, exist_ok=True)
        output = RESULTS_PATH / f"report_{case.id}.md"
        if investigate(["--log-path", str(log_path), "--alert", alert.model_dump_json(), "--output", str(output)]):
            raise ValueError("Live investigation failed")
        report_path = output.with_suffix(".json")
    report = AttackChainReport.model_validate_json(report_path.read_text(encoding="utf-8"))
    trace = Trace.model_validate_json(report_path.with_suffix(".trace.json").read_text(encoding="utf-8"))
    with LogEngine(log_path) as engine:
        if not live:
            resolve_alert(case, engine)
        return score_report(case, engine, report, trace)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--offline", action="store_true", help="Score existing reports without a model request")
    mode.add_argument("--live", action="store_true", help="Investigate each case through the configured main CLI")
    parser.add_argument("--case", help="Run a single case ID")
    args = parser.parse_args(argv)
    cases = TypeAdapter(list[Case]).validate_json(CASES_PATH.read_text(encoding="utf-8"))
    cases = [case for case in cases if args.case is None or case.id == args.case]
    if not cases:
        parser.error(f"No matching eval case: {args.case!r}")

    scores: dict[str, Score] = {}
    errors: dict[str, str] = {}
    for case in cases:
        try:
            scores[case.id] = run_case(case, live=args.live)
        except (OSError, ValueError, duckdb.Error) as exc:
            errors[case.id] = str(exc)

    metrics = ("reference_hit", "coordinate_hit", "host_recall", "entity_recall", "channel_coverage",
               "event_coverage", "mitre_reasonable")
    print("| Case | References | Coordinates | Hosts | Entities | Channels | Events | MITRE | Model s | Tokens | Validation retries | Request retries | Result |")
    print("|" + "---|" * 13)
    for case in cases:
        score = scores.get(case.id)
        if score is None:
            print(f"| {case.id} |" + " — |" * 11 + " ERROR |")
            continue
        values = " | ".join(f"{getattr(score, metric):.1%}" for metric in metrics)
        tokens = score.tokens if score.tokens is not None else "—"
        status = "FAIL" if score.issues else "PASS"
        print(f"| {case.id} | {values} | {score.request_seconds:.2f} | {tokens} | "
              f"{score.validation_retries} | {score.request_retries} | {status} |")
    passed = sum(not score.issues for score in scores.values())
    if scores:
        values = " | ".join(f"{mean(getattr(score, metric) for score in scores.values()):.1%}" for metric in metrics)
        seconds = sum(score.request_seconds for score in scores.values())
        tokens = sum(score.tokens or 0 for score in scores.values()) if all(score.tokens is not None for score in scores.values()) else "—"
        validation = sum(score.validation_retries for score in scores.values())
        retries = sum(score.request_retries for score in scores.values())
        print(f"| Summary ({len(scores)}/{len(cases)} scored) | {values} | {seconds:.2f} | {tokens} | "
              f"{validation} | {retries} | {passed}/{len(cases)} |")
    for case_id, score in scores.items():
        for issue in score.issues:
            print(f"[{case_id}] {issue}")
    for case_id, error in errors.items():
        print(f"[{case_id}] {error}")
    return int(passed != len(cases))


if __name__ == "__main__":
    raise SystemExit(main())
