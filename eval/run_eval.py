"""Score reports against evidence and fixed OTRF investigation expectations."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from statistics import mean
from typing import Annotated, Literal

import duckdb
from pydantic import BaseModel, Field, TypeAdapter

ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    sys.path.insert(0, str(ROOT))

from main import main as investigate
from src.agent import APTHunterAgent
from src.attack_taxonomy import TacticId, validate_technique_tactic
from src.log_engine import LogEngine
from src.schema import AttackChainReport, EvidenceNode, InitialAlert, LogRecord, parse_timestamp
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
    alert_path: Path | None = None
    expected_verdict: Literal["malicious", "benign", "inconclusive"] = "malicious"
    expected_tactics: list[TacticId] = Field(default_factory=list)
    expected_attack_log_ids: list[str] | None = None
    expected_hosts: list[str] = Field(default_factory=list)
    expected_entities: list[str] = Field(default_factory=list)
    expected_channels: list[str] = Field(default_factory=list)
    expected_events: list[ExpectedEvent] = Field(default_factory=list)
    expected_mitre: list[Annotated[list[str], Field(min_length=1)]] = Field(default_factory=list)
    forbidden_mitre: list[str] = Field(default_factory=list)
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


class EvalNode(EvidenceNode):
    # Read legacy labels so malformed values can be scored and reported explicitly.
    mitre_technique: str | None = None


class EvalReport(AttackChainReport):
    timeline: list[EvalNode]


class Trace(BaseModel):
    initial_alert: InitialAlert
    report: EvalReport
    model_requests: list[ModelRequest] = Field(min_length=1)
    validation_retries: list[str]


@dataclass
class Score:
    verdict: str
    tactic_f1: float
    attack_log_precision: float | None
    attack_log_recall: float | None
    attack_log_score: float
    attack_chain_score: float
    competition_score: float
    reference_hit: float
    coordinate_hit: float
    host_recall: float
    entity_recall: float
    channel_coverage: float
    event_coverage: float
    mitre_recall: float
    extra_mitre: list[str]
    causal_warnings: list[str]
    request_seconds: float
    tokens: int | None
    validation_retries: int
    request_retries: int
    issues: list[str]
    attack_log_metric: str = "coverage_proxy"


def resolve_alert(case: Case, engine: LogEngine) -> InitialAlert:
    if case.alert_path is not None:
        alert = InitialAlert.model_validate_json((ROOT / case.alert_path).read_text(encoding="utf-8"))
        records = engine.get_log_by_id(case.anchor_log_id)
        if (alert.rule_name != case.rule_name or alert.matched_log_id != case.anchor_log_id or not records
                or alert.host != records[0]["host"]
                or parse_timestamp(alert.timestamp) != parse_timestamp(records[0]["timestamp"])):
            raise ValueError("Manual anchor differs from the case or source record")
        return alert
    for alert in SigmaScanner(RULES_PATH).scan(engine):
        if alert.rule_name == case.rule_name and alert.matched_log_id == case.anchor_log_id:
            return alert
    raise ValueError(f"Ground-truth alert did not match {case.rule_name!r} at {case.anchor_log_id!r}")


def _recall(expected: list[str], observed: set[str], label: str, issues: list[str]) -> float:
    missing = [value for value in expected if value.casefold() not in observed]
    if missing:
        issues.append(f"Missing {label}: {', '.join(missing)}")
    return 1 - len(missing) / max(len(expected), 1)


def _causal_diagnostics(
    timeline: Sequence[EvidenceNode], evidence: dict[str, LogRecord],
) -> tuple[list[str], float]:
    by_process: dict[tuple[str, str], list[tuple[int, datetime, LogRecord]]] = {}
    for node in timeline:
        timestamp = parse_timestamp(node.timestamp)
        for log_id in dict.fromkeys(node.supporting_log_ids):
            row = evidence.get(log_id)
            if (row and row.process_guid and row.host == node.host
                    and row.event_id in {"1", "3", "22", "5"}
                    and parse_timestamp(row.timestamp) == timestamp):
                key = (row.host, row.process_guid.strip().casefold())
                if key[1]:
                    by_process.setdefault(key, []).append((node.step_index, timestamp, row))

    warnings = []
    pairs, inversions = set(), set()
    for (host, guid), events in by_process.items():
        for creation_step, creation_time, creation in events:
            if creation.event_id != "1":
                continue
            for event_step, event_time, event in events:
                if event.event_id == "1":
                    continue
                pair = (creation_step, event_step)
                pairs.add(pair)
                if creation_step > event_step:
                    inversions.add(pair)
                if creation_step > event_step or creation_time > event_time:
                    reasons = []
                    if creation_step > event_step:
                        reasons.append("timeline order")
                    if creation_time > event_time:
                        reasons.append(f"log timestamps differ by {(creation_time - event_time).total_seconds():g}s")
                    warnings.append(
                        f"{host} {creation.process_name or creation.image or guid} ({guid}): "
                        f"EventID 1 step {creation_step} ({creation.log_id}) follows "
                        f"EventID {event.event_id} step {event_step} ({event.log_id}) in {' and '.join(reasons)}"
                    )
    return list(dict.fromkeys(warnings)), 1 - len(inversions) / max(len(pairs), 1)


def _f1(true_positives: int, expected: int, predicted: int) -> float:
    return 2 * true_positives / (expected + predicted) if expected + predicted else 1.0


def score_report(case: Case, engine: LogEngine, report: AttackChainReport, trace: Trace) -> Score:
    issues: list[str] = []
    if report.verdict != case.expected_verdict:
        issues.append(f"Expected verdict {case.expected_verdict}, got {report.verdict}")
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
        APTHunterAgent._verify_report(report, evidence, require_tactics="verdict" in report.model_fields_set)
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
    if case.expected_verdict == "malicious" and case.anchor_log_id not in cited:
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
    codes = {node.mitre_technique for node in report.timeline if node.mitre_technique}
    invalid_codes = {code for code in codes if not re.fullmatch(r"T[0-9]{4}(\.[0-9]{3})?", code)}
    forbidden_codes = codes.intersection(case.forbidden_mitre)
    if invalid_codes:
        issues.append(f"Malformed MITRE codes: {', '.join(sorted(invalid_codes))}")
    if forbidden_codes:
        issues.append(f"Forbidden MITRE codes: {', '.join(sorted(forbidden_codes))}")
    valid_codes = codes - invalid_codes - forbidden_codes
    missing_groups = [" / ".join(group) for group in case.expected_mitre if not valid_codes.intersection(group)]
    if missing_groups:
        issues.append(f"Missing MITRE groups: {', '.join(missing_groups)}")

    expected_tactics = set(case.expected_tactics)
    reported_tactics = {node.tactic_id for node in report.timeline if node.tactic_id}
    verified_tactics = {
        node.tactic_id for node in anchored
        if node.tactic_id and all(log_id in evidence for log_id in node.supporting_log_ids)
        and validate_technique_tactic(node.mitre_technique, node.tactic_id)
        and (node.mitre_technique is None or node.mitre_technique in valid_codes)
    }
    missing_tactics = expected_tactics - verified_tactics
    if missing_tactics:
        issues.append("Missing evidence-backed tactics: " + ", ".join(sorted(missing_tactics)))

    host_recall = _recall(case.expected_hosts, {host.casefold() for host in verified_hosts}, "hosts", issues)
    entity_recall = _recall(case.expected_entities, observed_entities, "entities", issues)
    channel_coverage = _recall(case.expected_channels, observed_channels, "channels", issues)
    event_coverage = _recall([f"{event.channel}/{event.event_id}" for event in case.expected_events],
                             observed_events, "events", issues)
    mitre_recall = 1 - len(missing_groups) / max(len(case.expected_mitre), 1)
    coordinate_hit = len(anchored) / max(len(report.timeline), 1)
    reference_hit = sum(log_id in evidence for log_id in references) / max(len(references), 1)
    warnings, causal_factor = _causal_diagnostics(anchored, evidence)
    log_precision = log_recall = None
    if case.expected_attack_log_ids is not None:
        expected_ids = set(case.expected_attack_log_ids)
        true_positives = len(expected_ids & cited.keys())
        log_precision = true_positives / len(unique_ids) if unique_ids else float(not expected_ids)
        log_recall = true_positives / len(expected_ids) if expected_ids else 1.0
    if case.expected_verdict == "benign":
        clean = report.verdict == "benign" and not (report.timeline or report.affected_hosts)
        if report.timeline or report.affected_hosts:
            issues.append(f"Benign case reports {len(unique_ids)} distinct attack logs and {len(report.affected_hosts)} hosts")
        tactic_f1 = attack_log_score = attack_chain_score = float(clean)
        if not report.timeline:
            reference_hit = coordinate_hit = 1.0
    else:
        tactic_f1 = _f1(len(expected_tactics & verified_tactics), len(expected_tactics), len(reported_tactics))
        if not expected_tactics and not reported_tactics:
            tactic_f1 = 0.0
        if case.expected_attack_log_ids is not None:
            attack_log_score = _f1(true_positives, len(expected_ids), len(unique_ids))
        else:
            evidence_precision = len(cited) / max(len(unique_ids), 1)
            attack_log_score = evidence_precision * mean((channel_coverage, event_coverage, entity_recall))
        # Each required MITRE group is an accepted set of labels for a core step.
        anchored_codes = {node.mitre_technique for node in anchored} & valid_codes
        step_coverage = sum(bool(anchored_codes.intersection(group)) for group in case.expected_mitre)
        step_coverage = step_coverage / len(case.expected_mitre) if case.expected_mitre else 1.0
        attack_chain_score = mean((step_coverage, entity_recall, host_recall)) * coordinate_hit * causal_factor

    anchor = engine.get_log_by_id(case.anchor_log_id)
    actual_alert = trace.initial_alert
    if (actual_alert.matched_log_id != case.anchor_log_id or actual_alert.rule_name != case.rule_name
            or not anchor or actual_alert.host != anchor[0]["host"]
            or parse_timestamp(actual_alert.timestamp) != parse_timestamp(anchor[0]["timestamp"])):
        issues.append("Trace alert differs from the ground-truth anchor")
    if trace.report.model_dump() != report.model_dump():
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
        verdict=report.verdict,
        tactic_f1=tactic_f1,
        attack_log_precision=log_precision,
        attack_log_recall=log_recall,
        attack_log_score=attack_log_score,
        attack_chain_score=attack_chain_score,
        competition_score=30 * tactic_f1 + 20 * attack_log_score + 50 * attack_chain_score,
        reference_hit=reference_hit,
        coordinate_hit=coordinate_hit,
        host_recall=host_recall,
        entity_recall=entity_recall,
        channel_coverage=channel_coverage,
        event_coverage=event_coverage,
        mitre_recall=mitre_recall,
        extra_mitre=sorted(valid_codes - {code for group in case.expected_mitre for code in group}),
        causal_warnings=warnings,
        request_seconds=sum(request.duration_ms for request in trace.model_requests) / 1000,
        tokens=tokens,
        validation_retries=validation_retries,
        request_retries=sum(request.error_type is not None for request in trace.model_requests),
        issues=issues,
        attack_log_metric="exact_f1" if case.expected_attack_log_ids is not None else "coverage_proxy",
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
    report = EvalReport.model_validate_json(report_path.read_text(encoding="utf-8"))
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
               "event_coverage", "mitre_recall", "tactic_f1", "attack_log_score", "attack_chain_score")
    print("| Case | Verdict | References | Coordinates | Hosts | Entities | Channels | Events | MITRE recall | "
          "TA F1 | Attack logs | Chain | Score | Model s | Tokens | Validation retries | Request retries | Result |")
    print("|" + "---|" * 18)
    for case in cases:
        score = scores.get(case.id)
        if score is None:
            print(f"| {case.id} |" + " — |" * 16 + " ERROR |")
            continue
        values = " | ".join(f"{getattr(score, metric):.1%}" for metric in metrics)
        tokens = score.tokens if score.tokens is not None else "—"
        status = "FAIL" if score.issues else "PASS"
        print(f"| {case.id} | {score.verdict} | {values} | {score.competition_score:.2f} | "
              f"{score.request_seconds:.2f} | {tokens} | "
              f"{score.validation_retries} | {score.request_retries} | {status} |")
    passed = sum(not score.issues for score in scores.values())
    if scores:
        values = " | ".join(f"{mean(getattr(score, metric) for score in scores.values()):.1%}" for metric in metrics)
        seconds = sum(score.request_seconds for score in scores.values())
        tokens = sum(score.tokens or 0 for score in scores.values()) if all(score.tokens is not None for score in scores.values()) else "—"
        validation = sum(score.validation_retries for score in scores.values())
        retries = sum(score.request_retries for score in scores.values())
        average = mean(score.competition_score for score in scores.values())
        print(f"| Summary ({len(scores)}/{len(cases)} scored) | — | {values} | {average:.2f} | {seconds:.2f} | {tokens} | "
              f"{validation} | {retries} | {passed}/{len(cases)} |")
    for case_id, score in scores.items():
        if score.attack_log_metric == "coverage_proxy":
            print(f"[{case_id}] Attack-log score is a coverage proxy: complete attack-log labels are not available.")
        for issue in score.issues:
            print(f"[{case_id}] {issue}")
        if score.extra_mitre:
            print(f"[{case_id}] Extra MITRE: {', '.join(score.extra_mitre)}")
        if score.attack_log_precision is not None and score.attack_log_recall is not None:
            print(f"[{case_id}] Exact attack-log precision / recall: "
                  f"{score.attack_log_precision:.1%} / {score.attack_log_recall:.1%}")
        for warning in score.causal_warnings:
            print(f"[{case_id}] Causal warning: {warning}")
    for case_id, error in errors.items():
        print(f"[{case_id}] {error}")
    return int(passed != len(cases))


if __name__ == "__main__":
    raise SystemExit(main())
