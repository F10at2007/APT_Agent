"""Plan, investigate, and reconcile batches of defensive Sigma alerts."""

from __future__ import annotations

import json
import ntpath
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from ipaddress import ip_address

from .agent import APTHunterAgent, SAME_HOST_SKEW
from .log_engine import LogEngine
from .schema import (
    AttackChainReport, ClusterAssessment, EvidenceNode, FoldedAlert, IncidentReport, InitialAlert, LogRecord,
    MultiIncidentReport, parse_timestamp,
)

DEDUP_WINDOW = timedelta(minutes=5)
CROSS_HOST_WINDOW = timedelta(minutes=10)
MAX_ANCHORS = 5
SEVERITY = {level: rank for rank, level in enumerate(
    ("critical", "high", "medium", "low", "informational", "unknown")
)}
CONFIDENCE = {"high": 0, "medium": 1, "low": 2}


class _DisjointSets:
    def __init__(self, size: int) -> None:
        self.parents = list(range(size))

    def find(self, index: int) -> int:
        while self.parents[index] != index:
            self.parents[index] = self.parents[self.parents[index]]
            index = self.parents[index]
        return index

    def union(self, first: int, second: int) -> None:
        a, b = sorted((self.find(first), self.find(second)))
        self.parents[b] = a

    def groups(self) -> list[list[int]]:
        groups: dict[int, list[int]] = {}
        for index in range(len(self.parents)):
            groups.setdefault(self.find(index), []).append(index)
        return list(groups.values())


def _records(engine: LogEngine, ids: Iterable[str]) -> dict[str, LogRecord]:
    unique = list(dict.fromkeys(ids))
    result = {}
    size = engine.max_query_limit
    for start in range(0, len(unique), size):
        for row in engine.get_logs_by_ids(unique[start:start + size]):
            record = LogRecord.model_validate(row)
            result[record.log_id] = record
    missing = set(unique) - result.keys()
    if missing:
        raise ValueError(f"Missing evidence log IDs: {', '.join(sorted(missing))}")
    return result


def _host(value: str) -> str:
    return value.casefold().rstrip(".")


def _guid(value: str | None) -> str:
    return (value or "").strip().casefold()


def _host_guid(row: LogRecord) -> tuple[str, str] | None:
    guid = _guid(row.process_guid)
    return (_host(row.host), guid) if guid else None


def _pid(value: str | None) -> str:
    value = (value or "").strip().lower()
    try:
        number = int(value, 16 if value.startswith("0x") else 10)
    except ValueError:
        return ""
    return str(number) if number > 0 else ""


def _alert_key(alert: InitialAlert) -> tuple[int, datetime, str, str, str]:
    return (SEVERITY.get(alert.severity.casefold(), SEVERITY["unknown"]),
            parse_timestamp(alert.timestamp), _host(alert.host), alert.rule_name, alert.matched_log_id)


def _fold(alerts: list[InitialAlert], records: dict[str, LogRecord]) -> list[FoldedAlert]:
    groups: list[list[InitialAlert]] = []
    active: dict[tuple[str, str, str, str], list[InitialAlert]] = {}
    for alert in sorted(alerts, key=lambda item: (_alert_key(item)[1], _alert_key(item))):
        row = records[alert.matched_log_id]
        if row.host != alert.host or parse_timestamp(row.timestamp) != parse_timestamp(alert.timestamp):
            raise ValueError("Sigma alert coordinates differ from the matched log")
        guid, pid = _guid(row.process_guid), _pid(row.pid)
        name = ntpath.basename((row.process_name or row.image or "").strip()).casefold()
        kind, identity = ("guid", guid) if guid else (("pid", pid) if pid else ("image", name))
        key = alert.rule_name, _host(alert.host), kind, identity
        group = active.get(key) if identity else None
        if group is None or parse_timestamp(alert.timestamp) - parse_timestamp(group[0].timestamp) > DEDUP_WINDOW:
            group = []
            groups.append(group)
            if identity:
                active[key] = group
        group.append(alert)
    return [FoldedAlert(
        alert=min(group, key=_alert_key), duplicate_count=len(group) - 1,
        folded_log_ids=list(dict.fromkeys(item.matched_log_id for item in group)),
    ) for group in groups]


def _ip(value: str) -> str | None:
    try:
        return str(ip_address(value))
    except ValueError:
        return None


def _aliases(row: LogRecord) -> set[str]:
    host = _host(row.host)
    if address := _ip(host):
        return {address}
    aliases = {host, host.split(".")[0]}
    if row.event_id == "3" and (row.channel or "").casefold().endswith("sysmon/operational"):
        # Only a directed Sysmon connection ties either endpoint to the event host.
        try:
            raw = json.loads(row.raw_msg)
        except ValueError:
            raw = None
        direction = str(raw.get("Initiated", "")).lower() if isinstance(raw, dict) else ""
        local = {"true": row.src_ip, "false": row.dst_ip}.get(direction)
        if local and (address := _ip(local)):
            aliases.add(address)
    return aliases


def _targets(row: LogRecord) -> set[str]:
    targets = set()
    for value in (row.dst_ip, row.command_line, row.query_name):
        for token in re.findall(r"[a-zA-Z0-9_.:-]+", value or ""):
            name = _host(token)
            host, separator, port = name.rpartition(":")
            if separator and ":" not in host and port.isdecimal():
                name = host
            targets.add(_ip(name) or name)
    return targets


def plan_alerts(engine: LogEngine, alerts: list[InitialAlert]) -> list[list[FoldedAlert]]:
    """Return priority-ordered clusters without making model requests."""
    records = _records(engine, (alert.matched_log_id for alert in alerts))
    return _plan_alerts(engine, alerts, records)


def _plan_alerts(
    engine: LogEngine, alerts: list[InitialAlert], records: dict[str, LogRecord],
) -> list[list[FoldedAlert]]:
    folded = _fold(alerts, records)
    rows = [records[item.alert.matched_log_id] for item in folded]
    times = [parse_timestamp(row.timestamp) for row in rows]
    hosts = [_host(row.host) for row in rows]
    pids = [{_pid(row.pid), _pid(row.parent_pid)} - {""} for row in rows]
    groups = _DisjointSets(len(rows))
    trees: dict[tuple[str, str], set[str]] = {}
    guid_owner: dict[tuple[str, str], int] = {}
    alias_hosts: dict[str, set[str]] = {}
    for row in records.values():
        for alias in _aliases(row):
            alias_hosts.setdefault(alias, set()).add(_host(row.host))

    for index, row in enumerate(rows):
        if key := _host_guid(row):
            if key not in trees:
                tree = engine.get_process_tree(row.host, process_guid=row.process_guid, limit=engine.max_query_limit)
                trees[key] = {key[1], _guid(row.parent_process_guid)} | {
                    _guid(related[field_name]) for related in tree
                    for field_name in ("process_guid", "parent_process_guid")
                    if _guid(related.get("process_guid"))
                }
            for guid in sorted(trees[key] - {""}):
                groups.union(index, guid_owner.setdefault((key[0], guid), index))

    target_hosts = [
        {next(iter(owners)) for alias in _targets(row) if len(owners := alias_hosts.get(alias, ())) == 1}
        for row in rows
    ]
    by_time = sorted(range(len(rows)), key=times.__getitem__)
    for position, first in enumerate(by_time):
        for next_position in range(position + 1, len(rows)):
            second = by_time[next_position]
            delta = times[second] - times[first]
            if delta > CROSS_HOST_WINDOW:
                break
            if hosts[first] == hosts[second]:
                related = delta <= DEDUP_WINDOW and bool(pids[first] & pids[second])
            else:
                related = hosts[second] in target_hosts[first] or hosts[first] in target_hosts[second]
            if related:
                groups.union(first, second)

    clusters = [
        sorted((folded[index] for index in members), key=lambda item: _alert_key(item.alert))
        for members in groups.groups()
    ]
    return sorted(clusters, key=lambda cluster: (
        _alert_key(cluster[0].alert)[0],
        min(parse_timestamp(item.alert.timestamp) for item in cluster),
        _alert_key(cluster[0].alert),
    ))


def _alert_identity(item: FoldedAlert) -> tuple[str, str]:
    return item.alert.rule_name, item.alert.matched_log_id


def _unique_alerts(alerts: Iterable[FoldedAlert]) -> list[FoldedAlert]:
    by_key = {}
    for item in alerts:
        by_key.setdefault(_alert_identity(item), item)
    return list(by_key.values())


@dataclass
class _Investigation:
    cluster_id: int
    alerts: list[FoldedAlert]
    report: AttackChainReport
    evidence: dict[str, LogRecord]
    trace: dict[str, object]
    absorbed: list[FoldedAlert] = field(default_factory=list)


def _coordinates(node: EvidenceNode) -> tuple[str, datetime]:
    return node.host, parse_timestamp(node.timestamp)


def _merge_nodes(
    nodes: Iterable[EvidenceNode], evidence: dict[str, LogRecord],
) -> list[EvidenceNode]:
    buckets: dict[tuple[str, datetime], list[tuple[set[str], list[EvidenceNode]]]] = {}
    for node in sorted(nodes, key=lambda item: -len(set(item.supporting_log_ids))):
        ids = set(node.supporting_log_ids)
        groups = buckets.setdefault(_coordinates(node), [])
        for superset, members in groups:
            if ids <= superset:
                members.append(node)
                break
        else:
            groups.append((ids, [node]))

    timeline = []
    for groups in buckets.values():
        for _, members in groups:
            best = sorted(members, key=lambda item: CONFIDENCE[item.confidence])
            classification = next((item for item in best if item.tactic_id),
                                  next((item for item in best if item.mitre_technique), best[0]))
            timeline.append(members[0].model_copy(update={
                "description": max((item.description for item in members), key=len),
                "confidence": best[0].confidence,
                "mitre_technique": classification.mitre_technique,
                "tactic_id": classification.tactic_id,
                "clock_skew_note": next((item.clock_skew_note for item in best if item.clock_skew_note), None),
            }))
    return _order_timeline(timeline, evidence)


def _order_timeline(nodes: list[EvidenceNode], evidence: dict[str, LogRecord]) -> list[EvidenceNode]:
    coordinates = [_coordinates(node) for node in nodes]
    creations: dict[int, set[tuple[str, str]]] = {}
    later_events: dict[int, set[tuple[str, str]]] = {}
    for index, node in enumerate(nodes):
        for log_id in node.supporting_log_ids:
            row = evidence[log_id]
            if (key := _host_guid(row)) and (row.host, parse_timestamp(row.timestamp)) == coordinates[index]:
                if row.event_id == "1":
                    creations.setdefault(index, set()).add(key)
                elif row.event_id in {"3", "5", "17", "18", "22"}:
                    later_events.setdefault(index, set()).add(key)

    order = sorted(range(len(nodes)), key=lambda index: (
        coordinates[index][1], coordinates[index][0], nodes[index].supporting_log_ids,
    ))
    for creation in sorted(creations, key=order.index):
        source = order.index(creation)
        host, timestamp = coordinates[creation]
        for position in range(source):
            event = order[position]
            if not (creations[creation] & later_events.get(event, set())) or event in creations:
                continue
            # Moving the creation may put it ahead of other events on the same host.
            previous = min(
                coordinates[index][1] for index in order[position:source]
                if index == event or coordinates[index][0] == host
            )
            if timestamp - previous <= SAME_HOST_SKEW:
                order.insert(position, order.pop(source))
                break
    return [
        nodes[index].model_copy(update={"step_index": step})
        for step, index in enumerate(order, start=1)
    ]


def _merge(investigations: list[_Investigation]) -> tuple[list[IncidentReport], list[dict[str, object]]]:
    groups = _DisjointSets(len(investigations))
    id_owner: dict[str, int] = {}
    guid_owner: dict[tuple[str, str], int] = {}
    for index, item in enumerate(investigations):
        for log_id, row in item.evidence.items():
            groups.union(index, id_owner.setdefault(log_id, index))
            if key := _host_guid(row):
                groups.union(index, guid_owner.setdefault(key, index))

    incidents, mapping = [], []
    for incident_id, members in enumerate(groups.groups(), start=1):
        sources = [investigations[index] for index in members]
        evidence = {key: row for item in sources for key, row in item.evidence.items()}
        if len(sources) == 1:
            report = sources[0].report
        else:
            report = AttackChainReport(
                incident_summary="\n\n".join(dict.fromkeys(item.report.incident_summary for item in sources)),
                verdict_rationale="\n\n".join(dict.fromkeys(
                    item.report.verdict_rationale for item in sources if item.report.verdict_rationale
                )) or None,
                timeline=_merge_nodes((node for item in sources for node in item.report.timeline), evidence),
                observations=[node.model_copy(update={'step_index':index}) for index,node in enumerate(
                    (node for item in sources for node in item.report.observations),1)],
                affected_hosts=list(dict.fromkeys(host for item in sources for host in item.report.affected_hosts)),
                unverified_hypotheses=list(dict.fromkeys(
                    value for item in sources for value in item.report.unverified_hypotheses
                )),
            )
        APTHunterAgent._verify_report(report, evidence)
        incidents.append(IncidentReport(
            incident_id=incident_id, report=report,
            trigger_alerts=_unique_alerts(alert for item in sources for alert in item.alerts),
            absorbed_alerts=_unique_alerts(alert for item in sources for alert in item.absorbed),
        ))
        mapping.append({"incident_id": incident_id, "cluster_ids": [item.cluster_id for item in sources]})
    return incidents, mapping


def _anchors(cluster: list[FoldedAlert]) -> list[InitialAlert]:
    unique = {}
    for item in cluster:
        unique.setdefault(item.alert.matched_log_id, item.alert)
    return list(unique.values())[:MAX_ANCHORS]


def investigate_alerts(
    engine: LogEngine, agent: APTHunterAgent, alerts: list[InitialAlert], max_incidents: int,
) -> tuple[MultiIncidentReport, dict[str, object]]:
    if max_incidents < 1:
        raise ValueError("max_incidents must be positive")
    records = _records(engine, (alert.matched_log_id for alert in alerts))
    clusters = _plan_alerts(engine, alerts, records)
    investigations: list[_Investigation] = []
    covered_log_ids: dict[str, int] = {}
    covered_host_guids: dict[tuple[str, str], int] = {}
    plan, skipped = [], []
    dismissed, inconclusive = [], []
    non_malicious_traces = []
    investigated = 0
    truncated = 0
    for cluster_id, cluster in enumerate(clusters, start=1):
        anchors = _anchors(cluster)
        details = {
            "cluster_id": cluster_id,
            "alerts": [item.model_dump(mode="json") for item in cluster],
            "anchor_log_ids": [alert.matched_log_id for alert in anchors],
        }
        plan.append(details)
        ids = [item.alert.matched_log_id for item in cluster]
        guid_keys = [_host_guid(records[log_id]) for log_id in ids]
        owners = None
        if all(log_id in covered_log_ids for log_id in ids):
            owners = [covered_log_ids[log_id] for log_id in ids]
        elif all(key is not None and key in covered_host_guids for key in guid_keys):
            owners = [covered_host_guids[key] for key in guid_keys if key is not None]
        if owners is not None:
            for item, owner in zip(cluster, owners, strict=True):
                investigations[owner].absorbed.append(item)
            details["status"] = "skipped"
            skipped.append({
                "cluster_id": cluster_id, "skipped_reason": "covered_by_existing_incident",
                "covered_by_cluster_ids": [investigations[owner].cluster_id for owner in sorted(set(owners))],
            })
            continue
        if investigated >= max_incidents:
            details["status"] = "truncated"
            truncated += 1
            continue
        details["status"] = "investigated"
        print(f"[Incident] 调查候选簇 {cluster_id}/{len(clusters)}，代表锚点 {len(anchors)} 条", flush=True)
        report = agent.run(anchors[0], extra_alerts=anchors[1:])
        investigated += 1
        if report.verdict != "malicious":
            details["status"] = "dismissed" if report.verdict == "benign" else "inconclusive"
            assessment = ClusterAssessment(cluster_id=cluster_id, report=report)
            (dismissed if report.verdict == "benign" else inconclusive).append(assessment)
            non_malicious_traces.append({"cluster_id": cluster_id, "verdict": report.verdict, "trace": agent.trace})
            continue
        evidence = _records(engine, (key for node in report.timeline for key in node.supporting_log_ids))
        for key, row in evidence.items():
            covered_log_ids.setdefault(key, len(investigations))
            if identity := _host_guid(row):
                covered_host_guids.setdefault(identity, len(investigations))
        investigations.append(_Investigation(cluster_id, cluster, report, evidence, agent.trace))

    incidents, mapping = _merge(investigations)
    cluster_to_incident = {key: item["incident_id"] for item in mapping for key in item["cluster_ids"]}
    batch = MultiIncidentReport(
        total_raw_alerts=len(alerts), folded_alert_count=sum(map(len, clusters)), cluster_count=len(clusters),
        investigated_count=investigated, skipped_covered_count=len(skipped),
        merged_count=len(investigations) - len(incidents), truncated_cluster_count=truncated, incidents=incidents,
        benign_dismissed_count=len(dismissed), dismissed_clusters=dismissed, inconclusive_clusters=inconclusive,
    )
    trace = {
        "statistics": batch.model_dump(exclude={"incidents", "dismissed_clusters", "inconclusive_clusters"}),
        "dismissed_clusters": [item for item in non_malicious_traces if item["verdict"] == "benign"],
        "inconclusive_clusters": [item for item in non_malicious_traces if item["verdict"] == "inconclusive"],
        "cluster_plan": plan,
        "skipped": [
            item | {"incident_ids": sorted({cluster_to_incident[key] for key in item["covered_by_cluster_ids"]})}
            for item in skipped
        ],
        "merge_mapping": mapping,
        "incidents": [
            item | {"investigations": [
                {"cluster_id": source.cluster_id, "trace": source.trace}
                for source in investigations if source.cluster_id in item["cluster_ids"]
            ]}
            for item in mapping
        ],
    }
    return batch, trace
