"""Conservative causal ordering of already selected evidence, without adding logs."""

from __future__ import annotations

from datetime import timedelta
import heapq

from .schema import AttackChainReport, LogRecord, parse_timestamp

SKEW = timedelta(seconds=5)
ACTIVITY_EVENTS = {"3", "5", "17", "18", "22"}


def order_report(report: AttackChainReport, evidence: dict[str, LogRecord]) -> AttackChainReport:
    """Order same-instance creations before activity when clock skew is <= 5s.

    No inference is made from process names or PIDs. Only cited GUID-bearing
    Sysmon records with coordinates matching a node establish causal edges.
    All nodes, labels, timestamps and references survive; only order, indices,
    and a missing clock-skew explanation can change. Cycles are left untouched.
    """
    nodes = report.timeline
    if len(nodes) < 2:
        return report
    times = [parse_timestamp(node.timestamp) for node in nodes]
    creations: dict[tuple[str, str], set[int]] = {}
    activities: dict[tuple[str, str], set[int]] = {}
    for index, node in enumerate(nodes):
        for log_id in node.supporting_log_ids:
            row = evidence.get(log_id)
            if (row is None or not row.process_guid or row.host != node.host
                    or parse_timestamp(row.timestamp) != times[index]
                    or (row.channel or '').casefold() != 'microsoft-windows-sysmon/operational'):
                continue
            key = (row.host, row.process_guid.strip().casefold())
            if row.event_id == '1':
                creations.setdefault(key, set()).add(index)
            elif row.event_id in ACTIVITY_EVENTS:
                activities.setdefault(key, set()).add(index)
    edges = [set() for _ in nodes]
    indegree = [0 for _ in nodes]
    notes = {}
    for key, starts in creations.items():
        for start in starts:
            for activity in activities.get(key, ()):
                delta = times[start] - times[activity]
                if start == activity or delta > SKEW:
                    continue
                if activity not in edges[start]:
                    edges[start].add(activity)
                    indegree[activity] += 1
                if delta > timedelta(0):
                    notes[activity] = f"同一进程 GUID 的活动时间早于创建 {delta.total_seconds():g} 秒；保留原始时间，按创建后活动排序。"
    # Preserve ordering of events on each host when their separation exceeds
    # the accepted skew. This prevents a local repair causing a larger inversion.
    for first, node in enumerate(nodes):
        for second, other in enumerate(nodes):
            if node.host == other.host and times[second] - times[first] > SKEW:
                if second not in edges[first]:
                    edges[first].add(second)
                    indegree[second] += 1
    ready = [i for i, count in enumerate(indegree) if count == 0]
    heapq.heapify(ready)
    order = []
    while ready:
        index = heapq.heappop(ready)
        order.append(index)
        for target in sorted(edges[index]):
            indegree[target] -= 1
            if indegree[target] == 0:
                heapq.heappush(ready, target)
    if len(order) != len(nodes):
        return report
    repaired = [nodes[index].model_copy(update={
        'step_index': step,
        'clock_skew_note': nodes[index].clock_skew_note or notes.get(index),
    }) for step, index in enumerate(order, 1)]
    return report.model_copy(update={'timeline': repaired})
