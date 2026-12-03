"""Fold repeated detections and rank clusters of related defensive evidence."""
from collections import defaultdict

from .corroboration import account, flow_key


class _DisjointSets:
    """Union-find adapted from the original batch hunter."""

    def __init__(self, size):
        self.parents = list(range(size))

    def find(self, index):
        while self.parents[index] != index:
            self.parents[index] = self.parents[self.parents[index]]
            index = self.parents[index]
        return index

    def union(self, first, second):
        a, b = sorted((self.find(first), self.find(second)))
        self.parents[b] = a


def keys(row):
    host = row.canonical_host
    if host:
        for value in (row.process_guid, row.object_id, row.actor_id):
            if value:
                yield ("process", host, value), 900
        if row.pid:
            yield ("pid", host, row.pid), 15
        if row.ppid and row.action == "create":
            yield ("pid", host, row.ppid), 15
        for name, value in (("logon", row.logon_id), ("session", row.session_id)):
            if value and value not in {"0", "997", "998", "999", "-"}:
                yield (name, host, value), 3600
        if account(row.user) and row.src_ip:
            yield ("remote-account", host, account(row.user), row.src_ip), 90
    if flow := flow_key(row):
        yield ("flow", *flow), 8
    for value in [row.network_uid, *(row.network_links or [])]:
        if value:
            yield ("uid", value), 600
    for value in [row.file_uid, *(row.file_links or [])]:
        if value:
            yield ("file", value), 600


def cluster_alerts(alerts, max_clusters=2, *, strong_ids=frozenset(), diversify=False):
    active = sorted(alerts, key=lambda alert: (alert.row.ts or 0, alert.row.log_id))
    sets = _DisjointSets(len(active))
    latest = {}
    for index, alert in enumerate(active):
        if alert.row.ts is None:
            continue
        for key, window in keys(alert.row):
            previous = latest.get(key)
            if previous is not None and alert.row.ts - active[previous].row.ts <= window:
                sets.union(index, previous)
            latest[key] = index
    grouped = defaultdict(list)
    for index, alert in enumerate(active):
        grouped[sets.find(index)].append(alert)

    def priority(cluster):
        sources = {alert.row.source_type for alert in cluster}
        behaviors = {alert.row.action for alert in cluster}
        return (any(alert.row.log_id in strong_ids for alert in cluster),
                max(alert.score for alert in cluster) + min(4, len(sources)) + min(3, len(behaviors)))

    result = []
    deferred = []
    covered = set()
    had_confirmed = False
    for cluster in sorted(grouped.values(), key=priority, reverse=True):
        ranked = sorted(cluster, key=lambda alert: (alert.row.log_id not in strong_ids, -alert.score,
                                                    alert.row.log_id))
        confirmed = ranked[0].row.log_id in strong_ids
        if diversify and confirmed and had_confirmed:
            continue
        had_confirmed |= confirmed
        if not confirmed and ranked[0].score < 5:
            continue
        chosen = {}
        for alert in ranked:
            row = alert.row
            signature = (row.canonical_host, row.action, row.command or row.target or row.image,
                         row.network_uid or row.dst_ip)
            chosen.setdefault(signature, alert)
        anchors = list(chosen.values())[:10]
        hosts = {alert.row.canonical_host for alert in anchors}
        if diversify and (hosts <= covered or (not confirmed and ranked[0].score < 7)):
            deferred.append(anchors)
            continue
        result.append(anchors)
        covered.update(hosts)
        if len(result) == max_clusters:
            break
    return (result + deferred)[:max_clusters]
