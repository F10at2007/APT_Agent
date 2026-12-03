"""Filter and complete incident evidence using the scene-local provenance graph."""

from collections import Counter, defaultdict
from dataclasses import replace
import re
import sys

from .corroboration import NETWORK_ACTIONS, account, expand, unique_termination
from .detection import WEB_ATTACK, basename, path
from .log_engine import INVALID_LOGON_IDS, ROUTINE_DEV_BINS, SYSTEM_ACCOUNTS, session_bootstrap
from .prediction import EvidenceNode
from .provenance import STRONG_EDGES
from .signals import PACKAGE_CHILD


ARTIFACT_EDGES = STRONG_EDGES | {"command_file_ref"}
HOST_PROCESS_EDGES = {"cross_pid_write_load", "writable_sideload"}
LINKS = ARTIFACT_EDGES | {"process", "effect", "termination", "session", "lateral"}
LOGIN = {"login", "session_open"}
ARGUMENT = re.compile(r"""(?:"[^"]*"|'[^']*'|[^\s]+)""")
OPTION = re.compile(r"^(--?[a-z][\w-]*|/[a-z][\w-]*)(?:[=:].*)?$", re.I)
INTERACTIVE = re.compile(r"\bLogonType=(?:2|10|11)\b", re.I)
ABSOLUTE_IMAGE = re.compile(r"^(?:[a-z]:)?/")
SYSTEM_IMAGE = re.compile(r"^(?:/(?:usr/)?s?bin/|[a-z]:/windows/system32/)")


def session_keys(row):
    return {(row.canonical_host, account(row.user), value)
            for value in (row.session_id, row.logon_id) if value not in INVALID_LOGON_IDS}


def novel_groups(graph, strong_ids=frozenset()):
    groups = defaultdict(set)
    for log_id, key in graph.session_keys.items():
        row = graph.rows[log_id]
        if (row.action == "create" and graph.rarity[log_id][1] == 1
                and basename(row.image).removesuffix(".exe") not in ROUTINE_DEV_BINS):
            groups[key].add(log_id)

    corroborated_ids = set(strong_ids)
    corroborated_ids.update(i for a, b, kind in graph._edge_set if kind in ARTIFACT_EDGES for i in (a, b))
    network = []
    for i, alert in graph.alerts.items():
        if alert.score >= 8:
            corroborated_ids.add(i)
            if i in graph.rows and alert.row.action in NETWORK_ACTIONS:
                network.append(i)
    # Observation edges include tuple matches as well as linked network and file UIDs.
    # Follow sensor-side records (e.g. a certificate through its connection) to endpoint logs.
    visited = set(network)
    while network:
        i = network.pop()
        if not graph.rows[i].source_type.startswith("zeek_"):
            continue
        for a, b, kind in graph.edges.get(i, ()):
            other = b if a == i else a
            if kind == "observation" and other not in visited and graph.rows[other].action in NETWORK_ACTIONS:
                visited.add(other)
                network.append(other)
    corroborated_ids.update(visited)
    hosts = {graph.rows[i].canonical_host for i in corroborated_ids if i in graph.rows
             and not graph.rows[i].source_type.startswith("zeek_")}

    eligible = {}
    for key, ids in groups.items():
        images = {path(graph.rows[i].image) for i in ids}
        unusual_path = any(ABSOLUTE_IMAGE.match(image) and not SYSTEM_IMAGE.match(image) for image in images)
        if len(images) >= 2 and (key[0] in hosts or (len(images) >= 3 and (
                unusual_path or any(i in graph.alerts and graph.alerts[i].score >= 4 for i in ids)))):
            eligible[key] = ids
    return eligible


def _template(row):
    tokens = ARGUMENT.findall(row.command.casefold())
    return tuple(match[1] if (match := OPTION.fullmatch(token)) else "*" for token in tokens[1:])


def _neighbors(graph, log_id):
    for a, b, kind in graph.edges.get(log_id, ()):
        if kind in LINKS or (kind == "observation" and
                all(graph.rows[i].action in NETWORK_ACTIONS for i in (a, b))):
            yield b if a == log_id else a, kind


def _bounded_closure(graph, core, blocked):
    visited = set(core) - blocked
    frontier = visited.copy()
    for _ in range(3):
        frontier = {other for i in frontier for other, _ in _neighbors(graph, i)} - visited - blocked
        visited.update(frontier)
    return visited


def _periodic_decoys(graph, core, check):
    families = defaultdict(list)
    for ordinal, row in enumerate(graph.rows.values()):
        if ordinal % 2048 == 0:
            check()
        if row.action == "create" and row.image and row.canonical_host:
            families[(row.canonical_host, path(row.image), _template(row))].append(row)
    blocked = set()
    for rows in families.values():
        # Two sensors can observe a single start. Prefer a process GUID and otherwise use PID/time.
        instances = {(r.process_guid or r.pid, round(r.ts)) for r in rows}
        if len(instances) < 3:
            continue
        kept = {r.log_id for r in rows if r.log_id in core or
                any(other in core for other, _ in _neighbors(graph, r.log_id))}
        for row in rows:
            if row.log_id in kept or any(mirror in kept for mirror in graph._mirrors.get(row.log_id, ())):
                continue
            blocked.add(row.log_id)
            effects = {other for other, kind in _neighbors(graph, row.log_id)
                       if kind in {"effect", "termination"} and other not in core}
            blocked.update(effects)
            blocked.update(other for i in effects for other, kind in _neighbors(graph, i)
                           if kind == "observation" and other not in core)
    return blocked


def incident_links(graph, selected, check=lambda: None):
    """Yield selected causal pairs, including short same-account sequences of distinct actions."""
    selected = selected & graph.rows.keys()
    accounts = defaultdict(list)
    for ordinal, i in enumerate(sorted(selected)):
        if ordinal % 256 == 0:
            check()
        row = graph.rows[i]
        for other, kind in _neighbors(graph, i):
            if other not in selected or other <= i:
                continue
            if kind in {"process", "session", "lateral"} or (
                    kind != "observation" and row.action != graph.rows[other].action):
                yield i, other
        user = account(row.user)
        if row.ts is not None and row.canonical_host and user not in SYSTEM_ACCOUNTS and not user.endswith("$"):
            accounts[row.canonical_host, user].append(row)
    for rows in accounts.values():
        rows.sort(key=lambda row: row.ts)
        for first, second in zip(rows, rows[1:]):
            if second.ts - first.ts <= 120 and first.action != second.action:
                yield first.log_id, second.log_id


def incident_components(graph, selected, *, group_hosts=False):
    groups = {i: i for i in selected}

    def root(i):
        while groups[i] != i:
            i = groups[i]
        return i

    if group_hosts:
        hosts = {}
        for i in selected:
            if i in graph.rows and (host := graph.rows[i].canonical_host):
                groups[i] = hosts.setdefault(host, i)
    for a, b in incident_links(graph, set(groups)):
        groups[root(a)] = root(b)
    components = {}
    for i in groups:
        components.setdefault(root(i), []).append(i)
    return list(components.values())


def resolve(graph, nodes, strong_ids, *, agreed=frozenset(), challenged=frozenset(), excluded=frozenset(), fallback=False,
            check=lambda: None, preceding_login_ids=frozenset()):
    if not nodes:
        return []
    strong_ids = strong_ids - excluded
    rows = graph.rows
    selected = {i for node in nodes for i in node.supporting_log_ids}
    missing = selected - rows.keys()
    engine = getattr(graph, "engine", None)
    extra_rows = {row.log_id: row for row in engine.by_ids(missing)} if missing and engine else {}
    groups = novel_groups(graph, strong_ids)
    artifacts = {i for a, b, kind in graph._edge_set if kind in ARTIFACT_EDGES for i in (a, b)}
    protected = _bounded_closure(graph, artifacts | strong_ids, set())
    disputed = set(challenged) - protected
    core = set(strong_ids) | set(getattr(graph, "high_lateral", ()))
    core.update(i for ids in groups.values() for i in ids)
    core.update(artifacts)
    core.update(i for i, row in rows.items() if row.action == "http" and
                WEB_ATTACK.search(row.target or row.command or row.detail))
    if not fallback:
        core.update(i for i in selected if i in graph.alerts and graph.alerts[i].score >= 8)
    core.difference_update(disputed | excluded)
    blocked = _periodic_decoys(graph, core, check) | excluded
    available = selected - blocked - disputed
    # A corroborated verdict can establish its own incident before host filtering.
    core.update(available & agreed)
    core.update(i for pair in incident_links(graph, available, check) for i in pair)
    allowed = _bounded_closure(graph, core, blocked)
    hosts = {rows[i].canonical_host for i in core if i in rows and
             not rows[i].source_type.startswith("zeek_")}
    for a, b, kind in graph._edge_set:
        if kind in {"lateral", "observation"} and a in allowed and b in allowed:
            hosts.update((rows[a].canonical_host, rows[b].canonical_host))
    rejected = {}
    result = []
    emitted = set()
    for node in nodes:
        keep = []
        for i in node.supporting_log_ids:
            if i in excluded:
                rejected[i] = "verifier_drop"
            elif i not in rows and i not in extra_rows:
                rejected[i] = "unknown_record"
            elif i in extra_rows:
                if i in blocked:
                    rejected[i] = "periodic"
                elif i in disputed:
                    rejected[i] = "skeptic_strong"
                elif (i in strong_ids or i in agreed or not core
                      or extra_rows[i].canonical_host in hosts or (fallback and node.confidence == "high")):
                    keep.append(i)
                else:
                    rejected[i] = "independent_host"
            elif i in strong_ids:
                keep.append(i)
            elif i in blocked:
                rejected[i] = "periodic"
            elif i in disputed:
                rejected[i] = "skeptic_strong"
            elif fallback and not (artifacts or groups) and node.confidence == "high":
                keep.append(i)
            elif not core:
                if i in graph.alerts and graph.alerts[i].score >= 6:
                    keep.append(i)
                else:
                    rejected[i] = "isolated_low_score"
            elif i in rows and rows[i].canonical_host not in hosts and not rows[i].source_type.startswith("zeek_"):
                rejected[i] = "independent_host"
            elif i in allowed or i in agreed:
                keep.append(i)
            else:
                rejected[i] = "disconnected"
        if keep:
            result.append(replace(node, supporting_log_ids=keep))
            emitted.update(keep)
    if rejected:
        counts = dict(sorted(Counter(rejected.values()).items()))
        print(f"[closure] removed_nodes={len(nodes) - len(result)} removed_ids={len(rejected)} reasons={counts}",
              file=sys.stderr)

    def append(ids, tactics):
        ids = [i for i in dict.fromkeys(ids) if i not in emitted and i not in blocked and i not in disputed]
        if ids:
            result.append(EvidenceNode(ids, list(tactics), "high"))
            emitted.update(ids)

    # Complete only from accepted records. Additional observations never seed another expansion.
    anchors = [(rows[i], node) for node in result for i in node.supporting_log_ids if i in rows]
    active_novel = {graph.session_keys[i] for i in emitted if graph.session_keys.get(i) in groups}
    entries = defaultdict(list)
    starts = defaultdict(list)
    bootstrap = defaultdict(list)
    for row in rows.values():
        if row.action in LOGIN:
            for key in session_keys(row):
                entries[key].append(row)
            if account(row.user) and (row.action == "session_open" or row.source_type == "syslog"
                                      or INTERACTIVE.search(row.detail)):
                starts[row.canonical_host, account(row.user)].append(row)
        elif session_bootstrap(row):
            for key in session_keys(row):
                bootstrap[key].append(row)

    for row, node in anchors:
        check()
        for other, kind in _neighbors(graph, row.log_id):
            if kind in ARTIFACT_EDGES:
                alert = graph.alerts.get(other)
                append([other], alert.tactics if alert else node.tactic_ids[:1])
            if kind in HOST_PROCESS_EDGES:
                for endpoint in (row, rows[other]):
                    if endpoint.action not in {"module", "file_write"}:
                        continue
                    tactics = node.tactic_ids[:1] or ["TA0005" if endpoint.action == "module" else "TA0002"]
                    for a, b, relation in graph.edges.get(endpoint.log_id, ()):
                        if relation != "effect" or b != endpoint.log_id:
                            continue
                        parent = rows[a]
                        if parent.action == "create" and not any(
                            PACKAGE_CHILD.fullmatch(basename(image)) for image in (parent.image, parent.parent)
                        ):
                            append([a], tactics)
        if graph.session_keys.get(row.log_id) in active_novel:
            for key in session_keys(row):
                for entry in entries[key]:
                    if 0 <= row.ts - entry.ts <= 7200:
                        append([entry.log_id], ["TA0002"])
                        for start in bootstrap[key]:
                            if 0 <= start.ts - entry.ts <= 10:
                                append([start.log_id], ["TA0002"])
        user = account(row.user)
        if row.action == "create" and user not in SYSTEM_ACCOUNTS:
            preceding = [entry for entry in starts[row.canonical_host, user]
                         if 0 <= row.ts - entry.ts <= 120]
            if preceding:
                entry = max(preceding, key=lambda item: (item.ts, item.log_id))
                append([entry.log_id], node.tactic_ids[:1])

    for node in result:
        ids = node.supporting_log_ids
        node.direct_ids = tuple(ids)
        for i in list(ids):
            row = rows.get(i)
            if row is None:
                continue
            check()
            mirrors = [] if i in preceding_login_ids else expand(graph.engine, row)
            observations = [row, *(mirror for mirror in mirrors if mirror.log_id not in blocked)]
            for record in observations[:]:
                if record.action == "create" and (stop := unique_termination(graph.engine, record)):
                    observations.extend((stop, *expand(graph.engine, stop)))
            for evidence in observations:
                if evidence.log_id not in emitted and evidence.log_id not in blocked and evidence.log_id not in disputed:
                    ids.append(evidence.log_id)
                    emitted.add(evidence.log_id)
    if fallback:
        retained = set()
        capped = []
        for node in result:
            ids = []
            for i in node.supporting_log_ids:
                if i in retained or len(retained) < 30:
                    ids.append(i)
                    retained.add(i)
            if ids:
                capped.append(replace(node, supporting_log_ids=ids))
        return capped
    return result
