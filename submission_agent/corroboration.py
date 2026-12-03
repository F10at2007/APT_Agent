"""Validate same-action evidence across independent log sources."""
from collections import defaultdict

from .detection import path
from .log_engine import INVALID_LOGON_IDS

PROCESS_ACTIONS = frozenset(("create", "terminate", "module", "file_write"))
NETWORK_ACTIONS = frozenset(("flow", "conn", "ssl", "dns", "http", "files", "x509", "smtp", "ocsp", "pe"))
ENDPOINT_SOURCES = frozenset(("ecar", "sysmon", "security"))


def account(value):
    return value.casefold().rsplit("\\", 1)[-1].split("@", 1)[0].strip()


def shared_value(first, second):
    return bool(first and second and first == second)


def flow_key(row):
    fields = (row.src_ip, row.src_port, row.dst_ip, row.dst_port, row.protocol)
    return fields if all(fields) else None


def zeek_link(first, second):
    first_uid, second_uid = first.network_uid, second.network_uid
    first_links, second_links = first.network_links or [], second.network_links or []
    return (
        shared_value(first_uid, second_uid)
        or (first_uid and first_uid in second_links)
        or (second_uid and second_uid in first_links)
        or (first.file_uid and first.file_uid in (second.file_links or []))
        or (second.file_uid and second.file_uid in (first.file_links or []))
    )


def same_login(first, second):
    if not shared_value(account(first.user), account(second.user)):
        return False
    for key in ("src_ip", "logon_id", "session_id"):
        a, b = getattr(first, key), getattr(second, key)
        if a and b and a != b:
            return False
    if {first.source_type, second.source_type} == {"ecar", "syslog"} and not first.src_ip and not second.src_ip:
        return True
    return any(shared_value(getattr(first, key), getattr(second, key))
               for key in ("logon_id", "session_id", "src_ip"))


def same_action(first, second):
    if first.source_type == second.source_type or first.ts is None or second.ts is None:
        return False
    skew = abs(first.ts - second.ts)
    if first.action in NETWORK_ACTIONS and second.action in NETWORK_ACTIONS:
        if first.source_type.startswith("zeek_") and second.source_type.startswith("zeek_"):
            return skew <= 600 and bool(zeek_link(first, second))
        if first.action == second.action == "http":
            return (skew <= 2 and shared_value(first.src_ip, second.src_ip)
                    and shared_value(first.target, second.target)
                    and shared_value(first.detail.split(" ", 1)[0], second.detail.split(" ", 1)[0])
                    and shared_value(first.canonical_host, second.canonical_host))
        return skew <= 5 and flow_key(first) is not None and flow_key(first) == flow_key(second)
    if skew > 5 or not shared_value(first.canonical_host, second.canonical_host):
        return False
    if {first.action, second.action} == {"login", "session_open"}:
        login, opened = (first, second) if first.action == "login" else (second, first)
        return (login.source_type == "ecar" and opened.source_type == "syslog"
                and login.session_id not in INVALID_LOGON_IDS
                and shared_value(login.session_id, opened.session_id)
                and shared_value(account(login.user), account(opened.user)))
    if first.action != second.action:
        return False
    if first.action == "login":
        return same_login(first, second)
    if first.action not in PROCESS_ACTIONS or not {first.source_type, second.source_type} <= ENDPOINT_SOURCES:
        return False
    if not shared_value(first.pid, second.pid):
        return False
    if first.action in {"module", "file_write"}:
        return shared_value(path(first.target), path(second.target))
    if first.command and second.command and first.command.strip() != second.command.strip():
        return False
    return (shared_value(path(first.image), path(second.image)) or
            shared_value(first.command.strip(), second.command.strip()))


def lookup(engine, anchor):
    if anchor.ts is None:
        return []
    conditions = []
    values = []
    window = 5
    if anchor.action in PROCESS_ACTIONS and anchor.pid:
        conditions.append("canonical_host = ? AND action = ? AND pid = ?")
        values.extend([anchor.canonical_host, anchor.action, anchor.pid])
    elif anchor.action in {"login", "session_open"}:
        conditions.append("canonical_host = ? AND action IN ('login', 'session_open')")
        values.append(anchor.canonical_host)
    elif anchor.action in NETWORK_ACTIONS:
        if flow := flow_key(anchor):
            conditions.append("src_ip = ? AND src_port = ? AND dst_ip = ? AND dst_port = ? AND protocol = ?")
            values.extend(flow)
        if anchor.network_uid:
            conditions.append("network_uid = ? OR list_contains(network_links, ?)")
            values.extend([anchor.network_uid, anchor.network_uid])
            window = 600
        if anchor.network_links:
            conditions.append("network_uid IN (SELECT unnest(?::VARCHAR[]))")
            values.append(anchor.network_links)
            window = 600
        if anchor.file_links:
            conditions.append("file_uid IN (SELECT unnest(?::VARCHAR[]))")
            values.append(anchor.file_links)
            window = 600
        if anchor.file_uid:
            conditions.append("list_contains(file_links, ?)")
            values.append(anchor.file_uid)
            window = 600
        if anchor.action == "http" and anchor.src_ip and anchor.target:
            conditions.append("action = 'http' AND src_ip = ? AND target = ?")
            values.extend([anchor.src_ip, anchor.target])
    if not conditions:
        return []
    clause = " OR ".join(f"({condition})" for condition in conditions)
    rows = engine.select(
        f"ts BETWEEN ? AND ? AND source_type <> ? AND ({clause})",
        [anchor.ts - window, anchor.ts + window, anchor.source_type, *values], 61,
    )
    if len(rows) == 61:
        return []
    compatible = defaultdict(list)
    for row in rows:
        if same_action(anchor, row):
            compatible[mirror_group(anchor, row)].append(row)
    return [rows[0] for rows in compatible.values() if len(rows) == 1]


def mirror_group(anchor, row):
    return row.source_type, row.action if anchor.action in {"login", "session_open"} else ""


def expand(engine, anchor):
    """Use one extra Zeek UID hop through a uniquely corroborated endpoint flow."""
    matches = lookup(engine, anchor)
    by_source = defaultdict(dict)
    for row in matches:
        by_source[mirror_group(anchor, row)][row.log_id] = row
    bridges = [row for row in matches if row.source_type == "zeek_conn" and row.network_uid]
    if len(bridges) == 1 and anchor.source_type != "zeek_conn":
        for row in lookup(engine, bridges[0]):
            if row.source_type.startswith("zeek_") and row.source_type != anchor.source_type:
                by_source[mirror_group(anchor, row)][row.log_id] = row
    return [next(iter(rows.values())) for rows in by_source.values() if len(rows) == 1]


def process_start(engine, observation, window):
    """Find a unique live creation for a PID and image in the observation's source."""
    if not (observation.canonical_host and observation.pid and observation.image) or observation.ts is None:
        return None
    lifecycle = engine.select(
        """action IN ('create','terminate') AND canonical_host = ? AND source_type = ?
           AND pid = ? AND ts BETWEEN ? AND ? AND log_id <> ?""",
        [observation.canonical_host, observation.source_type, observation.pid,
         observation.ts - window, observation.ts, observation.log_id], 3,
    )
    starts = [row for row in lifecycle if row.action == "create"]
    if len(starts) != 1 or len(lifecycle) == 3:
        return None
    start = starts[0]
    if path(start.image) == path(observation.image) and not any(
            row.action == "terminate" and row.ts >= start.ts for row in lifecycle):
        return start
    return None


def unique_termination(engine, start, window=86400):
    """Return the first compatible termination within this source-local PID instance."""
    if (start.action != "create" or start.ts is None
            or not (start.canonical_host and start.pid and path(start.image))):
        return None
    identity = "canonical_host = ? AND source_type = ? AND pid = ?"
    parameters = [start.canonical_host, start.source_type, start.pid]
    events = engine.select(
        f"{identity} AND action IN ('create','terminate') AND ts > ? AND ts <= ?",
        [*parameters, start.ts, start.ts + window], 2,
    )
    if not events or events[0].action != "terminate" or path(events[0].image) != path(start.image):
        return None
    stop = events[0]
    if len(events) == 2 and events[1].ts == stop.ts and engine.select(
            f"{identity} AND action = 'create' AND ts = ?", [*parameters, stop.ts], 1):
        return None
    return stop
