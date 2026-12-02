"""Bounded causal support for already-confirmed execution, never standalone alerts."""
from dataclasses import replace

from .corroboration import account, expand, process_start, unique_termination
from .detection import basename, path
from .log_engine import INVALID_LOGON_IDS


def instance_end(engine, start):
    rows = engine.select(
        """canonical_host = ? AND source_type = ? AND pid = ?
           AND action IN ('create','terminate') AND ts > ?""",
        [start.canonical_host, start.source_type, start.pid, start.ts], 1,
    )
    return rows[0].ts if rows else float('inf')


def same_session(first, second):
    matched = False
    for key in ('session_id', 'logon_id'):
        a, b = getattr(first, key), getattr(second, key)
        if a in INVALID_LOGON_IDS or b in INVALID_LOGON_IDS:
            continue
        if a != b:
            return False
        matched = True
    return matched


def interactive_support(engine, records):
    """Trace a confirmed Linux child to its source-local interactive session."""
    result = {}
    for child in records:
        if (child.source_type != 'ecar' or child.action != 'create' or child.ts is None
                or not child.image.startswith('/') or not account(child.user)
                or basename(child.parent) not in {'bash', 'sh', 'dash', 'zsh'}):
            continue
        current = child
        chain = [child]
        visited = {child.pid}
        for _ in range(5):
            if not current.ppid or current.ppid in visited or current.ppid in {'0', '1'}:
                break
            parent = process_start(engine, replace(current, pid=current.ppid, image=current.parent), 7200)
            if not parent or not same_session(child, parent):
                break
            name = basename(parent.image)
            if name not in {'bash', 'sh', 'dash', 'zsh', 'login', 'sshd', 'systemd'}:
                break
            if name == 'systemd' and '--user' not in parent.command.split():
                break
            chain.append(parent)
            visited.add(parent.pid)
            current = parent
        if len(chain) < 2 or not any(basename(row.image) in {'login', 'sshd'} for row in chain):
            continue
        start = min(row.ts for row in chain)
        candidates = engine.select(
            """canonical_host = ? AND action IN ('login','session_open')
               AND ts BETWEEN ? AND ?""",
            [child.canonical_host, start - 10, start + 10], 31,
        )
        if len(candidates) == 31:
            continue
        logins = [row for row in candidates if row.action == 'login' and same_session(child, row)
                  and account(row.user) == account(child.user)]
        if len(logins) != 1:
            continue
        login = logins[0]
        for row in [*chain, login]:
            result[row.log_id] = row
            if stop := unique_termination(engine, row):
                result[stop.log_id] = stop
        # Admit a unique per-source corroboration near the identified login.
        groups = {}
        for row in candidates:
            if (row.source_type == login.source_type or abs(row.ts - login.ts) > 5
                    or account(row.user) != account(child.user)):
                continue
            if row.session_id not in INVALID_LOGON_IDS and not same_session(child, row):
                continue
            if row.logon_id not in INVALID_LOGON_IDS and not same_session(child, row):
                continue
            groups.setdefault((row.source_type, row.action), []).append(row)
        for rows in groups.values():
            if len(rows) == 1:
                result[rows[0].log_id] = rows[0]
    return list(result.values())


def bootstrap_modules(engine, observation):
    """A short, low-volume startup burst of a proven code-loading instance."""
    start = process_start(engine, observation, 120)
    if not start:
        return []
    # A later proven sideload can identify earlier startup observations. Bridge
    # sensors through verified creation mirrors, never through PID alone.
    starts = [start, *[row for row in expand(engine, start) if row.action == 'create']]
    result = {}
    for instance in starts:
        rows = engine.select(
            """canonical_host = ? AND source_type = ? AND pid = ? AND action = 'module'
               AND ts BETWEEN ? AND ? AND lower(image) = lower(?)""",
            [instance.canonical_host, instance.source_type, instance.pid, instance.ts,
             instance.ts + 60, instance.image], 9,
        )
        if len(rows) == 9:
            continue
        end = instance_end(engine, instance)
        result.update((row.log_id, row) for row in rows if row.ts < end)
    return list(result.values())


def planted_resources(engine, writer, compromised):
    """Exact-path reads by a proven compromised instance, linked to its writer job."""
    if not writer.ppid or compromised.ts is None:
        return []
    reads = engine.select(
        """canonical_host = ? AND source_type = ? AND pid = ? AND action = 'read'
           AND ts BETWEEN ? AND ? AND lower(image) = lower(?)""",
        [compromised.canonical_host, compromised.source_type, compromised.pid,
         compromised.ts, compromised.ts + 300, compromised.image], 21,
    )
    if len(reads) == 21:
        return []
    end = instance_end(engine, compromised)
    matches = []
    for read in reads:
        if read.ts >= end:
            continue
        target = path(read.target)
        if not (len(target) > 3 and target[1:3] == ':/' and target.split('/')[1] in {'windows', 'program files', 'program files (x86)'}):
            continue
        writes = engine.select(
            """canonical_host = ? AND source_type = ? AND action = 'file_write'
               AND replace(lower(target), chr(92), '/') = ? AND ts BETWEEN ? AND ?""",
            [read.canonical_host, read.source_type, target, writer.ts - 120, read.ts], 2,
        )
        if len(writes) != 1:
            continue
        write = writes[0]
        creator = process_start(engine, write, 120)
        if (creator and creator.ppid == writer.ppid and path(creator.parent) == path(writer.parent)
                and account(creator.user) == account(writer.user)
                and basename(creator.image) in {'cmd.exe', 'powershell.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe'}):
            matches.append((creator, write, read))
    return matches
