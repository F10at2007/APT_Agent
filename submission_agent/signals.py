"""Combine independent observations into higher-confidence defensive detections."""
from collections import defaultdict
from dataclasses import replace
import re

from .corroboration import account, expand, process_start, unique_termination
from .detection import Alert, INTERPRETER, UNUSUAL_PATH, basename, external, path
from .log_engine import INVALID_LOGON_IDS
from .evidence import bootstrap_modules, planted_resources

WRITTEN_CODE = re.compile(r"\.(?:dll|ocx|sys|exe|bat|cmd|vbs|js|ps1|hta|so|sh|bash|py|pl)$", re.I)
SCRIPT_WRITERS = re.compile(r"(?:cmd|powershell|pwsh|wscript|cscript|bash|dash|sh|python[\d.]*)(?:\.exe)?$")
PACKAGE_CHILD = re.compile(r"(?:msiexec|trustedinstaller|tiworker|dism|dpkg|apt|rpm|yum|dnf)(?:\.exe)?$")
PRECEDING_LOGIN = "preceding login established the confirmed execution session"


def process_effects(engine, start, end):
    """Keep causal edges inside the live source-local PID instance."""
    if not (start.canonical_host and start.pid and start.image):
        return [], []
    boundary = engine.select(
        """canonical_host = ? AND source_type = ? AND pid = ? AND action IN ('create','terminate')
           AND ts BETWEEN ? AND ? AND log_id <> ?""",
        [start.canonical_host, start.source_type, start.pid, start.ts, end, start.log_id], 1,
    )
    rows = engine.select(
        """canonical_host = ? AND source_type = ? AND ts >= ? AND ts < ?
           AND ((pid = ? AND action IN ('file_write','module')) OR (ppid = ? AND action = 'create'))""",
        [start.canonical_host, start.source_type, start.ts,
         boundary[0].ts if boundary else end, start.pid, start.pid], 81,
    )
    if len(rows) == 81:
        return [], []
    children = [row for row in rows if row.action == "create" and row.ts > start.ts
                and row.pid and row.pid != start.pid and path(row.parent) == path(start.image)]
    effects = [row for row in rows if row.action != "create" and path(row.image) == path(start.image)]
    return children, effects


def executes(start, target):
    if path(start.image) == target:
        return True
    if not INTERPRETER.fullmatch(basename(start.image)):
        return False
    command = start.command.replace("\\", "/").casefold().strip()
    executable = r'(?:"[^"]+"|[^\s"]+)'
    prefix = (r'(?:/[dsq]\s+)*/[ck]\s+' if basename(start.image) in {"cmd", "cmd.exe"}
              else r'(?:(?:-file|-f|--file)\s+)?')
    return bool(re.match(rf'^{executable}\s+{prefix}"*{re.escape(target)}(?=$|["\s])', command))


def writable_descendants(engine, anchor, folder, interpreters, add, check_deadline):
    frontier = [(anchor, {})]
    visited = set()
    for depth in range(5):
        next_frontier = []
        for process, inherited in frontier:
            if process.log_id in visited:
                continue
            if len(visited) == 40:
                return
            visited.add(process.log_id)
            check_deadline()
            children, effects = process_effects(engine, process, min(anchor.ts + 600, process.ts + 300))
            writes = {}
            for row in effects:
                target = path(row.target)
                if row.action == "file_write" and WRITTEN_CODE.search(target) and UNUSUAL_PATH.search(target):
                    writes.setdefault(target, []).append(row)
            for target, rows in writes.items():
                adjacent = target.rpartition("/")[0] == folder
                interpreter_write = bool(SCRIPT_WRITERS.fullmatch(basename(process.image)))
                if len(rows) == 1 and (adjacent or interpreter_write):
                    # A confirmed child interpreter can stage its next script in
                    # another writable directory. Keep the causal PID boundary;
                    # a nearby unrelated process is never eligible.
                    add(process, 10, ("TA0002",), "process in confirmed chain staged executable code")
                    add(rows[0], 10, ("TA0002",), "executable code written by confirmed chain")
            if depth == 4:
                continue
            for child in children:
                if depth == 0 and child.log_id not in interpreters:
                    continue
                candidates = inherited.copy()
                for target, rows in writes.items():
                    preceding = [row for row in rows if row.ts < child.ts]
                    if preceding:
                        candidates[target] = [*candidates.get(target, []), *preceding]
                executed = [rows[0] for target, rows in candidates.items()
                            if len(rows) == 1 and executes(child, target)]
                if len(executed) == 1:
                    write = executed[0]
                    overlapping = engine.select(
                        """action = 'file_write' AND canonical_host = ? AND source_type = ?
                           AND replace(lower(target), chr(92), '/') = ? AND ts BETWEEN ? AND ?""",
                        [write.canonical_host, write.source_type, path(write.target), write.ts, child.ts], 2,
                    )
                    if len(overlapping) == 1 and overlapping[0].log_id == write.log_id:
                        add(write, 10, ("TA0002",), "uniquely staged code executed by a direct descendant")
                        if write.pid == process.pid:
                            add(process, 10, ("TA0002",), "parent process staged the executed code")
                        add(child, 10, ("TA0002",), "direct descendant executed uniquely staged code")
                next_frontier.append((child, candidates))
        frontier = next_frontier
        if not frontier:
            return


def strong_signals(engine, alerts, check_deadline):
    matches = {}

    def add(row, score, tactics, reason):
        added = Alert(row, score, tactics, (reason,))
        old = matches.get(row.log_id)
        if old is None or old.score < score:
            matches[row.log_id] = added

    # Prefer a user-writable executable with observed loader/child behavior and an
    # interpreter that stages code, over a flag in a single command line.
    writable_roots = [
        item for item in alerts if item.row.action == "create"
        and "process from writable path" in item.reasons and item.row.ts is not None
        and item.row.pid and item.row.source_type in {"ecar", "sysmon"}
    ][:70]
    reviewed = set()
    for item in writable_roots:
        check_deadline()
        anchor = item.row
        instance = (anchor.canonical_host, anchor.pid, round(anchor.ts / 5))
        if instance in reviewed:
            continue
        reviewed.add(instance)
        children, effects = process_effects(engine, anchor, anchor.ts + 600)
        folder = path(anchor.image).rpartition("/")[0]
        modules = [row for row in effects if row.action == "module" and folder and
                   path(row.target).rpartition("/")[0] == folder]
        interpreters = {row.log_id for row in children if INTERPRETER.fullmatch(basename(row.image))}
        if not modules or not interpreters:
            continue
        add(anchor, 10, ("TA0002",), "writable-path executable loaded adjacent code and spawned interpreter")
        if anchor.logon_id not in INVALID_LOGON_IDS and account(anchor.user):
            logins = engine.select(
                """action = 'login' AND source_type IN ('ecar','security','syslog')
                   AND canonical_host = ? AND logon_id = ?
                   AND ts BETWEEN ? AND ?""",
                [anchor.canonical_host, anchor.logon_id, anchor.ts - 120, anchor.ts], 121,
            )
            eligible = defaultdict(list)
            if len(logins) < 121:
                for row in logins:
                    if account(row.user) == account(anchor.user) and not (
                            row.session_id and anchor.session_id and row.session_id != anchor.session_id):
                        eligible[row.source_type].append(row)
            for candidates in eligible.values():
                if len(candidates) == 1:
                    add(candidates[0], 9, ("TA0002",), PRECEDING_LOGIN)
        for row in modules:
            add(row, 11, ("TA0005", "TA0002"), "adjacent module loaded by confirmed process")
        writable_descendants(engine, anchor, folder, interpreters, add, check_deadline)

    # Correlate a protected-path code write with a later load of the exact same
    # path by a different process. Exclude standard package installer ancestry.
    protected = engine.select(
        r"""action = 'file_write' AND source_type IN ('ecar','sysmon') AND pid <> ''
           AND regexp_matches(replace(lower(target), chr(92), '/'),
                              '^[a-z]:/(windows|program files( \(x86\))?)/')
           AND regexp_matches(lower(target), '\.(dll|ocx|sys|exe)$')
           AND regexp_matches(lower(image), '(cmd|powershell|pwsh|wscript|cscript)\.exe$')""",
        [], 250,
    )
    for write in protected:
        check_deadline()
        if write.ts is None or not SCRIPT_WRITERS.fullmatch(basename(write.image)):
            continue
        target = path(write.target)
        loads = engine.select(
            """action = 'module' AND canonical_host = ? AND ts BETWEEN ? AND ?
               AND replace(lower(target), chr(92), '/') = ? AND pid <> ? AND source_type = ?""",
            [write.canonical_host, write.ts, write.ts + 1800, target, write.pid, write.source_type], 10,
        )
        if (not loads or not loads[0].pid or not loads[0].image or len(loads) > 4
                or len({(row.pid, path(row.image)) for row in loads}) != 1):
            continue
        if len(loads) > 1 and engine.select(
            """action IN ('create','terminate') AND canonical_host = ? AND source_type = ?
               AND pid = ? AND ts BETWEEN ? AND ?""",
            [write.canonical_host, write.source_type, loads[0].pid, loads[0].ts, loads[-1].ts], 1,
        ):
            continue
        competing_writes = engine.select(
            """action = 'file_write' AND source_type = ? AND canonical_host = ?
               AND replace(lower(target), chr(92), '/') = ? AND ts BETWEEN ? AND ?""",
            [write.source_type, write.canonical_host, target, write.ts - 120, loads[-1].ts], 2,
        )
        creator = process_start(engine, write, 120)
        if len(competing_writes) != 1 or not creator or PACKAGE_CHILD.fullmatch(basename(creator.parent)):
            continue
        add(write, 12, ("TA0005", "TA0002"), "script interpreter placed code later loaded from protected path")
        add(creator, 11, ("TA0005", "TA0002"), "interpreter launched the protected-path code write")
        confirmed = {creator.log_id: creator}
        for load in loads:
            add(load, 12, ("TA0005", "TA0002"), "separate process loaded the exact newly written code")
            start = process_start(engine, load, 120)
            if start:
                add(start, 10, ("TA0005", "TA0002"), "process started just before loading newly placed code")
                confirmed[start.log_id] = start
        for start in confirmed.values():
            parent = None
            if SCRIPT_WRITERS.fullmatch(basename(start.parent)) and start.ppid != start.pid:
                parent = process_start(engine, replace(start, pid=start.ppid, image=start.parent), 120)
            if (parent and parent.ts < start.ts and not PACKAGE_CHILD.fullmatch(basename(parent.parent))
                    and executes(parent, target)):
                add(parent, 10, ("TA0002",), "direct parent interpreter invoked the confirmed code")
            children, _ = process_effects(engine, start, start.ts + 120)
            executions = [child for child in children if child.ts > write.ts and executes(child, target)]
            if len(executions) == 1:
                add(executions[0], 10, ("TA0002",), "direct child executed uniquely written code")

    # A certificate naming a literal IP is actionable only when its certificate
    # ID identifies a public TLS peer at that exact IP.
    certificates = engine.select(
        """action = 'x509' AND file_uid <> '' AND lower(target) = lower(detail)
           AND length(target) < 200 AND regexp_matches(lower(target), '(^|,) *cn *= *[0-9a-f:.]+(,|$)')""",
        [], 150,
    )
    for certificate in certificates:
        check_deadline()
        subject = re.search(r"(?:^|,)\s*CN\s*=\s*([^,]+)", certificate.target, re.I)
        if not subject or not external(subject[1]):
            continue
        for tls in expand(engine, certificate):
            if tls.action != "ssl" or not tls.network_uid or tls.dst_ip != subject[1]:
                continue
            add(certificate, 11, ("TA0011",), "self-issued IP-literal certificate bound to the observed public TLS peer")
            add(tls, 12, ("TA0011",), "public TLS peer used the matching self-issued IP-literal certificate")
            flows = {}
            confirmed = expand(engine, tls)
            for connection in confirmed:
                if connection.action in {"conn", "flow", "files"}:
                    add(connection, 11, ("TA0011",), "physical observation of the confirmed TLS session")
                if connection.action == "flow":
                    flows[connection.log_id] = connection
                if connection.action == "conn":
                    for endpoint in expand(engine, connection):
                        if endpoint.action == "flow" and endpoint.source_type in {"ecar", "sysmon"}:
                            add(endpoint, 11, ("TA0011",), "endpoint flow matched the confirmed TLS session")
                            flows[endpoint.log_id] = endpoint
            for flow in flows.values():
                if not flow.pid or not flow.image:
                    continue
                starts = engine.select(
                    """action = 'create' AND canonical_host = ? AND source_type = ? AND pid = ?
                       AND lower(image) = lower(?) AND ts BETWEEN ? AND ?""",
                    [flow.canonical_host, flow.source_type, flow.pid, flow.image, flow.ts - 900, flow.ts], 3,
                )
                if len(starts) == 1 and (not flow.command or starts[0].command == flow.command):
                    add(starts[0], 10, ("TA0011",), "endpoint process initiated the confirmed TLS session")

    # A later PID reuse does not invalidate the preceding instance's termination.
    proven_loads = [alert for alert in matches.values() if alert.row.action == 'module'
                    and any(reason in alert.reasons for reason in (
                        'adjacent module loaded by confirmed process',
                        'separate process loaded the exact newly written code'))]
    proven_writers = [alert.row for alert in matches.values()
                      if 'interpreter launched the protected-path code write' in alert.reasons]
    for alert in proven_loads:
        check_deadline()
        for module in bootstrap_modules(engine, alert.row):
            add(module, 10, alert.tactics, 'bounded startup observation of confirmed code-loading instance')
        compromised = process_start(engine, alert.row, 120)
        if not compromised:
            continue
        for writer in proven_writers:
            if writer.canonical_host != compromised.canonical_host or writer.source_type != compromised.source_type:
                continue
            for creator, write, read in planted_resources(engine, writer, compromised):
                add(creator, 10, ('TA0005',), 'same writer job planted resource consumed by compromised process')
                add(write, 10, ('TA0005',), 'exact newly planted resource consumed by compromised process')
                add(read, 10, ('TA0002', 'TA0005'), 'compromised process read the exact newly planted resource')
    starts = [alert for alert in matches.values() if alert.row.action == "create" and alert.row.pid]
    for alert in starts:
        check_deadline()
        if stop := unique_termination(engine, alert.row):
            add(stop, 9, alert.tactics, "unique termination of the confirmed process instance")
    return list(matches.values())
