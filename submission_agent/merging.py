"""Admit model proposals against independently established evidence before expansion."""
from dataclasses import replace
import sys

from .corroboration import process_start
from .detection import COMMAND_ACTIONS, INTERPRETER, basename, evaluate, path
from .evidence import interactive_support, same_session
from .prediction import EvidenceNode, build_prediction, supported_tactics, validate_prediction
from .session_gaps import between_confirmed_executions

WINDOW = 7200
SYSTEM_DIRS = ('/bin/', '/sbin/', '/usr/bin/', '/usr/sbin/', '/usr/lib/', '/lib/', '/lib64/')
ROUTINE_TOOLS = {'git', 'pytest', 'pip', 'pip3', 'ls', 'cat', 'echo', 'pwd', 'date', 'sleep',
                 'head', 'tail', 'grep', 'find', 'which', 'whoami', 'hostname'}
ICS_EQUIVALENTS = {'TA0100': 'TA0009', 'TA0101': 'TA0011', 'TA0102': 'TA0007',
                   'TA0103': 'TA0005', 'TA0104': 'TA0002', 'TA0108': 'TA0001',
                   'TA0109': 'TA0008', 'TA0110': 'TA0003', 'TA0111': 'TA0004'}


def record_tactics(node, row, c2_signal_ids):
    """A node-level tag cannot establish a tactic for every cited observation."""
    behavioral = set(evaluate(row, 1, 1).tactics)
    allowed = supported_tactics(node, [row], c2_signal_ids)
    result = []
    for tactic in node.tactic_ids:
        if tactic not in allowed:
            continue
        semantic = ICS_EQUIVALENTS.get(tactic, tactic)
        if semantic == 'TA0002':
            supported = row.action in COMMAND_ACTIONS
        elif semantic == 'TA0011':
            supported = bool(supported_tactics(EvidenceNode([row.log_id], ['TA0011'], 'high'),
                                               [row], c2_signal_ids))
        elif semantic == 'TA0001':
            supported = 'TA0001' in supported_tactics(
                EvidenceNode([row.log_id], ['TA0001'], 'high'), [row], c2_signal_ids)
        else:
            supported = semantic in behavioral
        if supported:
            result.append(tactic)
    return result


def merge_prediction(engine, nodes, baseline, signal_scores, index_ids, check_deadline=lambda: None,
                     *, c2_signal_ids=frozenset(), preceding_login_ids=frozenset(), provenance=None):
    """Keep the rule checkpoint authoritative; model confidence alone is insufficient.

    New evidence requires a proven live process tree, a corroborated interactive
    session, or independent multi-operation provenance confirmed by the model.
    """
    validate_prediction(baseline, index_ids)
    nodes = [node for node in nodes if node.confidence == 'high']
    references = {item for node in nodes for item in node.supporting_log_ids if item in index_ids}
    rows = {row.log_id: row for row in engine.by_ids(references)}
    trusted = {row.log_id: row for row in engine.by_ids(baseline['physical_id_set'])}
    graph_ids = provenance.confirmed_ids(nodes) if provenance is not None else set()
    starts = {}

    def start_of(row):
        check_deadline()
        if row.action == 'create':
            return row if row.pid and row.image and row.ts is not None else None
        if row.log_id not in starts:
            starts[row.log_id] = process_start(engine, row, WINDOW)
        return starts[row.log_id]

    roots = {start.log_id for row in trusted.values() if (start := start_of(row))}
    proven_roots = frozenset(roots)
    endpoints = {}
    for row in trusted.values():
        if row.canonical_host and row.ts is not None and not row.source_type.startswith('zeek_'):
            endpoints.setdefault(row.canonical_host, []).append(row.ts)

    # A host match or a rare command by itself is not an execution-session proof.
    # Require multiple distinct rare non-system binaries, source-local ancestry,
    # and independent login corroboration before opening a new interactive tree.
    sessions = {}
    for row in rows.values():
        check_deadline()
        if (row.action != 'create' or row.ts is None or not row.image.startswith('/')
                or row.image.startswith(SYSTEM_DIRS) or INTERPRETER.fullmatch(basename(row.image))
                or not any(abs(row.ts - stamp) <= WINDOW for stamp in endpoints.get(row.canonical_host, []))):
            continue
        occurrences = engine.select(
            """action = 'create' AND canonical_host = ? AND source_type = ?
               AND lower(image) = lower(?) AND lower(parent) = lower(?) AND lower(command) = lower(?)""",
            [row.canonical_host, row.source_type, row.image, row.parent, row.command], 4,
        )
        if len(occurrences) >= 4:
            continue
        support = interactive_support(engine, [row])
        logins = [item for item in support if item.action in {'login', 'session_open'}]
        identity = [item for item in logins if item.source_type == row.source_type and same_session(row, item)]
        if len(identity) != 1 or len({item.source_type for item in logins}) < 2:
            continue
        group = sessions.setdefault(identity[0].log_id, {'images': set(), 'support': {}})
        group['images'].add(path(row.image))
        group['support'].update((item.log_id, item) for item in support)
    session_rows = {}
    for group in sessions.values():
        if len(group['images']) >= 2:
            session_rows.update(group['support'])
    roots.update(row.log_id for row in session_rows.values() if row.action == 'create')

    def connected(row):
        if row.log_id in trusted or row.log_id in session_rows or row.log_id in graph_ids:
            return True
        routine = basename(row.image) in ROUTINE_TOOLS and not evaluate(row, 1, 1).tactics
        current = start_of(row)
        visited = set()
        for _ in range(6):
            check_deadline()
            if current is None or current.log_id in visited:
                return False
            if current.log_id in roots:
                return current.log_id in proven_roots or not routine
            visited.add(current.log_id)
            if not current.ppid or not current.parent or current.ppid in {'0', '1', current.pid}:
                return False
            parent = process_start(engine, replace(current, pid=current.ppid, image=current.parent), WINDOW)
            if parent and (parent.ts >= current.ts or (
                    current.session_id and parent.session_id and current.session_id != parent.session_id) or (
                    current.logon_id and parent.logon_id and current.logon_id != parent.logon_id)):
                return False
            current = parent
        return False

    eligible = {record_id for record_id, row in rows.items() if connected(row)}
    confirmed_session_steps = [rows[record_id] for record_id in sorted(eligible)
                               if record_id in session_rows and rows[record_id].action == 'create'
                               and not rows[record_id].image.startswith(SYSTEM_DIRS)
                               and not INTERPRETER.fullmatch(basename(rows[record_id].image))]
    gap_rows = between_confirmed_executions(engine, confirmed_session_steps, check_deadline)
    admitted = []
    for node in nodes:
        for record_id in dict.fromkeys(node.supporting_log_ids):
            if record_id not in eligible:
                continue
            tactics = set(record_tactics(node, rows[record_id], c2_signal_ids))
            if record_id in graph_ids:
                tactics.update(set(node.tactic_ids) & provenance.tactics_for(record_id))
                tactics &= supported_tactics(node, [rows[record_id]], c2_signal_ids)
            admitted.append(EvidenceNode([record_id], sorted(tactics), 'high'))
    proposed = build_prediction(engine, admitted, signal_scores, index_ids, check_deadline,
                                c2_signal_ids=c2_signal_ids, preceding_login_ids=preceding_login_ids)
    tactics = {tactic: list(evidence) for tactic, evidence in baseline['ta_physical_ids'].items()}
    for tactic, evidence in proposed['ta_physical_ids'].items():
        existing = tactics.setdefault(tactic, [])
        # Fill spare slots only. A model proposal cannot evict stronger rule evidence.
        existing.extend(item for item in evidence if item not in existing)
        del existing[3:]
    result = {'ta_physical_ids': tactics,
              'physical_id_set': list(dict.fromkeys([*baseline['physical_id_set'], *proposed['physical_id_set'],
                                                     *(row.log_id for row in gap_rows if row.log_id in index_ids)]))}
    validate_prediction(result, index_ids)
    print(f"[merge] proposed={len(rows)} admitted={len(eligible)} rejected={len(rows) - len(eligible)} "
          f"baseline={len(baseline['physical_id_set'])} added={len(result['physical_id_set']) - len(baseline['physical_id_set'])} "
          f"gap_records={len(gap_rows)} graph_supported={len(graph_ids)}",
          file=sys.stderr)
    return result
