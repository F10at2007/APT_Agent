"""Recover one bounded read-only step between already confirmed executions."""
from collections import defaultdict
from dataclasses import replace
import re
import shlex

from .corroboration import account, expand, process_start, unique_termination
from .detection import basename, path
from .evidence import same_session

MAX_GAP_SECONDS = 600
QUERY_VERBS = frozenset({'show', 'display', 'get', 'list', 'print', 'inspect'})
CONFIG_OBJECTS = frozenset({'config', 'configuration', 'running-config', 'startup-config', 'settings', 'policy'})


def config_query(row):
    """Only a single read-only command, never a shell expression or modification."""
    if not row.image.startswith('/') or re.search(r'[;&|`<>$\r\n]', row.command):
        return False
    try:
        words = shlex.split(row.command)
    except ValueError:
        return False
    return (len(words) == 2 and basename(words[0]) == basename(row.image)
            and basename(row.image).casefold() in QUERY_VERBS and words[1].casefold() in CONFIG_OBJECTS)


def between_confirmed_executions(engine, confirmed, check_deadline=lambda: None):
    """Input roots must already belong to a separately corroborated attack session.

    The same rare executable must finish and be invoked again within ten minutes
    under the exact same live shell. Only one intervening direct child is eligible;
    it must be a rare, complete, read-only configuration query with matching user
    and session. No tactic is inferred from this physical-evidence closure.
    """
    groups = defaultdict(list)
    for row in confirmed:
        check_deadline()
        if (row.source_type != 'ecar' or row.action != 'create' or row.ts is None
                or not row.pid or not row.ppid or not row.parent or not account(row.user)
                or basename(row.parent) not in {'bash', 'sh', 'dash', 'zsh'}):
            continue
        parent = process_start(engine, replace(row, pid=row.ppid, image=row.parent), 7200)
        if not parent or not same_session(row, parent):
            continue
        groups[(row.canonical_host, row.source_type, parent.log_id, path(row.image), account(row.user))].append(row)
    result = {}
    for group in groups.values():
        group.sort(key=lambda row: (row.ts, row.log_id))
        for left, right in zip(group, group[1:]):
            check_deadline()
            if (not 0 < right.ts - left.ts <= MAX_GAP_SECONDS or not same_session(left, right)
                    or left.command.strip() != right.command.strip()):
                continue
            left_stop = unique_termination(engine, left)
            right_stop = unique_termination(engine, right)
            if not left_stop or not right_stop or not left.ts < left_stop.ts < right.ts:
                continue
            candidates = engine.select(
                """action = 'create' AND canonical_host = ? AND source_type = ? AND ppid = ?
                   AND replace(lower(parent), chr(92), '/') = ? AND ts > ? AND ts < ?""",
                [left.canonical_host, left.source_type, left.ppid, path(left.parent), left_stop.ts, right.ts], 2,
            )
            if len(candidates) != 1:
                continue
            query = candidates[0]
            if (not config_query(query) or not same_session(left, query)
                    or account(query.user) != account(left.user)):
                continue
            query_stop = unique_termination(engine, query)
            if not query_stop or not query.ts < query_stop.ts < right.ts:
                continue
            repeated = engine.select(
                """action = 'create' AND canonical_host = ? AND source_type = ?
                   AND lower(image) = lower(?) AND command = ? AND lower(parent) = lower(?)""",
                [query.canonical_host, query.source_type, query.image, query.command, query.parent], 4,
            )
            if len(repeated) >= 4:
                continue
            for row in (query, query_stop):
                for observation in [row, *expand(engine, row)]:
                    result[observation.log_id] = observation
    return list(result.values())
