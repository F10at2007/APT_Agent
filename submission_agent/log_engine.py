"""Per-scenario DuckDB store with bounded, parameterized evidence queries."""
from dataclasses import fields
import json
from operator import attrgetter
from pathlib import Path
import tempfile

import duckdb

from .records import LogRecord, file_records, indexed_records

COLUMNS = tuple(member.name for member in fields(LogRecord))
TYPES = {"ts": "DOUBLE", "linenumber": "BIGINT", "network_links": "VARCHAR[]", "file_links": "VARCHAR[]"}
SELECT = ", ".join(f'"{column}"' for column in COLUMNS)
STRUCT = ", ".join(f'"{column}" {TYPES.get(column, "VARCHAR")}' for column in COLUMNS)
SCHEMA = json.dumps({column: TYPES.get(column, "VARCHAR") + "[]" for column in COLUMNS})
UNNEST = ", ".join(f'unnest(batch."{column}")' for column in COLUMNS)
ROW_VALUES = attrgetter(*COLUMNS)
COMPACT_FIELDS = (
    "log_id", "source_type", "canonical_host", "ts", "action", "event_id", "pid", "ppid",
    "logon_id", "session_id", "user", "image", "parent", "command", "target",
    "src_ip", "dst_ip", "src_port", "dst_port", "network_uid", "detail",
    "process_guid", "object_id", "actor_id",
)
FILTERS = frozenset((
    "source_type", "canonical_host", "action", "event_id", "process_guid", "object_id", "actor_id",
    "pid", "ppid", "logon_id", "session_id", "network_uid", "src_ip", "dst_ip", "src_port",
    "dst_port", "user", "target",
))


INVALID_LOGON_IDS = frozenset(("", "0", "997", "998", "999", "-"))
SESSION_ACTIONS = (
    "'login','create','command','privileged_command','scheduled_command','file_write',"
    "'module','registry','service','task','flow','clear_log','wmi','inject','access_process'"
)
HOST_ACTIVITY_ACTIONS = (
    "'login','create','command','privileged_command','scheduled_command',"
    "'service','task','clear_log','wmi','inject'"
)
TREE_ACTIONS = (
    "'create','terminate','module','file_write','flow','registry','access_process',"
    "'inject','command','privileged_command'"
)
EVENT_KEY = """
    action, floor(ts / 2), pid, trim(replace(lower(image), chr(92), '/'), '"'),
    trim(command), trim(replace(lower(target), chr(92), '/'), '"'),
    CASE WHEN action = 'login' THEN lower("user") ELSE '' END,
    src_ip, src_port, dst_ip, dst_port
"""
SOURCE_ORDER = """
    CASE source_type WHEN 'ecar' THEN 0 WHEN 'sysmon' THEN 1
         WHEN 'syslog' THEN 2 ELSE 3 END, ts, log_id
"""
SESSION_EVENT_KEY = """
    session_key, account_key, action,
    CASE WHEN action <> 'login' THEN pid END,
    CASE WHEN action <> 'login' THEN trim(replace(lower(image), chr(92), '/'), '"') END,
    CASE WHEN action <> 'login' THEN trim(command) END,
    CASE WHEN action <> 'login' THEN trim(replace(lower(target), chr(92), '/'), '"') END,
    src_ip, dst_ip, dst_port
"""


class LogEngine:
    def __init__(self, data_dir):
        self.data_dir = data_dir
        self.scratch = tempfile.TemporaryDirectory(prefix="datacon-apt-")
        try:
            self.db = duckdb.connect(config={
                "threads": 2, "memory_limit": "768MB", "temp_directory": self.scratch.name,
                "preserve_insertion_order": False,
            })
            self.db.execute(f'CREATE TABLE logs ({STRUCT}, PRIMARY KEY (log_id))')
        except Exception:
            if hasattr(self, "db"):
                self.db.close()
            self.scratch.cleanup()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        try:
            self.db.close()
        finally:
            self.scratch.cleanup()

    def load(self, grouped, check_deadline):
        batch = []
        for row in indexed_records(grouped, self.data_dir, check_deadline):
            batch.append(ROW_VALUES(row))
            if len(batch) == 4096:
                self._insert(batch)
                batch.clear()
        if batch:
            self._insert(batch)

    def _insert(self, rows):
        batch = dict(zip(COLUMNS, zip(*rows)))
        self.db.execute(
            f"INSERT INTO logs SELECT {UNNEST} FROM (SELECT from_json(?, ?) AS batch)",
            [json.dumps(batch, ensure_ascii=False, separators=(",", ":")), SCHEMA],
        )

    def select(self, where, parameters, limit=20, order="ts NULLS LAST, log_id"):
        result = self.db.execute(
            f"SELECT {SELECT} FROM logs WHERE {where} ORDER BY {order} LIMIT ?",
            [*parameters, limit],
        )
        return [LogRecord(*values) for values in result.fetchall()]

    def by_ids(self, ids):
        if not ids:
            return []
        return self.select("log_id IN (SELECT unnest(?::VARCHAR[]))", [list(ids)], len(ids))

    def related(self, anchor, filters, window=120, limit=15):
        joins = []
        parameters = []
        for key, value in filters.items():
            if key not in FILTERS or not isinstance(value, str) or not 0 < len(value) <= 256:
                raise ValueError("Invalid query filter")
            member = f'"{key}"'
            if key == "network_uid":
                joins.append("(network_uid = ? OR list_contains(network_links, ?))")
                parameters.extend([value, value])
            else:
                joins.append(f"{member} = ?")
                parameters.append(value)
        order = "ts NULLS LAST, log_id"
        if anchor and anchor.ts is not None:
            joins.append("ts BETWEEN ? AND ?")
            parameters.extend([anchor.ts - window, anchor.ts + window])
            order = "abs(ts - ?), log_id"
            parameters.append(anchor.ts)
        if anchor:
            joins.append("log_id <> ?")
            parameters.insert(-1 if anchor.ts is not None else len(parameters), anchor.log_id)
        if not joins:
            return []
        return self.select(" AND ".join(joins), parameters, limit, order)

    def context(self, anchor, limit=8):
        related = {}
        scoped = {"canonical_host": anchor.canonical_host} if anchor.canonical_host else {}
        for key, value in (
            ("object_id", anchor.actor_id), ("actor_id", anchor.object_id),
            ("actor_id", anchor.process_guid), ("process_guid", anchor.actor_id),
            ("pid", anchor.ppid), ("pid", anchor.pid), ("session_id", anchor.session_id),
            ("logon_id", anchor.logon_id), ("network_uid", anchor.network_uid),
            ("src_ip", anchor.src_ip),
        ):
            if not value or (key != "network_uid" and not scoped):
                continue
            if key == "logon_id" and value in {"997", "998", "999"}:
                continue
            filters = {} if key == "network_uid" else scoped.copy()
            filters[key] = value
            if key == "src_ip" and anchor.user:
                filters["user"] = anchor.user
            for row in self.related(anchor, filters, limit=4):
                related[row.log_id] = row
            if len(related) >= limit:
                break
        return list(related.values())[:limit]

    def session_timeline(self, anchor, window=7200, limit=25):
        """Fetch chronological key actions across a long-running host session."""
        if not anchor.canonical_host or anchor.ts is None:
            return []
        clauses, params = [], []
        if anchor.session_id and anchor.session_id not in INVALID_LOGON_IDS:
            clauses.append("session_id = ?")
            params.append(anchor.session_id)
        if anchor.logon_id and anchor.logon_id not in INVALID_LOGON_IDS:
            clauses.append("logon_id = ?")
            params.append(anchor.logon_id)
        if not clauses:
            return []
        where = (
            f"canonical_host = ? AND ts BETWEEN ? AND ? AND ({' OR '.join(clauses)}) "
            f"AND action IN ({SESSION_ACTIONS}) AND log_id <> ?"
        )
        rows = self.select(
            where,
            [anchor.canonical_host, anchor.ts - window, anchor.ts + window, *params, anchor.log_id],
            limit=limit * 3,
            order="ts NULLS LAST, (source_type <> 'ecar'), log_id",
        )
        deduped = []
        seen_events = set()
        for row in rows:
            key = (row.action, int(row.ts or 0) // 2, row.pid, row.image, row.command, row.target)
            if key in seen_events:
                continue
            seen_events.add(key)
            deduped.append(row)
            if len(deduped) >= limit:
                break
        return sorted(deduped, key=lambda r: (r.ts or 0, r.log_id))

    def process_tree(self, anchor, window=1800, limit=25):
        """Expand process ancestry and descendants before applying the evidence limit."""
        if not anchor.canonical_host or anchor.ts is None or anchor.source_type.startswith("zeek_"):
            return []
        collected = {}
        visited_guids, visited_pids = set(), set()
        guids = {val for val in (anchor.process_guid, anchor.object_id, anchor.actor_id) if val}
        pids = {val for val in (anchor.pid, anchor.ppid) if val and val not in {"0"}}
        start, end = anchor.ts - window, anchor.ts + window
        for _ in range(5):
            guids.difference_update(visited_guids)
            pids.difference_update(visited_pids)
            if not guids and not pids:
                break
            visited_guids.update(guids)
            visited_pids.update(pids)
            clauses, params = [], []
            if guids:
                guid_list = sorted(guids)
                clauses.append(
                    "(object_id IN (SELECT unnest(?::VARCHAR[])) "
                    "OR actor_id IN (SELECT unnest(?::VARCHAR[])) "
                    "OR process_guid IN (SELECT unnest(?::VARCHAR[])))"
                )
                params.extend([guid_list, guid_list, guid_list])
            if pids:
                pid_list = sorted(pids)
                clauses.append(
                    "(pid IN (SELECT unnest(?::VARCHAR[])) OR ppid IN (SELECT unnest(?::VARCHAR[])))"
                )
                params.extend([pid_list, pid_list])
            where = (f"canonical_host = ? AND ts BETWEEN ? AND ? AND action IN ({TREE_ACTIONS}) "
                     f"AND ({' OR '.join(clauses)})")
            values = [anchor.canonical_host, start, end, *params]
            rows = self.db.execute(
                f"""SELECT {SELECT} FROM logs WHERE {where}
                    QUALIFY row_number() OVER (
                        PARTITION BY {EVENT_KEY} ORDER BY (log_id <> ?), {SOURCE_ORDER}
                    ) = 1
                    ORDER BY abs(ts - ?), ts, log_id LIMIT ?""",
                [*values, anchor.log_id, anchor.ts, max(limit * 3, 60)],
            ).fetchall()
            for values_row in rows:
                row = LogRecord(*values_row)
                collected[row.log_id] = row

            # Traverse creation edges even when detailed events fill the evidence quota.
            edges = self.select(
                f"{where} AND action IN ('create','command','privileged_command')",
                [*values, anchor.ts], 100, "abs(ts - ?), ts, log_id",
            )
            guids, pids = set(), set()
            for row in edges:
                guids.update(val for val in (row.process_guid, row.object_id, row.actor_id) if val)
                pids.update(val for val in (row.pid, row.ppid) if val and val != "0")

        if not collected:
            return []
        rows = self.db.execute(
            f"""SELECT {SELECT} FROM logs WHERE log_id IN (SELECT unnest(?::VARCHAR[]))
                QUALIFY row_number() OVER (
                    PARTITION BY {EVENT_KEY} ORDER BY (log_id <> ?), {SOURCE_ORDER}
                ) = 1
                ORDER BY (log_id = ?), (action <> 'create'), abs(ts - ?), ts, log_id LIMIT ?""",
            [list(collected), anchor.log_id, anchor.log_id, anchor.ts, limit],
        ).fetchall()
        return sorted(
            (LogRecord(*values) for values in rows if values[0] != anchor.log_id),
            key=lambda row: (row.ts, row.log_id),
        )

    def host_activity(self, anchor, window=7200, limit=25):
        """Fetch rare host-local key actions around an anchor for system/daemon contexts."""
        if not anchor.canonical_host or anchor.ts is None or anchor.source_type.startswith("zeek_"):
            return []
        rows = self.db.execute(
            f"""
            WITH rare AS (
                SELECT action, lower(image) AS image_key, lower(command) AS command_key
                FROM logs WHERE canonical_host = ? AND action IN ({HOST_ACTIVITY_ACTIONS})
                GROUP BY ALL HAVING count(*) <= 3
            ),
            nearest AS (
                SELECT logs.* FROM logs JOIN rare USING (action)
                WHERE canonical_host = ? AND lower(image) = image_key AND lower(command) = command_key
                    AND ts BETWEEN ? AND ?
                QUALIFY row_number() OVER (
                    PARTITION BY {EVENT_KEY} ORDER BY (log_id <> ?), {SOURCE_ORDER}
                ) = 1
            )
            SELECT {SELECT} FROM (
                SELECT * FROM nearest WHERE log_id <> ? ORDER BY abs(ts - ?), ts, log_id LIMIT ?
            ) ORDER BY ts, log_id
            """,
            [anchor.canonical_host, anchor.canonical_host, anchor.ts - window, anchor.ts + window,
             anchor.log_id, anchor.log_id, anchor.ts, limit],
        ).fetchall()
        return [LogRecord(*values) for values in rows]

    def host_rare_sessions(self, anchor, window=7200, max_sessions=3, per_session=10):
        """Group uncommon host-local actions by user session, ordered by activity and proximity."""
        if not anchor.canonical_host or anchor.ts is None or anchor.source_type.startswith("zeek_"):
            return []
        invalid = sorted(INVALID_LOGON_IDS)
        cursor = self.db.execute(
            f"""
            WITH frequency AS (
                SELECT action, lower(image) AS image_key, lower(command) AS command_key, count(*) AS freq
                FROM logs WHERE canonical_host = ? AND action IN ({HOST_ACTIVITY_ACTIONS})
                GROUP BY ALL
            ),
            candidates AS (
                SELECT logs.*,
                    CASE WHEN session_id NOT IN (SELECT unnest(?::VARCHAR[])) THEN session_id END AS sid,
                    CASE WHEN logon_id NOT IN (SELECT unnest(?::VARCHAR[])) THEN logon_id END AS lid,
                    trim(split_part(list_last(string_split(lower("user"), chr(92))), '@', 1)) AS account_key
                FROM logs JOIN frequency USING (action)
                WHERE canonical_host = ? AND ts BETWEEN ? AND ?
                  AND lower(image) = image_key AND lower(command) = command_key
                  AND (action = 'login' OR freq <= 3)
                  AND NOT starts_with(source_type, 'zeek_')
            ),
            aliases AS (
                SELECT lid, account_key, min(sid) AS sid
                FROM candidates WHERE sid IS NOT NULL AND lid IS NOT NULL
                GROUP BY lid, account_key HAVING count(DISTINCT sid) = 1
            ),
            grouped_events AS (
                SELECT candidates.*,
                    coalesce('session:' || candidates.sid, 'session:' || aliases.sid,
                             'logon:' || candidates.lid) AS session_key
                FROM candidates LEFT JOIN aliases USING (lid, account_key)
                WHERE candidates.sid IS NOT NULL OR candidates.lid IS NOT NULL
            ),
            timed_events AS (
                SELECT *, lag(ts) OVER (PARTITION BY {SESSION_EVENT_KEY} ORDER BY ts, log_id) AS previous_ts
                FROM grouped_events
            ),
            event_groups AS (
                SELECT *, count(*) FILTER (WHERE previous_ts IS NULL OR ts - previous_ts > 2) OVER (
                    PARTITION BY {SESSION_EVENT_KEY} ORDER BY ts, log_id ROWS UNBOUNDED PRECEDING
                ) AS event_group
                FROM timed_events
            ),
            source_events AS (
                SELECT *, row_number() OVER (
                    PARTITION BY {SESSION_EVENT_KEY}, event_group, source_type ORDER BY ts, log_id
                ) AS source_pos
                FROM event_groups
            ),
            deduped AS (
                SELECT * FROM source_events
                QUALIFY row_number() OVER (
                    PARTITION BY {SESSION_EVENT_KEY}, event_group, source_pos ORDER BY {SOURCE_ORDER}
                ) = 1
            ),
            sessions AS (
                SELECT session_key, account_key, min(ts) AS start_ts, max(ts) AS end_ts,
                    count(*) AS event_count,
                    count(*) FILTER (WHERE action IN ('create','command','privileged_command')) AS commands,
                    min(abs(ts - ?)) AS distance
                FROM deduped GROUP BY ALL
                HAVING count(*) >= 2 AND count(*) FILTER (WHERE action <> 'login') >= 1
                ORDER BY commands DESC, distance, session_key, account_key LIMIT ?
            )
            SELECT {SELECT}, session_key, account_key, start_ts, end_ts, event_count
            FROM deduped JOIN sessions USING (session_key, account_key)
            QUALIFY row_number() OVER (PARTITION BY session_key, account_key ORDER BY ts, log_id) <= ?
            ORDER BY commands DESC, distance, session_key, account_key, ts, log_id
            """,
            [anchor.canonical_host, invalid, invalid, anchor.canonical_host,
             anchor.ts - window, anchor.ts + window, anchor.ts, max_sessions, per_session],
        )
        result = {}
        for values in cursor.fetchall():
            key, user, start, end, count = values[len(COLUMNS):]
            summary = result.setdefault((key, user), {
                "session_key": key, "user": user, "start_ts": start, "end_ts": end,
                "event_count": count, "rows": [],
            })
            summary["rows"].append(LogRecord(*values[:len(COLUMNS)]))
        return list(result.values())

    def raw_record(self, row, check_deadline, max_rows=50000):
        """Replay a bounded source prefix on demand. Line numbers use ingest semantics."""
        if row.linenumber > max_rows:
            return row.raw_msg
        path = self.data_dir / Path(row.filepath)
        for line, body in enumerate(file_records(path, row.source_type), 1):
            if line % 1024 == 1:
                check_deadline()
            if line == row.linenumber:
                if isinstance(body, str):
                    return body.rstrip()[:4096]
                return json.dumps(body, ensure_ascii=False, default=str)[:4096]
        return row.raw_msg


def compact(row):
    """Keep identity coordinates, trim untrusted sensor text before model calls."""
    result = {}
    for key in COMPACT_FIELDS:
        value = getattr(row, key)
        if value not in (None, ""):
            result[key] = value[:380 if key == "command" else 160] if isinstance(value, str) else value
    return result
