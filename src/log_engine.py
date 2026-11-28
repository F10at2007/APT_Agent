"""Read-only query methods for local JSONL logs loaded into DuckDB."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path
from typing import Literal
from types import TracebackType

import duckdb

from .config import DEFAULT_QUERY_LIMIT, DEFAULT_SIGMA_ALERT_LIMIT
from .schema import TIMESTAMP_PATTERN, LogRecord, parse_timestamp

LOG_FIELDS = tuple(LogRecord.model_fields)
LogRow = dict[str, str | None]
LogGroups = dict[str, list[dict[str, str | int | None]]]
SQLValue = str | int | None
QueryParam = SQLValue | datetime | list[str]
Direction = Literal["before", "after", "around"]
MAX_QUERY_LIMIT = 100
PROCESS_TREE_DEPTH = 8
PID_FALLBACK_WINDOW = timedelta(minutes=5)
SELECT_LOG_FIELDS = ", ".join(f'"{field}"' for field in LOG_FIELDS)
STRUCTURED_LOG_FIELDS = ", ".join(f'"{field}"' for field in LOG_FIELDS if field != "raw_msg")
SUMMARY_FIELDS = ("channel", "host", "event_id", "process_name", "dst_ip")
LOGGER = logging.getLogger(__name__)
# Keep time comparisons independent of the machine timezone and the ICU extension.
# DuckDB needs explicit seconds when parsing a timestamp with a UTC offset.
EVENT_TIME = r"""TRY_CAST(
    regexp_replace("timestamp", '^(.{16})(Z|[+-]|$)', '\1:00\2')
    || CASE WHEN regexp_matches("timestamp", '(Z|[+-][0-9]{2}:[0-9]{2})$')
            THEN '' ELSE '+00:00' END
    AS TIMESTAMPTZ
)"""
FLOW_CHANNELS = """(
    (lower(channel) = 'microsoft-windows-sysmon/operational' AND event_id IN ('3', '22'))
    OR (lower(channel) = 'security' AND event_id IN ('4624', '5140', '5145'))
    OR lower(channel) IN ('zeek/conn', 'zeek/dns', 'zeek/http', 'zeek/dce_rpc',
                          'zeek/smb_mapping', 'zeek/smb_files', 'zeek/kerberos', 'zeek/ssl', 'zeek/files')
)"""


def _is_external_ip(value: str) -> bool:
    try:
        ip = ip_address(value)
        return ip.is_global and not ip.is_multicast
    except ValueError:
        return False


@dataclass
class LogPredicate:
    """A trusted SQL clause and its bound values, produced internally."""
    clause: str
    params: list[QueryParam]


class LogEngine:
    def __init__(self, log_path: str | Path, *, max_query_limit: int = MAX_QUERY_LIMIT,
                 recover_sysmon_source: bool = True) -> None:
        if not 1 <= max_query_limit <= MAX_QUERY_LIMIT:
            raise ValueError(f"max_query_limit must be between 1 and {MAX_QUERY_LIMIT}")
        self.max_query_limit = max_query_limit
        self.data_view_version=2 if recover_sysmon_source else 1
        path = Path(log_path).resolve()
        files = self._log_files(path)
        self._connection = duckdb.connect(":memory:")
        self.log_path = path
        try:
            columns = ", ".join(f'"{field}" VARCHAR' for field in LOG_FIELDS)
            self._connection.execute(f"CREATE TABLE logs ({columns}, event_time TIMESTAMPTZ)")
            if files:
                self._load_files(files)
            self._connection.create_function("is_external_ip", _is_external_ip)
            self.record_count = self._connection.sql("SELECT count(*) FROM logs").fetchall()[0][0]
        except Exception:
            self.close()
            raise
        if not self.record_count:
            LOGGER.info("日志路径中没有可调查的 JSONL 记录：%s", path)

    @staticmethod
    def _log_files(path: Path) -> list[Path]:
        if path.is_dir():
            return sorted(
                item for item in path.iterdir()
                if item.is_file() and item.suffix.lower() == ".jsonl"
            )
        if path.is_file() and path.suffix.lower() == ".jsonl":
            return [path]
        raise ValueError(f"日志路径必须是 JSONL 文件或现有目录：{path}")

    def _load_files(self, files: list[Path]) -> None:
        columns = ", ".join(f"'{field}': 'VARCHAR'" for field in LOG_FIELDS)
        self._connection.execute(
            f"INSERT INTO logs SELECT {SELECT_LOG_FIELDS}, {EVENT_TIME} "
            f"FROM read_ndjson(?, columns = {{{columns}}})",
            [[str(path) for path in files]],
        )
        if self.data_view_version>=2:
            self._connection.execute("""UPDATE logs SET
                image=coalesce(image,json_extract_string(TRY_CAST(raw_msg AS JSON),'$.SourceImage')),
                process_guid=coalesce(process_guid,json_extract_string(TRY_CAST(raw_msg AS JSON),'$.SourceProcessGuid'),
                    json_extract_string(TRY_CAST(raw_msg AS JSON),'$.SourceProcessGUID')),
                pid=coalesce(pid,json_extract_string(TRY_CAST(raw_msg AS JSON),'$.SourceProcessId')),
                process_name=coalesce(process_name,regexp_extract(
                    json_extract_string(TRY_CAST(raw_msg AS JSON),'$.SourceImage'),'[^\\\\/]+$',0))
                WHERE lower(channel)='microsoft-windows-sysmon/operational' AND event_id IN ('8','10')""")
        # Older normalized corpora retain these fields only in the original
        # Windows audit JSON. Recover identity without changing evidence IDs.
        self._connection.execute("""
            UPDATE logs SET
              logon_id = coalesce(logon_id, CASE WHEN event_id IN ('4624','4634') OR
                (event_id = '4688' AND TRY_CAST(json_extract_string(TRY_CAST(raw_msg AS JSON), '$.TargetLogonId') AS UBIGINT) > 0)
                THEN json_extract_string(TRY_CAST(raw_msg AS JSON), '$.TargetLogonId')
                ELSE json_extract_string(TRY_CAST(raw_msg AS JSON), '$.SubjectLogonId') END),
              user_sid = coalesce(user_sid, CASE WHEN event_id IN ('4624','4634') OR
                (event_id = '4688' AND TRY_CAST(json_extract_string(TRY_CAST(raw_msg AS JSON), '$.TargetLogonId') AS UBIGINT) > 0)
                THEN json_extract_string(TRY_CAST(raw_msg AS JSON), '$.TargetUserSid')
                ELSE json_extract_string(TRY_CAST(raw_msg AS JSON), '$.SubjectUserSid') END),
              logon_type = coalesce(logon_type, json_extract_string(TRY_CAST(raw_msg AS JSON), '$.LogonType')),
              logon_role = coalesce(logon_role, CASE WHEN event_id IN ('4624','4634') OR
                (event_id = '4688' AND TRY_CAST(json_extract_string(TRY_CAST(raw_msg AS JSON), '$.TargetLogonId') AS UBIGINT) > 0)
                THEN 'target' ELSE 'subject' END),
              session_user = coalesce(session_user, CASE WHEN event_id IN ('4624','4634') OR
                (event_id = '4688' AND TRY_CAST(json_extract_string(TRY_CAST(raw_msg AS JSON), '$.TargetLogonId') AS UBIGINT) > 0)
                THEN json_extract_string(TRY_CAST(raw_msg AS JSON), '$.TargetUserName')
                ELSE json_extract_string(TRY_CAST(raw_msg AS JSON), '$.SubjectUserName') END)
            WHERE lower(channel) = 'security' AND event_id IN ('4624','4634','4647','4688','4697','5140','5145')
        """)
        invalid = self._connection.execute(
            """SELECT log_id FROM logs
            WHERE coalesce(trim(log_id), '') = '' OR log_id <> trim(log_id)
               OR coalesce(trim(host), '') = '' OR host <> trim(host)
               OR raw_msg IS NULL OR event_time IS NULL
               OR NOT regexp_full_match("timestamp", ?)
            LIMIT 1""",
            [TIMESTAMP_PATTERN],
        ).fetchone()
        if invalid is not None:
            raise ValueError(f"JSONL 记录必须包含有效的 log_id、timestamp、host 和 raw_msg（log_id={invalid[0]!r}）")
        duplicate = self._connection.sql(
            "SELECT log_id FROM logs GROUP BY log_id HAVING count(*) > 1 LIMIT 1"
        ).fetchone()
        if duplicate is not None:
            raise ValueError(f"JSONL 存在重复 log_id：{duplicate[0]!r}")

    def close(self) -> None:
        self._connection.close()

    def __enter__(self) -> LogEngine:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def _page_limit(self, limit: int | None, offset: int = 0) -> int:
        if offset < 0:
            raise ValueError("offset must be non-negative")
        if limit is None:
            return min(DEFAULT_QUERY_LIMIT, self.max_query_limit)
        if not 1 <= limit <= self.max_query_limit:
            raise ValueError(f"limit must be between 1 and {self.max_query_limit}")
        return limit

    def _query(
        self, condition: str, params: list[QueryParam], limit: int,
        offset: int = 0, *, descending: bool = False,
    ) -> list[LogRow]:
        order = "DESC" if descending else "ASC"
        cursor = self._connection.execute(
            f"SELECT {SELECT_LOG_FIELDS} FROM logs WHERE {condition} "
            f"ORDER BY event_time {order}, log_id {order} LIMIT ? OFFSET ?",
            [*params, limit, offset],
        )
        return [dict(zip(LOG_FIELDS, row)) for row in cursor.fetchall()]

    @staticmethod
    def _filters(
        host: str | None = None,
        start_time: str | None = None,
        end_time: str | None = None,
        event_ids: list[str] | None = None,
        exclude_event_ids: list[str] | None = None,
    ) -> tuple[list[str], list[QueryParam]]:
        conditions: list[str] = []
        params: list[QueryParam] = []
        start = parse_timestamp(start_time) if start_time is not None else None
        end = parse_timestamp(end_time) if end_time is not None else None
        if start is not None and end is not None and start > end:
            raise ValueError("start_time must not be after end_time")
        for clause, value in (
            ("host = ?", host),
            ("event_time >= ?", start),
            ("event_time <= ?", end),
            ("coalesce(event_id IN (SELECT unnest(?::VARCHAR[])), false)", event_ids),
            ("NOT coalesce(event_id IN (SELECT unnest(?::VARCHAR[])), false)", exclude_event_ids),
        ):
            if value is not None:
                conditions.append(clause)
                params.append(value)
        return conditions, params

    def query_time_window(
        self,
        host: str,
        center_time: str,
        minutes_before: int = 10,
        minutes_after: int = 10,
        limit: int | None = None,
        *,
        direction: Direction = "around",
        event_ids: list[str] | None = None,
        exclude_event_ids: list[str] | None = None,
        offset: int = 0,
    ) -> list[LogRow]:
        if min(minutes_before, minutes_after) < 0:
            raise ValueError("time-window offsets must be non-negative")
        if direction not in ("before", "after", "around"):
            raise ValueError("direction must be before, after, or around")
        size = self._page_limit(limit, offset)
        center = parse_timestamp(center_time)
        start = center - timedelta(minutes=minutes_before)
        end = center + timedelta(minutes=minutes_after)
        conditions, params = self._filters(
            host, start.isoformat(), end.isoformat(), event_ids, exclude_event_ids
        )
        base = " AND ".join(conditions)
        if direction == "before":
            return self._query(f"{base} AND event_time <= ?", [*params, center], size, offset, descending=True)
        if direction == "after":
            return self._query(f"{base} AND event_time >= ?", [*params, center], size, offset)

        # Around applies the offset independently to both sides. The anchor is on the after side.
        before = self._query(
            f"{base} AND event_time < ?", [*params, center], size // 2, offset, descending=True
        )
        after = self._query(f"{base} AND event_time >= ?", [*params, center], size - size // 2, offset)
        return list(reversed(before)) + after

    def query_logs(
        self, *, channel: str | None = None, host: str | None = None, user: str | None = None,
        process_name: str | None = None, parent_process: str | None = None,
        src_ip: str | None = None, dst_ip: str | None = None,
        src_port: str | None = None, dst_port: str | None = None, network_uid: str | None = None,
        target_filename: str | None = None, pipe_name: str | None = None, query_name: str | None = None,
        event_ids: list[str] | None = None, exclude_event_ids: list[str] | None = None,
        start_time: str | None = None, end_time: str | None = None, offset: int = 0, limit: int | None = None,
    ) -> list[LogRow]:
        conditions, params = self._filters(host, start_time, end_time, event_ids, exclude_event_ids)
        for field, value in (
            ("channel", channel), ("user", user), ("process_name", process_name), ("parent_process", parent_process),
            ("src_ip", src_ip), ("dst_ip", dst_ip), ("src_port", src_port), ("dst_port", dst_port),
            ("network_uid", network_uid), ("target_filename", target_filename),
            ("pipe_name", pipe_name), ("query_name", query_name),
        ):
            if value is not None:
                conditions.append(f'"{field}" = ?')
                params.append(value)
        return self._query(" AND ".join(conditions) or "TRUE", params, self._page_limit(limit, offset), offset)

    def get_logon_session(
        self, log_id: str, window_minutes: int = 5, *, offset: int = 0, limit: int | None = None,
        event_ids: list[str] | None = None, exclude_event_ids: list[str] | None = None,
    ) -> list[LogRow]:
        """Find audit evidence with the same host, non-system LUID and account SID.

        Session membership is a correlation lead, not an attack classification.
        A mandatory bounded window limits LUID reuse across reboots.
        """
        if not 1 <= window_minutes <= 60:
            raise ValueError('window_minutes must be between 1 and 60')
        rows = self.get_log_by_id(log_id)
        if not rows:
            raise ValueError('Unknown session anchor log_id')
        anchor = rows[0]
        luid = anchor.get('logon_id') or ''
        try:
            number = int(luid, 16 if luid.lower().startswith('0x') else 10)
        except ValueError:
            raise ValueError('Anchor has no valid audit logon ID') from None
        sid = anchor.get('user_sid')
        if number <= 0 or number in {0x3e7,0x3e4,0x3e5} or (sid or '').upper() in {'','-','S-1-0-0','S-1-5-18','S-1-5-19','S-1-5-20'}:
            raise ValueError('Anchor requires a non-system logon ID and account SID')
        center = parse_timestamp(anchor['timestamp'])
        conditions, params = self._filters(anchor['host'], (center-timedelta(minutes=window_minutes)).isoformat(),
            (center+timedelta(minutes=window_minutes)).isoformat(), event_ids, exclude_event_ids)
        conditions.extend(["lower(channel) = 'security'", 'TRY_CAST(logon_id AS UBIGINT) = ?', 'user_sid = ?'])
        params.extend([number,sid])
        return self._query(' AND '.join(conditions), params, self._page_limit(limit, offset), offset)

    def correlate_network_flow(
        self, *, src_ip: str | None = None, dst_ip: str | None = None,
        network_uid: str | None = None, src_port: str | None = None, dst_port: str | None = None,
        protocol: str | None = None, center_time: str | None = None, window_minutes: int = 5,
        offset: int = 0, limit: int | None = None,
    ) -> list[LogRow]:
        if not network_uid and not (src_ip and dst_ip):
            raise ValueError("provide network_uid or both src_ip and dst_ip")
        if network_uid and (src_ip or dst_ip):
            raise ValueError("provide network_uid or an IP pair, using one selector at a time")
        if not 0 <= window_minutes <= 1440:
            raise ValueError("window_minutes must be between 0 and 1440")
        size = self._page_limit(limit, offset)
        center = parse_timestamp(center_time) if center_time else None
        radius = timedelta(minutes=window_minutes)
        conditions, params = self._filters(
            start_time=(center - radius).isoformat() if center else None,
            end_time=(center + radius).isoformat() if center else None,
        )
        where = " AND ".join([FLOW_CHANNELS, *conditions])
        # UID anchors retain their own time even when the caller has no center.
        # Only expand across channels when both endpoint addresses match.
        if network_uid:
            seeds = """SELECT item.src_ip, item.dst_ip,
                              coalesce(item.src_port, conn.src_port) AS src_port,
                              coalesce(item.dst_port, conn.dst_port) AS dst_port,
                              coalesce(conn.protocol, item.protocol) AS protocol,
                              item.query_name, item.event_time, item.log_id
                       FROM candidates AS item LEFT JOIN candidates AS conn
                         ON item.network_uid = conn.network_uid AND conn.channel = 'zeek/conn'
                        AND item.src_ip = conn.src_ip AND item.dst_ip = conn.dst_ip
                        AND (item.src_port IS NULL OR item.src_port = conn.src_port)
                        AND (item.dst_port IS NULL OR item.dst_port = conn.dst_port)
                       WHERE item.network_uid = ?
                       AND (? IS NULL OR coalesce(item.src_port, conn.src_port) = ?)
                       AND (? IS NULL OR coalesce(item.dst_port, conn.dst_port) = ?)
                       AND (? IS NULL OR lower(coalesce(conn.protocol, item.protocol)) = lower(?))"""
            seed_params = [network_uid, src_port, src_port, dst_port, dst_port, protocol, protocol]
        else:
            seeds = """SELECT ?::VARCHAR AS src_ip, ?::VARCHAR AS dst_ip, ?::VARCHAR AS src_port,
                              ?::VARCHAR AS dst_port, ?::VARCHAR AS protocol, NULL::VARCHAR AS query_name,
                              NULL::TIMESTAMPTZ AS event_time, NULL::VARCHAR AS log_id"""
            seed_params = [src_ip, dst_ip, src_port, dst_port, protocol]
        directions = []
        for source, target in (("src", "dst"), ("dst", "src")):
            directions.append(f"""(
                candidate.src_ip = seed.{source}_ip AND candidate.dst_ip = seed.{target}_ip
                AND (seed.{source}_port IS NULL OR candidate.src_port = seed.{source}_port)
                AND (seed.{target}_port IS NULL OR candidate.dst_port = seed.{target}_port)
            )""")
        endpoints = " OR ".join(directions)
        cursor = self._connection.execute(
            f"""WITH candidates AS (SELECT * FROM logs WHERE {where}), seeds AS ({seeds})
                SELECT {SELECT_LOG_FIELDS} FROM candidates AS candidate
                WHERE log_id IN (SELECT log_id FROM seeds) OR (
                  (? IS NULL OR candidate.network_uid IS NULL OR candidate.network_uid = ?) AND EXISTS (
                    SELECT 1 FROM seeds AS seed
                    WHERE (seed.event_time IS NULL OR
                           candidate.event_time BETWEEN seed.event_time - to_minutes(?)
                                                    AND seed.event_time + to_minutes(?))
                    AND (
                        (({endpoints}) AND (
                            lower(seed.protocol) NOT IN ('tcp', 'udp', 'icmp')
                            OR seed.protocol IS NULL OR candidate.protocol IS NULL
                            OR lower(candidate.protocol) NOT IN ('tcp', 'udp', 'icmp')
                            OR lower(candidate.protocol) = lower(seed.protocol)
                        ))
                        OR (candidate.event_id = '22' AND lower(candidate.query_name) = lower(seed.query_name)
                            AND (candidate.src_ip = seed.src_ip OR candidate.host = seed.src_ip))
                        OR (lower(candidate.channel) = 'security' AND candidate.dst_ip IS NULL
                            AND candidate.host = seed.dst_ip AND candidate.src_ip = seed.src_ip
                            AND (seed.src_port IS NULL OR candidate.src_port = seed.src_port))
                    )
                  )
                )
                ORDER BY event_time, log_id LIMIT ? OFFSET ?""",
            [*params, *seed_params, network_uid, network_uid, window_minutes, window_minutes, size, offset],
        )
        return [dict(zip(LOG_FIELDS, row)) for row in cursor.fetchall()]

    def profile_baselines(
        self, host: str | None = None, start_time: str | None = None,
        end_time: str | None = None, *, limit: int | None = None,
    ) -> LogGroups:
        """Summarize observations in scope and surface candidates for triage."""
        size = self._page_limit(limit)
        conditions, params = self._filters(host, start_time, end_time)
        scope = " AND ".join(conditions) or "TRUE"
        process = """SELECT host, parent_process, process_name, count(*) AS n,
                            first(log_id ORDER BY event_time, log_id) AS log_id
                     FROM scoped
                     WHERE event_id IN ('1', '4688') AND process_name <> '' AND parent_process <> ''
                     GROUP BY host, parent_process, process_name"""
        destination = """SELECT dst_ip, dst_port, count(DISTINCT coalesce(network_uid, log_id)) AS n,
                                first(log_id ORDER BY event_time, log_id) AS log_id
                         FROM scoped WHERE dst_ip <> '' AND dst_port <> ''
                         GROUP BY dst_ip, dst_port"""
        queries = {
            "frequent_processes": f"SELECT * FROM ({process}) ORDER BY n DESC, host, parent_process, process_name",
            "frequent_destinations": f"SELECT * FROM ({destination}) ORDER BY n DESC, dst_ip, dst_port",
            "rare_processes": f"SELECT * FROM ({process}) WHERE n <= 2 ORDER BY n, host, parent_process, process_name",
            "rare_external_destinations": f"""SELECT * FROM ({destination})
                WHERE n <= 2 AND is_external_ip(dst_ip) ORDER BY n, dst_ip, dst_port""",
            "unusual_execution_paths": r"""SELECT DISTINCT ON (host, lower(path)) host, path, log_id, "timestamp"
                FROM (SELECT *, coalesce(nullif(image, ''), process_name) AS path FROM scoped
                      WHERE event_id IN ('1', '4688'))
                WHERE regexp_matches(replace(lower(path), chr(92), '/'), '/(users|programdata|temp|public|tmp)/')
                ORDER BY host, lower(path), event_time, log_id""",
            "failed_then_successful_logons": """SELECT success.host, success.src_ip, success."user",
                       failure.log_id AS failure_log_id, success.log_id, success."timestamp"
                FROM (SELECT * FROM scoped WHERE lower(channel) = 'security' AND event_id = '4624') AS success
                ASOF JOIN (
                    SELECT host, src_ip, event_time, min(log_id) AS log_id
                    FROM scoped WHERE lower(channel) = 'security' AND event_id = '4625'
                    GROUP BY host, src_ip, event_time
                ) AS failure
                ON success.host = failure.host AND success.src_ip = failure.src_ip
                AND success.event_time > failure.event_time
                WHERE success.src_ip NOT IN ('', '-') AND success.event_time <= failure.event_time + INTERVAL '5 minutes'
                ORDER BY success.event_time, success.log_id""",
        }
        groups: LogGroups = {}
        for name, query in queries.items():
            cursor = self._connection.execute(
                f"WITH scoped AS (SELECT * FROM logs WHERE {scope}) {query} LIMIT ?", [*params, size],
            )
            fields = [col[0] if col[0] != "n" else "count" for col in cursor.description]
            groups[name] = [dict(zip(fields, row)) for row in cursor.fetchall()]
        return groups

    def inspect_execution(self, log_id: str, history_minutes: int = 1440,
                          exclusion_minutes: int = 5, limit: int = 5) -> dict:
        from .execution_context import inspect_execution
        return inspect_execution(self, log_id, history_minutes, exclusion_minutes, limit)

    def get_memory_target(self, log_id: str, lookback_minutes: int = 1440, limit: int = 20) -> list[LogRow]:
        from .memory_evidence import memory_target_records
        return memory_target_records(self, log_id, lookback_minutes, limit)

    def get_action_evidence(self, log_ids: list[str], limit: int = 100) -> list[LogRow]:
        from .action_lookup import get_action_evidence
        return get_action_evidence(self,log_ids,limit)

    def get_process_tree(
        self, host: str, process_name: str | None = None, limit: int | None = None,
        *, process_guid: str | None = None, pid: str | None = None,
        center_time: str | None = None,
        event_ids: list[str] | None = None, exclude_event_ids: list[str] | None = None,
    ) -> list[LogRow]:
        size = self._page_limit(limit)
        conditions, params = self._filters(
            host=host, event_ids=event_ids, exclude_event_ids=exclude_event_ids
        )
        # Keep event filters out of seed lookup and GUID/PID traversal.
        where = " AND ".join(conditions)
        if process_guid:
            seeds = {process_guid.lower()}
        else:
            if pid:
                field, value, fallback = "pid", pid, "parent_pid"
            elif process_name:
                field, value, fallback = "process_name", process_name, "parent_process"
            else:
                raise ValueError("provide process_guid, pid, or process_name")
            selector = (f"TRY_CAST({field} AS BIGINT) = TRY_CAST(? AS BIGINT)" if pid
                        else f"lower({field}) = lower(?)")
            seeds = {
                guid for (guid,) in self._connection.execute(
                    f"SELECT DISTINCT lower(process_guid) FROM logs "
                    f"WHERE host = ? AND {selector} AND process_guid <> ''",
                    [host, value],
                ).fetchall()
            }
            if pid and len(seeds) > 1 and center_time is None:
                raise ValueError("PID maps to multiple process instances; provide process_guid or center_time")
            if pid and center_time is not None:
                center = parse_timestamp(center_time)
                if len(seeds) > 1:
                    # Pick the process instance last observed at/before the anchor.
                    # Future instances are considered only if no preceding observation exists.
                    nearest = self._connection.execute(
                        """SELECT lower(process_guid) FROM logs WHERE host = ?
                           AND TRY_CAST(pid AS BIGINT) = TRY_CAST(? AS BIGINT) AND process_guid <> ''
                           ORDER BY CASE WHEN event_time <= ? THEN 0 ELSE 1 END,
                                    abs(epoch(event_time) - epoch(?::TIMESTAMPTZ)), log_id LIMIT 1""",
                        [host, pid, center, center],
                    ).fetchone()
                    seeds = {nearest[0]} if nearest else set()
                conditions.extend(["event_time >= ?", "event_time <= ?"])
                params.extend([center - PID_FALLBACK_WINDOW, center + PID_FALLBACK_WINDOW])
                where = " AND ".join(conditions)
            if not seeds:
                if pid and center_time is None:
                    raise ValueError("GUID-less PID lookup requires center_time to bound PID reuse")
                fallback_selector = (f"TRY_CAST({fallback} AS BIGINT) = TRY_CAST(? AS BIGINT)" if pid
                                     else f"lower({fallback}) = lower(?)")
                return self._query(
                    f"{where} AND ({selector} OR {fallback_selector})",
                    [*params, value, value], size,
                )

        related = set(seeds)
        for source, target in (("process_guid", "parent_process_guid"), ("parent_process_guid", "process_guid")):
            frontier = seeds
            visited = set(seeds)
            for _ in range(PROCESS_TREE_DEPTH):
                frontier = {
                    guid for (guid,) in self._connection.execute(
                        f"SELECT DISTINCT lower({target}) FROM logs WHERE host = ? "
                        f"AND lower({source}) IN (SELECT unnest(?::VARCHAR[])) AND {target} <> ''",
                        [host, sorted(frontier)],
                    ).fetchall()
                } - visited
                if not frontier:
                    break
                visited.update(frontier)
            related.update(visited)
        related_guids = sorted(related)
        pid_predicate = self._pid_instance_predicate(host, related_guids)
        return self._query(
            f"{where} AND (lower(process_guid) IN (SELECT unnest(?::VARCHAR[])) "
            f"OR (coalesce(process_guid, '') = '' AND ({pid_predicate.clause})))",
            [*params, related_guids, *pid_predicate.params], size,
        )

    def _pid_instance_predicate(self, host: str, guids: list[str]) -> LogPredicate:
        """Bridge GUID-less events only inside the observed process lifetime.

        Missing termination is bounded by the next creation reusing the PID, or
        five minutes past the last GUID-bearing observation when neither exists.
        Source timestamps may differ by up to five seconds across channels.
        """
        cursor = self._connection.execute(
            """SELECT lower(process_guid), TRY_CAST(pid AS BIGINT) AS process_id,
                      epoch_us(min(event_time)), epoch_us(max(event_time)),
                      epoch_us(min(event_time) FILTER (WHERE event_id = '5'))
               FROM logs WHERE host = ? AND lower(process_guid) IN (SELECT unnest(?::VARCHAR[]))
                 AND TRY_CAST(pid AS BIGINT) > 0 GROUP BY lower(process_guid), process_id""",
            [host, guids],
        )
        predicates, params = [], []
        for guid, number, first, last, termination in cursor.fetchall():
            first = datetime.fromtimestamp(first / 1_000_000, timezone.utc)
            last = datetime.fromtimestamp(last / 1_000_000, timezone.utc)
            if termination is not None:
                termination = datetime.fromtimestamp(termination / 1_000_000, timezone.utc)
            next_creation = self._connection.execute(
                """SELECT epoch_us(min(event_time)) FROM logs WHERE host = ? AND TRY_CAST(pid AS BIGINT) = ?
                   AND event_time > ? AND (
                     (event_id = '1' AND lower(process_guid) <> ?)
                     OR (event_id = '4688' AND lower(channel) = 'security'))""",
                [host, number, first + timedelta(seconds=5), guid],
            ).fetchone()[0]
            if next_creation is not None:
                next_creation = datetime.fromtimestamp(next_creation / 1_000_000, timezone.utc)
            end = termination + timedelta(seconds=5) if termination else (
                next_creation if next_creation else last + PID_FALLBACK_WINDOW
            )
            if next_creation:
                end = min(end, next_creation - timedelta(seconds=5))
            predicates.append(
                "((TRY_CAST(pid AS BIGINT) = ? OR TRY_CAST(parent_pid AS BIGINT) = ?) "
                "AND event_time BETWEEN ? AND ?)"
            )
            params.extend((number, number, first - timedelta(seconds=5), end))
        return LogPredicate(" OR ".join(predicates) or "FALSE", params)

    def summarize_logs(
        self, host: str | None = None, start_time: str | None = None,
        end_time: str | None = None, event_ids: list[str] | None = None,
        exclude_event_ids: list[str] | None = None, *, limit: int | None = None,
    ) -> dict[str, list[dict[str, str | int | None]]]:
        size = self._page_limit(limit)
        conditions, params = self._filters(host, start_time, end_time, event_ids, exclude_event_ids)
        where = " AND ".join(conditions) or "TRUE"
        return {
            field: [
                {field: value, "count": count}
                for value, count in self._connection.execute(
                    f'SELECT "{field}", count(*) AS n FROM logs WHERE {where} '
                    f'GROUP BY "{field}" ORDER BY n DESC, "{field}" LIMIT ?',
                    [*params, size],
                ).fetchall()
            ]
            for field in SUMMARY_FIELDS
        }

    def search_entity_across_hosts(
        self, keyword: str, limit: int | None = None, *, host: str | None = None,
        event_ids: list[str] | None = None, exclude_event_ids: list[str] | None = None,
        start_time: str | None = None, end_time: str | None = None, offset: int = 0,
    ) -> list[LogRow]:
        if not keyword.strip():
            raise ValueError("keyword must not be empty")
        size = self._page_limit(limit, offset)
        conditions, params = self._filters(host, start_time, end_time, event_ids, exclude_event_ids)
        # A term without a space cannot span the separator between fields. Search
        # raw payloads separately to avoid copying them into a new string per row.
        if " " in keyword:
            conditions.append(f"contains(lower(concat_ws(' ', {SELECT_LOG_FIELDS})), lower(?))")
            params.append(keyword)
        else:
            conditions.append(
                f"(contains(lower(concat_ws(' ', {STRUCTURED_LOG_FIELDS})), lower(?)) "
                "OR contains(lower(raw_msg), lower(?)))"
            )
            params.extend((keyword, keyword))
        return self._query(" AND ".join(conditions), params, size, offset)

    def get_log_by_id(self, log_id: str) -> list[LogRow]:
        return self.get_logs_by_ids([log_id])

    def get_logs_by_ids(self, log_ids: list[str]) -> list[LogRow]:
        unique_ids = list(dict.fromkeys(log_ids))
        rows = self._query("log_id IN (SELECT unnest(?::VARCHAR[]))", [unique_ids], len(unique_ids))
        by_id = {row["log_id"]: row for row in rows}
        return [by_id[log_id] for log_id in unique_ids if log_id in by_id]

    def match_selection(
        self, selection: dict[str, SQLValue] | LogPredicate,
        limit: int = DEFAULT_SIGMA_ALERT_LIMIT, *, rule_name: str = "selection",
    ) -> list[LogRow]:
        if limit < 1:
            raise ValueError("Sigma alert limit must be positive")
        if isinstance(selection, LogPredicate):
            predicate = selection
        else:
            if not selection or any(field not in LOG_FIELDS for field in selection):
                raise ValueError("selection must contain known log fields")
            conditions: list[str] = []
            params: list[QueryParam] = []
            for field, value in selection.items():
                if value is None:
                    conditions.append(f'"{field}" IS NULL')
                else:
                    conditions.append(f'"{field}" = ?')
                    params.append(str(value))
            predicate = LogPredicate(" AND ".join(conditions), params)
        rows = self._query(predicate.clause, predicate.params, limit + 1)
        if len(rows) > limit:
            LOGGER.warning("Sigma rule %s exceeded its alert limit (%d); returning the first %d matches",
                           rule_name, limit, limit)
        return rows[:limit]
