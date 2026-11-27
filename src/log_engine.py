"""Read-only query methods for local JSONL logs loaded into DuckDB."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Literal
from types import TracebackType

import duckdb

from .config import DEFAULT_QUERY_LIMIT, DEFAULT_SIGMA_ALERT_LIMIT
from .schema import TIMESTAMP_PATTERN, LogRecord, parse_timestamp

LOG_FIELDS = tuple(LogRecord.model_fields)
LogRow = dict[str, str | None]
SQLValue = str | int | None
QueryParam = SQLValue | datetime | list[str]
Direction = Literal["before", "after", "around"]
MAX_QUERY_LIMIT = 100
PROCESS_TREE_DEPTH = 8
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


@dataclass
class LogPredicate:
    """A trusted SQL clause and its bound values, produced internally."""
    clause: str
    params: list[QueryParam]


class LogEngine:
    def __init__(self, log_path: str | Path, *, max_query_limit: int = MAX_QUERY_LIMIT) -> None:
        if not 1 <= max_query_limit <= MAX_QUERY_LIMIT:
            raise ValueError(f"max_query_limit must be between 1 and {MAX_QUERY_LIMIT}")
        self.max_query_limit = max_query_limit
        path = Path(log_path).resolve()
        files = self._log_files(path)
        self._connection = duckdb.connect(":memory:")
        self.log_path = path
        try:
            columns = ", ".join(f'"{field}" VARCHAR' for field in LOG_FIELDS)
            self._connection.execute(f"CREATE TABLE logs ({columns}, event_time TIMESTAMPTZ)")
            if files:
                self._load_files(files)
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

    def get_process_tree(
        self, host: str, process_name: str | None = None, limit: int | None = None,
        *, process_guid: str | None = None, pid: str | None = None,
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
            seeds = {
                guid for (guid,) in self._connection.execute(
                    f"SELECT DISTINCT lower(process_guid) FROM logs "
                    f"WHERE host = ? AND lower({field}) = lower(?) AND process_guid <> ''",
                    [host, value],
                ).fetchall()
            }
            if not seeds:
                return self._query(
                    f"{where} AND (lower({field}) = lower(?) OR lower({fallback}) = lower(?))",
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
        related_pids = {
            value for (value,) in self._connection.execute(
                "SELECT DISTINCT lower(pid) FROM logs WHERE host = ? "
                "AND lower(process_guid) IN (SELECT unnest(?::VARCHAR[])) AND pid <> ''",
                [host, related_guids],
            ).fetchall()
        }
        if pid:
            related_pids.add(pid.lower())
        # Security 4688 can encode the same PID in hex that Sysmon stores in decimal.
        for value in tuple(related_pids):
            try:
                number = int(value, 16 if value.startswith("0x") else 10)
            except ValueError:
                continue
            related_pids.update((str(number), hex(number)))
        pids = sorted(related_pids)
        return self._query(
            f"{where} AND (lower(process_guid) IN (SELECT unnest(?::VARCHAR[])) "
            "OR (coalesce(process_guid, '') = '' AND (lower(pid) IN (SELECT unnest(?::VARCHAR[])) "
            "OR lower(parent_pid) IN (SELECT unnest(?::VARCHAR[])))))",
            [*params, related_guids, pids, pids], size,
        )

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
