"""Read-only query methods for local JSONL logs loaded into DuckDB."""

from __future__ import annotations

import logging
from datetime import timedelta
from pathlib import Path
from types import TracebackType

import duckdb

from .config import DEFAULT_QUERY_LIMIT
from .schema import TIMESTAMP_PATTERN, LogRecord, parse_timestamp

LOG_FIELDS = tuple(LogRecord.model_fields)
LogRow = dict[str, str | None]
SQLValue = str | int | None
LOGGER = logging.getLogger(__name__)
# Keep time comparisons independent of the machine timezone and the ICU extension.
# DuckDB needs explicit seconds when parsing a timestamp with a UTC offset.
EVENT_TIME = r"""TRY_CAST(
    regexp_replace("timestamp", '^(.{16})(Z|[+-]|$)', '\1:00\2')
    || CASE WHEN regexp_matches("timestamp", '(Z|[+-][0-9]{2}:[0-9]{2})$')
            THEN '' ELSE '+00:00' END
    AS TIMESTAMPTZ
)"""


class LogEngine:
    def __init__(self, log_path: str | Path) -> None:
        path = Path(log_path).resolve()
        files = self._log_files(path)
        self._connection = duckdb.connect(":memory:")
        self.log_path = path
        try:
            columns = ", ".join(f'"{field}" VARCHAR' for field in LOG_FIELDS)
            self._connection.execute(f"CREATE TABLE logs ({columns})")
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
            f"INSERT INTO logs SELECT * FROM read_ndjson(?, columns = {{{columns}}})",
            [[str(path) for path in files]],
        )
        invalid = self._connection.execute(
            f"""SELECT log_id FROM logs
            WHERE coalesce(trim(log_id), '') = '' OR log_id <> trim(log_id)
               OR coalesce(trim(host), '') = '' OR host <> trim(host)
               OR raw_msg IS NULL OR {EVENT_TIME} IS NULL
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

    def _query(self, condition: str, params: list[SQLValue], limit: int) -> list[LogRow]:
        if not 1 <= limit <= DEFAULT_QUERY_LIMIT:
            raise ValueError(f"limit must be between 1 and {DEFAULT_QUERY_LIMIT}")
        cursor = self._connection.execute(
            f"SELECT * FROM logs WHERE {condition} ORDER BY {EVENT_TIME}, log_id LIMIT ?",
            [*params, limit],
        )
        return [dict(zip(LOG_FIELDS, row)) for row in cursor.fetchall()]

    def query_time_window(
        self,
        host: str,
        center_time: str,
        minutes_before: int = 10,
        minutes_after: int = 10,
        limit: int = DEFAULT_QUERY_LIMIT,
    ) -> list[LogRow]:
        if min(minutes_before, minutes_after) < 0:
            raise ValueError("time-window offsets must be non-negative")
        center = parse_timestamp(center_time)
        start = center - timedelta(minutes=minutes_before)
        end = center + timedelta(minutes=minutes_after)
        return self._query(
            f"host = ? AND {EVENT_TIME} BETWEEN CAST(? AS TIMESTAMPTZ) AND CAST(? AS TIMESTAMPTZ)",
            [host, start.isoformat(), end.isoformat()],
            limit,
        )

    def get_process_tree(
        self, host: str, process_name: str, limit: int = DEFAULT_QUERY_LIMIT
    ) -> list[LogRow]:
        return self._query(
            "host = ? AND (lower(process_name) = lower(?) OR lower(parent_process) = lower(?))",
            [host, process_name, process_name],
            limit,
        )

    def search_entity_across_hosts(
        self, keyword: str, limit: int = DEFAULT_QUERY_LIMIT
    ) -> list[LogRow]:
        if not keyword.strip():
            raise ValueError("keyword must not be empty")
        fields = ", ".join(f'"{field}"' for field in LOG_FIELDS)
        return self._query(
            f"contains(lower(concat_ws(' ', {fields})), lower(?))", [keyword], limit
        )

    def get_log_by_id(self, log_id: str) -> list[LogRow]:
        return self._query("log_id = ?", [log_id], 1)

    def match_selection(
        self, selection: dict[str, SQLValue], limit: int = DEFAULT_QUERY_LIMIT
    ) -> list[LogRow]:
        if not selection or any(field not in LOG_FIELDS for field in selection):
            raise ValueError("selection must contain known log fields")
        conditions: list[str] = []
        params: list[SQLValue] = []
        for field, value in selection.items():
            if value is None:
                conditions.append(f'"{field}" IS NULL')
            else:
                conditions.append(f'"{field}" = ?')
                params.append(str(value))
        return self._query(" AND ".join(conditions), params, limit)
