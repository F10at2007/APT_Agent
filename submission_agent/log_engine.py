"""Per-scenario DuckDB store with bounded, parameterized evidence queries."""
from contextlib import contextmanager
from dataclasses import fields
import ipaddress
import json
import math
from operator import attrgetter
from pathlib import Path
import re
import tempfile
import threading
import time
from urllib.parse import urlsplit

import duckdb

from .records import LogRecord, address, file_records, indexed_records, norm


SESSION_BOOTSTRAP_BINS = ("login", "bash", "sh", "dash", "zsh", "fish",
                          "cmd.exe", "powershell.exe", "pwsh", "pwsh.exe")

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
         WHEN 'syslog' THEN 2 WHEN 'zeek_conn' THEN 3 ELSE 4 END, ts, log_id
"""
NETWORK = "'flow','conn','ssl','http','dns','files'"
REMOTE = "'login','share','service','task','create'"
ACCOUNT_SQL = """trim(split_part(list_last(string_split(lower("user"), chr(92))), '@', 1))"""
SQL_START = re.compile(r"\A(?:\s|--[^\n]*(?:\n|$)|/\*[\s\S]*?\*/)*(?:select|with)\b", re.I)
SQL_LITERAL = re.compile(r"'(?:''|[^'])*'|--[^\n]*|/\*[\s\S]*?\*/")
SQL_DENY = re.compile(
    r"\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|ATTACH|DETACH|COPY|EXPORT|IMPORT|LOAD|"
    r"INSTALL|PRAGMA|CALL|GLOB|HTTP)\b|\b(?:READ_|HTTPS?://)", re.I,
)
SQL_FUNCTIONS = frozenset("""
    count count_star approx_count_distinct sum avg min max median stddev stddev_pop quantile_cont
    first last arg_min arg_max lower upper trim ltrim rtrim length substr substring split_part
    replace regexp_matches regexp_extract starts_with ends_with contains concat abs round floor ceil
    greatest least nullif ifnull date_trunc date_part to_timestamp epoch lag lead row_number rank
    dense_rank strftime list string_agg + - * / % // ** ~~ !~~ ~~* !~~* like_escape not_like_escape
""".split())


def _validate_query_tree(tree):
    statements = tree.get("statements", [])
    if len(statements) != 1 or tree.get("error"):
        raise ValueError("Expected one supported SELECT statement")
    tables = {"logs"}
    nodes = []
    pending = [statements]
    while pending:
        item = pending.pop()
        if isinstance(item, list):
            pending.extend(item)
        elif isinstance(item, dict):
            nodes.append(item)
            ctes = item.get("cte_map", {}).get("map", [])
            tables.update(cte["key"].casefold() for cte in ctes)
            pending.extend(item.values())
    for node in nodes:
        kind = node.get("type")
        if kind == "BASE_TABLE":
            if (node["table_name"].casefold() not in tables or node.get("catalog_name")
                    or node.get("schema_name", "").casefold() not in {"", "main"}):
                raise ValueError("Only logs and query-local CTEs are available")
        if kind in ("TABLE_FUNCTION", "RECURSIVE_CTE_NODE", "PIVOT"):
            raise ValueError("Unsupported SQL source")
        if "function_name" in node:
            name = node["function_name"].casefold()
            if ((name and name not in SQL_FUNCTIONS) or node.get("schema") or node.get("catalog")
                    or node.get("export_state")):
                raise ValueError("Unsupported SQL function")
SOURCE_PRIORITY = {name: rank for rank, name in enumerate(("ecar", "sysmon", "syslog", "zeek_conn"))}
SYSTEM_ACCOUNTS = {"", "-", "system", "local system", "local service", "network service",
                   "anonymous logon", "root", "daemon", "nobody"}


def target_endpoint(target):
    """Extract a literal address or explicit URL/UNC host from recorded targets."""
    if not target:
        return "", ""
    value = target.strip()
    try:
        return address(str(ipaddress.ip_address(value.strip("[]")))), ""
    except ValueError:
        pass
    url = value.replace(chr(92), "/") if value.startswith(chr(92) * 2) else value
    if not (url.startswith("//") or "://" in url):
        return "", ""
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return "", ""
    try:
        return address(str(ipaddress.ip_address(host))), ""
    except ValueError:
        return "", norm(host)
ROUTINE_DEV_BINS = frozenset(
    "git vim vi nano emacs code npm npx node cargo rustc make cmake pytest pip pip3 docker kubectl "
    "ls df du ps top date hostname cat head tail grep sed awk find less which man".split()
)
SESSION_EXECUTION = "'create','command','privileged_command'"
SESSION_ENTRY = "'login','session_open'"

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
        self._db_lock = threading.RLock()
        self.scratch = tempfile.TemporaryDirectory(prefix="datacon-apt-")
        try:
            self.db = duckdb.connect(config={
                "threads": 2, "memory_limit": "512MB", "temp_directory": self.scratch.name,
                "preserve_insertion_order": False,
                "autoload_known_extensions": False, "autoinstall_known_extensions": False,
            })
            self.db.execute("SET enable_external_access = false")
            self.db.execute("SET lock_configuration = true")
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

    @contextmanager
    def query(self, sql, parameters=None):
        # DuckDB reuses the connection's result buffer on each execute.
        with self._db_lock:
            yield self.db.execute(sql, parameters)

    def fetch_all(self, sql, parameters=None):
        with self.query(sql, parameters) as result:
            return result.fetchall()

    def query_sql(self, sql, timeout_seconds=5, max_chars=4000):
        if not isinstance(sql, str):
            raise ValueError("Expected SQL text")
        sql = sql.strip().removesuffix(";").rstrip()
        if (len(sql) > 8000 or ";" in sql or not SQL_START.match(sql)
                or SQL_DENY.search(SQL_LITERAL.sub(" ", sql))):
            raise ValueError("Expected one read-only SELECT or WITH statement")
        timeout = min(5, float(timeout_seconds))
        max_chars = min(4000, int(max_chars))
        result = {"columns": [], "rows": [], "truncated": True}

        def encoded():
            return json.dumps(result, ensure_ascii=False, separators=(",", ":"), default=str)

        if max_chars < len(encoded()):
            raise ValueError("SQL result limit is too small")
        deadline = time.monotonic() + timeout
        if timeout <= 0 or not self._db_lock.acquire(timeout=timeout):
            raise TimeoutError("SQL query expired")
        expired = threading.Event()

        def interrupt():
            expired.set()
            self.db.interrupt()

        timer = threading.Timer(max(0, deadline - time.monotonic()), interrupt)
        timer.daemon = True
        timer.start()
        try:
            tree = self.db.execute("SELECT json_serialize_sql(?)", [sql]).fetchone()[0]
            _validate_query_tree(json.loads(tree))
            if expired.is_set() or time.monotonic() >= deadline:
                raise TimeoutError("SQL query expired")
            # One additional row is counted by the engine and indicates overflow at the 30-row boundary.
            cursor = self.db.execute(f"""
                SELECT *, count(*) OVER () AS _total
                FROM (SELECT * FROM (
                    {sql}
                ) AS _limited LIMIT 31) AS _q LIMIT 30
            """)
            result["columns"] = [column[0] for column in cursor.description[:-1]]
            if len(encoded()) > max_chars:
                result["columns"] = []
                return result
            while (values := cursor.fetchone()) is not None:
                row, total = list(values[:-1]), values[-1]
                result["rows"].append(row)
                if len(encoded()) + 1 > max_chars:
                    result["rows"].pop()
                    break
                result["truncated"] = total > 30
            if values is not None:
                result["truncated"] = True
            elif not result["rows"] and len(encoded()) + 1 <= max_chars:
                result["truncated"] = False
            if expired.is_set() or time.monotonic() >= deadline:
                raise TimeoutError("SQL query expired")
            return json.loads(encoded())
        except duckdb.InterruptException:
            raise TimeoutError("SQL query expired") from None
        except duckdb.Error:
            raise ValueError("Unsupported or invalid evidence query") from None
        finally:
            timer.cancel()
            timer.join()
            self._db_lock.release()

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
        with self.query(
            f"INSERT INTO logs SELECT {UNNEST} FROM (SELECT from_json(?, ?) AS batch)",
            [json.dumps(batch, ensure_ascii=False, separators=(",", ":")), SCHEMA],
        ):
            pass

    def select(self, where, parameters, limit=20, order="ts NULLS LAST, log_id"):
        result = self.fetch_all(
            f"SELECT {SELECT} FROM logs WHERE {where} ORDER BY {order} LIMIT ?",
            [*parameters, limit],
        )
        return [LogRecord(*values) for values in result]

    def by_ids(self, ids):
        if not ids:
            return []
        return self.select("log_id IN (SELECT unnest(?::VARCHAR[]))", [list(ids)], len(ids))

    def statistical_anomalies(self, limit=24):
        """Rank rare telemetry within each dimension, then round-robin the four rankings."""
        limit = max(0, min(96, int(limit)))
        if not limit:
            return []
        rows = self.fetch_all(f"""
            WITH process AS (
                SELECT log_id, 'process' AS dimension, ts,
                       count(*) OVER (PARTITION BY canonical_host, lower(parent), lower(image)) AS frequency,
                       CASE WHEN regexp_matches(lower(replace(image, chr(92), '/')),
                                      '(^|/)(tmp|temp|downloads|appdata|home|users|opt)/') THEN 3 ELSE 0 END
                       + CASE WHEN regexp_matches(lower(image),
                                      '(powershell|pwsh|python[0-9.]*|wscript|cscript|bash|sh)([.]exe)?$')
                              THEN 2 ELSE 0 END
                       + CASE WHEN length(command) >= 120 THEN 2 ELSE 0 END AS priority
                FROM logs WHERE action = 'create' AND image <> '' AND canonical_host <> ''
                  AND NOT regexp_matches(lower(image), '(update|updater|updatehelper|trustedinstaller|tiworker)([.]exe)?$')
            ), auth AS (
                SELECT log_id, 'authentication' AS dimension, ts,
                       count(*) OVER (PARTITION BY canonical_host, {ACCOUNT_SQL}, src_ip) AS frequency,
                       CASE WHEN action = 'explicit_login' THEN 3 WHEN action = 'share' THEN 2 ELSE 1 END AS priority
                FROM logs WHERE action IN ('login', 'explicit_login', 'share')
                  AND {ACCOUNT_SQL} NOT IN ('', '-', 'anonymous logon')
                  AND NOT regexp_matches(src_ip, '^($|-|127[.]|::1$|0[.]0[.]0[.]0$|::$)')
            ), network_input AS (
                SELECT log_id, action, ts, target, detail, dst_ip,
                       count(*) OVER (PARTITION BY action, lower(image), dst_ip, dst_port) AS frequency,
                       row_number() OVER (PARTITION BY action, lower(image), dst_ip, dst_port
                                          ORDER BY ts NULLS LAST, log_id) AS occurrence,
                       count(*) OVER (PARTITION BY action, lower(target)) AS target_frequency,
                       lower(split_part(target, '.', 1)) AS label,
                       try_cast(regexp_extract(detail, 'orig_bytes=([0-9]+)', 1) AS DOUBLE) AS outbound,
                       try_cast(regexp_extract(detail, 'resp_bytes=([0-9]+)', 1) AS DOUBLE) AS inbound
                FROM logs WHERE action IN ('flow','conn','dns','http')
            ), network AS (
                SELECT log_id, 'network' AS dimension, ts,
                       CASE WHEN action IN ('dns','http') THEN target_frequency ELSE frequency END AS frequency,
                       CASE WHEN action = 'dns' AND length(label) >= 24 AND target_frequency <= 2
                                      AND list_entropy(string_split(label, '')) >= 3.5 THEN 5
                            WHEN action = 'http' AND upper(split_part(detail, ' ', 1)) = 'POST'
                                      AND target_frequency <= 2 THEN 4
                            WHEN outbound >= 1048576 AND outbound >= 8 * greatest(inbound, 1) THEN 5
                            WHEN action IN ('flow','conn') AND occurrence = 1 AND frequency <= 2
                                      AND NOT regexp_matches(dst_ip,
                                      '^(|[-]|0|10|127|169[.]254|192[.]168|172[.](1[6-9]|2[0-9]|3[01])|22[4-9]|23[0-9])[.]|^(::|f[cd]|fe[89ab]|ff)|^$|^-$',
                                      'i') THEN 2 ELSE 0 END AS priority
                FROM network_input
            ), sensitive AS (
                SELECT log_id, 'sensitive' AS dimension, ts,
                       count(*) OVER (PARTITION BY canonical_host, action, lower(image)) AS frequency,
                       CASE WHEN action IN ('clear_log','timestomp','account_change') THEN 5 ELSE 3 END AS priority
                FROM logs WHERE action IN ('clear_log','wmi','timestomp','ad_access','kerberos',
                                           'script_block','account_change')
            ), ranked AS (
                SELECT *, row_number() OVER (PARTITION BY dimension
                    ORDER BY priority DESC, frequency, ts NULLS LAST, log_id) AS dimension_rank
                FROM (
                    SELECT * FROM process WHERE frequency <= 2 AND (priority > 0 OR
                        log_id IN (SELECT log_id FROM logs WHERE NOT regexp_matches(
                            lower(replace(image, chr(92), '/')), '^(/(usr/)?s?bin/|[a-z]:/windows/)')))
                    UNION ALL SELECT * FROM auth WHERE frequency <= 2
                    UNION ALL SELECT * FROM network WHERE priority > 0
                    UNION ALL SELECT * FROM sensitive WHERE frequency <= 2
                )
            )
            SELECT log_id, dimension, frequency, priority FROM ranked
            ORDER BY dimension_rank, priority DESC, dimension, log_id LIMIT ?
        """, [limit])
        records = {row.log_id: row for row in self.by_ids([item[0] for item in rows])}
        return [{"dimension": dimension, "frequency": frequency, "priority": priority,
                 **compact(records[log_id])}
                for log_id, dimension, frequency, priority in rows]

    def scene_summary(self, alerts, strong_ids):
        from .detection import external
        from .orchestrator import cluster_alerts

        sources = self.fetch_all("""
            WITH hosts AS (
                SELECT canonical_host, count(*) AS total FROM logs GROUP BY ALL
                ORDER BY total DESC, canonical_host LIMIT 96
            )
            SELECT canonical_host, total, source_type, count(*)
            FROM logs JOIN hosts USING (canonical_host)
            GROUP BY ALL ORDER BY total DESC, canonical_host, source_type
        """)
        hosts = {}
        for host, total, source, count in sources:
            hosts.setdefault(host, {"host": host, "total": total, "sources": {}})["sources"][source] = count

        host_alerts = {}
        for alert in alerts:
            if alert.score >= 5 or alert.row.log_id in strong_ids:
                host_alerts.setdefault(alert.row.canonical_host, []).append(alert)
        ranked_hosts = sorted(host_alerts, key=lambda host: (
            not any(alert.row.log_id in strong_ids for alert in host_alerts[host]),
            -max(alert.score for alert in host_alerts[host]), host,
        ))
        clusters = {}
        for host in ranked_hosts[:24]:
            ranked = sorted(host_alerts[host], key=lambda item: (item.row.log_id not in strong_ids, -item.score))
            groups = cluster_alerts(ranked, max_clusters=3, strong_ids=strong_ids)
            clusters[host] = [{
                "score": max(alert.score for alert in group),
                "strong": any(alert.row.log_id in strong_ids for alert in group),
                "anchors": [{"log_id": alert.row.log_id, "action": alert.row.action,
                             "reasons": [reason[:100] for reason in alert.reasons[:2]]}
                            for alert in group[:2]],
            } for group in groups]

        peers = self.fetch_all(f"""
            SELECT dst_ip, dst_port, count(*) AS hits, min(log_id)
            FROM logs WHERE action IN ({NETWORK}) AND dst_ip <> ''
                AND NOT regexp_matches(dst_ip, '^(10[.]|127[.]|169[.]254[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|192[.]168[.]|f[cde])')
            GROUP BY ALL ORDER BY hits, dst_ip, dst_port LIMIT 64
        """)
        certificates = self.fetch_all("""
            SELECT target, count(*) AS hits, min(log_id) FROM logs
            WHERE action = 'x509' AND target <> '' AND lower(target) = lower(detail)
            GROUP BY target ORDER BY hits, target LIMIT 8
        """)
        external_targets = [{"ip": ip, "port": port, "count": count, "log_id": log_id}
                            for ip, port, count, log_id in peers if external(ip)]
        external_targets.extend({"self_issued_subject": target[:160], "count": count, "log_id": log_id}
                                for target, count, log_id in certificates)
        external_targets.sort(key=lambda item: (item["count"], "ip" in item, item["log_id"]))
        remote = self.fetch_all("""
            SELECT canonical_host, src_ip, "user", action, count(*) AS hits, min(log_id), min(ts), max(ts)
            FROM logs WHERE action IN ('login','share') AND src_ip NOT IN ('','0.0.0.0','::','::1','127.0.0.1')
                AND src_ip <> dst_ip
            GROUP BY ALL ORDER BY hits, canonical_host, src_ip, "user", action LIMIT 8
        """)
        return {"hosts": list(hosts.values()), "host_alert_clusters": clusters,
                "external_targets": external_targets[:8],
                "remote_access": [{"host": host, "src_ip": ip, "user": user[:100], "action": action,
                                   "count": count, "log_id": log_id, "start_ts": start, "end_ts": end}
                                  for host, ip, user, action, count, log_id, start, end in remote]}

    def _evidence_rows(self, where, params, limit, *, nearby=None):
        from .corroboration import same_action

        # Keep the selection bounded while leaving room for rows repeated across sensors.
        order = "ts NULLS LAST, log_id" if nearby is None else "abs(ts - ?), ts, log_id"
        rows = self.select(where, params if nearby is None else [*params, nearby], limit * 12, order)
        accepted = []
        for row in sorted(rows, key=lambda item: SOURCE_PRIORITY.get(item.source_type, 4)):
            if any((row.action == prior.action or {row.action, prior.action} == {"flow", "conn"})
                   and same_action(row, prior) for prior in accepted):
                continue
            accepted.append(row)
        if nearby is not None:
            accepted.sort(key=lambda row: (abs(row.ts - nearby), row.ts, row.log_id))
        return sorted(accepted[:limit] if nearby is not None else accepted,
                      key=lambda row: (row.ts is None, row.ts or 0, row.log_id))[:limit]

    def search_logs(self, *, keyword="", host="", user="", ip="", action="",
                    start_ts=None, end_ts=None, limit=20):
        from .corroboration import account

        if (type(limit) is not int or any(not isinstance(value, str) or len(value) > 256
                for value in (keyword, host, user, ip, action))):
            raise ValueError("Invalid search filter")
        clauses, params = [], []
        for value, predicate, count in (
            (norm(keyword), ' OR '.join(f'contains(lower("{field}"), ?)'
                                        for field in ("command", "target", "image", "detail")), 4),
            (norm(host), "(lower(canonical_host) = ? OR lower(host) = ?)", 2),
            (account(user), f"{ACCOUNT_SQL} = ?", 1),
            (address(ip), "(src_ip = ? OR dst_ip = ?)", 2),
            (norm(action), "action = ?", 1),
        ):
            if value:
                clauses.append(f"({predicate})")
                params.extend([value] * count)
        for value, op in ((start_ts, ">="), (end_ts, "<=")):
            if value is not None:
                if type(value) not in (float, int) or not math.isfinite(value):
                    raise ValueError("Invalid search timestamp")
                clauses.append(f"ts {op} ?")
                params.append(value)
        if start_ts is not None and end_ts is not None and start_ts > end_ts:
            raise ValueError("Invalid search interval")
        return self._evidence_rows(" AND ".join(clauses) or "TRUE", params, min(20, max(1, limit)))

    def trace_lateral(self, anchor, window=3600, limit=20):
        from .corroboration import account

        if type(window) is not int or type(limit) is not int:
            raise ValueError("Invalid lateral trace parameters")
        if anchor.ts is None:
            return []
        window, limit = min(7200, max(1, window)), min(20, max(1, limit))
        scope = "ts BETWEEN ? AND ? AND log_id <> ?"
        params = [anchor.ts - window, anchor.ts + window, anchor.log_id]
        query_params = []
        terms = []
        links = sorted(set(filter(None, [anchor.network_uid, *(anchor.network_links or [])])))
        target_ip, target_host = target_endpoint(anchor.target)
        ips = sorted(set(filter(None, (anchor.src_ip, anchor.dst_ip, target_ip))))
        host = anchor.canonical_host
        endpoint = host and not anchor.source_type.startswith("zeek_")
        if endpoint and not ips:
            # Recover peer addresses from the anchor's process or session before widening scope.
            for key in ("process_guid", "pid", "session_id", "logon_id"):
                value = getattr(anchor, key)
                if value and value not in INVALID_LOGON_IDS:
                    neighbors = self.related(anchor, {"canonical_host": host, key: value}, window, limit=12)
                    ips.extend(ip for row in neighbors if row.action in {"flow", "login", "share"}
                               for ip in (row.src_ip, row.dst_ip) if ip)
            ips = sorted(set(ips))[:16]
        if links and not ips:
            linked = self.select(
                f"{scope} AND (network_uid IN (SELECT unnest(?::VARCHAR[])) OR list_has_any(network_links, ?))",
                [*params, links, links], limit=12,
            )
            ips = sorted({ip for row in linked for ip in (row.src_ip, row.dst_ip) if ip})[:16]
        if ips:
            ip_match = "(src_ip IN (SELECT unnest(?::VARCHAR[])) OR dst_ip IN (SELECT unnest(?::VARCHAR[])))"
            terms.append(f"(action IN ({NETWORK}) AND {ip_match})")
            query_params.extend((ips, ips))
            peers = self.fetch_all(f"""
                SELECT DISTINCT canonical_host FROM logs WHERE {scope} AND canonical_host NOT IN ('', ?)
                    AND NOT starts_with(source_type, 'zeek_')
                    AND ((action = 'flow' AND src_ip IN (SELECT unnest(?::VARCHAR[])))
                         OR (action IN ('login','share','flow') AND dst_ip IN (SELECT unnest(?::VARCHAR[]))))
                ORDER BY canonical_host LIMIT 24
            """, [*params, host if endpoint else "", ips, ips])
            terms.append(f"(action IN ({REMOTE}) AND (canonical_host IN (SELECT unnest(?::VARCHAR[])) "
                         f"OR (action IN ('login','share') AND {ip_match})))")
            query_params.extend(([peer[0] for peer in peers], ips, ips))
        if links:
            terms.append(f"(action IN ({NETWORK}) AND "
                         "(network_uid IN (SELECT unnest(?::VARCHAR[])) OR list_has_any(network_links, ?)))")
            query_params.extend((links, links))
        if target_host and target_host != host:
            terms.append(f"(action IN ({REMOTE}) AND (lower(canonical_host) = ? OR lower(host) = ?))")
            query_params.extend((target_host, target_host))
        user = account(anchor.user)
        if user not in SYSTEM_ACCOUNTS and not user.endswith("$"):
            terms.append(f"""(canonical_host NOT IN ('', ?) AND {ACCOUNT_SQL} = ? AND
                          action IN ('login','create','command','privileged_command','share','service'))""")
            query_params.extend((host, user))
        if not terms:
            return []
        return self._evidence_rows(f"{scope} AND ({' OR '.join(terms)})", [*params, *query_params],
                                   limit, nearby=anchor.ts)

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
            rows = self.fetch_all(
                f"""SELECT {SELECT} FROM logs WHERE {where}
                    QUALIFY row_number() OVER (
                        PARTITION BY {EVENT_KEY} ORDER BY (log_id <> ?), {SOURCE_ORDER}
                    ) = 1
                    ORDER BY abs(ts - ?), ts, log_id LIMIT ?""",
                [*values, anchor.log_id, anchor.ts, max(limit * 3, 60)],
            )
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
        rows = self.fetch_all(
            f"""SELECT {SELECT} FROM logs WHERE log_id IN (SELECT unnest(?::VARCHAR[]))
                QUALIFY row_number() OVER (
                    PARTITION BY {EVENT_KEY} ORDER BY (log_id <> ?), {SOURCE_ORDER}
                ) = 1
                ORDER BY (log_id = ?), (action <> 'create'), abs(ts - ?), ts, log_id LIMIT ?""",
            [list(collected), anchor.log_id, anchor.log_id, anchor.ts, limit],
        )
        return sorted(
            (LogRecord(*values) for values in rows if values[0] != anchor.log_id),
            key=lambda row: (row.ts, row.log_id),
        )

    def host_activity(self, anchor, window=7200, limit=25):
        """Fetch rare host-local key actions around an anchor for system/daemon contexts."""
        if not anchor.canonical_host or anchor.ts is None or anchor.source_type.startswith("zeek_"):
            return []
        rows = self.fetch_all(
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
        )
        return [LogRecord(*values) for values in rows]

    def host_rare_sessions(self, anchor, window=7200, max_sessions=3, per_session=12):
        """Rank interactive sessions using executable rarity across the whole host."""
        if not anchor.canonical_host or anchor.ts is None or anchor.source_type.startswith("zeek_"):
            return []
        invalid = sorted(INVALID_LOGON_IDS)
        rows = self.fetch_all(
            f"""
            WITH identity AS (
                SELECT log_id, ts, action, lower(trim(image, '"')) AS image_key,
                    lower(command) AS command_key, {ACCOUNT_SQL} AS account_key,
                    CASE WHEN session_id NOT IN (SELECT unnest(?::VARCHAR[])) THEN session_id END AS sid,
                    CASE WHEN logon_id NOT IN (SELECT unnest(?::VARCHAR[])) THEN logon_id END AS lid
                FROM logs WHERE canonical_host = ? AND NOT starts_with(source_type, 'zeek_')
                  AND action IN ({SESSION_EXECUTION},{SESSION_ENTRY})
            ),
            aliases AS (
                SELECT lid, account_key, min(sid) AS sid
                FROM identity WHERE sid IS NOT NULL AND lid IS NOT NULL
                GROUP BY lid, account_key HAVING count(DISTINCT sid) = 1
            ),
            normalized AS (
                SELECT identity.*,
                    coalesce('session:' || identity.sid, 'session:' || aliases.sid,
                             'logon:' || identity.lid) AS session_key
                FROM identity LEFT JOIN aliases USING (lid, account_key)
            ),
            image_frequency AS (
                SELECT image_key, count(*) AS image_total,
                    count(DISTINCT (session_key, account_key)) FILTER (WHERE session_key IS NOT NULL) AS image_sessions
                FROM normalized WHERE action IN ({SESSION_EXECUTION}) AND image_key <> ''
                GROUP BY image_key
            ),
            command_frequency AS (
                SELECT action, image_key, command_key, count(*) AS cmd_freq
                FROM normalized WHERE action IN ({SESSION_EXECUTION}) GROUP BY ALL
            ),
            grouped_events AS (
                SELECT logs.*, normalized.session_key, normalized.account_key, normalized.image_key, normalized.command_key,
                    coalesce(image_sessions, 0) AS image_sessions, coalesce(image_total, 0) AS image_total,
                    coalesce(cmd_freq, 0) AS cmd_freq,
                    normalized.action IN ({SESSION_EXECUTION}) AS executable,
                    normalized.action IN ({SESSION_ENTRY}) AS entry,
                    ltrim(list_last(string_split(replace(normalized.image_key, chr(92), '/'), '/')), '-') AS bin
                FROM normalized JOIN logs USING (log_id)
                LEFT JOIN image_frequency ON normalized.image_key = image_frequency.image_key
                LEFT JOIN command_frequency ON normalized.action = command_frequency.action
                    AND normalized.image_key = command_frequency.image_key
                    AND normalized.command_key = command_frequency.command_key
                WHERE normalized.session_key IS NOT NULL AND normalized.ts BETWEEN ? AND ?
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
                SELECT *,
                    executable AND image_sessions = 1 AND image_total <= 3 AS novel,
                    executable AND regexp_replace(bin, '[.]exe$', '') IN (SELECT unnest(?::VARCHAR[])) AS dev,
                    max(ts) FILTER (WHERE entry) OVER (
                        PARTITION BY session_key, account_key ORDER BY ts RANGE UNBOUNDED PRECEDING
                    ) AS preceding_entry
                FROM source_events
                QUALIFY row_number() OVER (
                    PARTITION BY {SESSION_EVENT_KEY}, event_group, source_pos ORDER BY {SOURCE_ORDER}
                ) = 1
            ),
            classified AS (
                SELECT *, executable AND NOT dev AND cmd_freq <= 3 AS non_dev_rare,
                    executable AND ts - preceding_entry <= 10 AND (
                        bin IN (SELECT unnest(?::VARCHAR[]))
                        OR (bin = 'systemd' AND contains(command_key, '--user'))
                    ) AS bootstrap
                FROM deduped
            ),
            sessions AS (
                SELECT session_key, account_key, min(ts) AS start_ts, max(ts) AS end_ts,
                    count(*) AS event_count, bool_or(action = 'login') AS has_login,
                    count(DISTINCT image_key) FILTER (WHERE novel) AS novel_images,
                    count(*) FILTER (WHERE non_dev_rare) AS non_dev_count,
                    avg(dev::INTEGER) AS dev_ratio,
                    min(abs(ts - ?)) AS distance
                FROM classified GROUP BY ALL
                HAVING count(*) >= 2 AND bool_or(entry OR non_dev_rare OR (novel AND NOT dev))
                ORDER BY (novel_images > 0) DESC, novel_images DESC, non_dev_count DESC,
                    (dev_ratio < 0.5) DESC, distance, session_key, account_key LIMIT ?
            )
            SELECT {SELECT}, session_key, account_key, start_ts, end_ts, event_count,
                novel_images, has_login, non_dev_count, dev_ratio, image_sessions, image_total, cmd_freq, novel,
                bootstrap
            FROM classified JOIN sessions USING (session_key, account_key)
            WHERE entry OR bootstrap OR novel OR non_dev_rare
            QUALIFY row_number() OVER (PARTITION BY session_key, account_key ORDER BY ts, log_id) <= ?
            ORDER BY (novel_images > 0) DESC, novel_images DESC, non_dev_count DESC,
                (dev_ratio < 0.5) DESC, distance, session_key, account_key, ts, log_id
            """,
            [invalid, invalid, anchor.canonical_host, anchor.ts - window, anchor.ts + window,
             sorted(ROUTINE_DEV_BINS), list(SESSION_BOOTSTRAP_BINS), anchor.ts, max_sessions, per_session],
        )
        result = {}
        for values in rows:
            (key, user, start, end, count, novel_images, has_login, non_dev_count, dev_ratio,
             image_sessions, image_total, cmd_freq, novel, bootstrap) = values[len(COLUMNS):]
            summary = result.setdefault((key, user), {
                "session_key": key, "user": user, "start_ts": start, "end_ts": end,
                "event_count": count, "novel_image_count": novel_images, "has_login": has_login,
                "non_dev_rare": non_dev_count, "dev_ratio": round(dev_ratio, 3), "rows": [], "row_meta": {},
            })
            row = LogRecord(*values[:len(COLUMNS)])
            summary["rows"].append(row)
            if row.action in {"create", "command", "privileged_command"}:
                summary["row_meta"][row.log_id] = {
                    "image_sessions": image_sessions, "image_total": image_total,
                    "cmd_freq": cmd_freq, "is_novel_image": novel,
                }
                if bootstrap:
                    summary["row_meta"][row.log_id]["bootstrap"] = True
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


def session_bootstrap(row):
    binary = row.image.strip('"').replace(chr(92), "/").casefold().rsplit("/", 1)[-1].lstrip("-")
    return row.action in {"create", "command", "privileged_command"} and (
        binary in SESSION_BOOTSTRAP_BINS or (binary == "systemd" and "--user" in row.command.casefold())
    )
