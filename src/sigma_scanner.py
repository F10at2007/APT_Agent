"""Load Sigma YAML and run the supported selection subset against local logs."""

from __future__ import annotations

import logging
import re
from collections import deque
from pathlib import Path

import yaml

from .config import DEFAULT_SIGMA_ALERT_LIMIT
from .log_engine import LOG_FIELDS, LogEngine, LogPredicate
from .schema import InitialAlert, LogRecord

LOGGER = logging.getLogger(__name__)


FIELD_MAP = {
    "eventid": '"event_id"',
    "image": """coalesce(image, json_extract_string(TRY_CAST(raw_msg AS JSON), '$.Image'),
                         json_extract_string(TRY_CAST(raw_msg AS JSON), '$.SourceImage'), process_name)""",
    "parentimage": """coalesce(parent_image, json_extract_string(TRY_CAST(raw_msg AS JSON), '$.ParentImage'),
                               parent_process)""",
    "commandline": '"command_line"',
    "scriptblocktext": '"command_line"',
    "user": '"user"',
    "sourceip": '"src_ip"',
    "destinationip": '"dst_ip"',
    "sourceport": '"src_port"',
    "destinationport": '"dst_port"',
    "pipename": '"pipe_name"',
    "queryname": '"query_name"',
    "processguid": '"process_guid"',
    "parentprocessguid": '"parent_process_guid"',
    "processid": '"pid"',
    "parentprocessid": '"parent_pid"',
    "targetimage": '"target_image"',
    "targetfilename": '"target_filename"',
    "computer": '"host"',
    "channel": '"channel"',
    "sharename": '"share_name"',
    "relativetargetname": '"relative_target_name"',
    "servicename": '"service_name"',
}
MATCH_MODIFIERS = {"contains": ("%", "%"), "startswith": ("", "%"), "endswith": ("%", "")}
CONDITION_TOKEN = re.compile(r"[\w.-]+\*?|[()]|\S")
SYSMON_CHANNEL = "microsoft-windows-sysmon/operational"
SOURCE_SERVICES = {
    "sysmon": [SYSMON_CHANNEL], "security": ["security"], "system": ["system"],
    "powershell": ["microsoft-windows-powershell/operational", "windows powershell"],
    "powershell-classic": ["windows powershell"],
}
SOURCE_CATEGORIES = {
    "process_creation": [(SYSMON_CHANNEL, "1"), ("security", "4688")],
    "process_access": [(SYSMON_CHANNEL, "10")],
    "network_connection": [(SYSMON_CHANNEL, "3")],
    "dns_query": [(SYSMON_CHANNEL, "22")],
    "file_event": [(SYSMON_CHANNEL, "11")],
    "image_load": [(SYSMON_CHANNEL, "7")],
    "registry_event": [(SYSMON_CHANNEL, event) for event in ("12", "13", "14")],
    "pipe_created": [(SYSMON_CHANNEL, event) for event in ("17", "18")],
    "ps_script": [("microsoft-windows-powershell/operational", "4104")],
}


def _compile_logsource(source: object) -> LogPredicate:
    """Fail closed for unsupported sources rather than silently broaden a rule."""
    if source is None:
        return LogPredicate("TRUE", [])  # Legacy project rules without a source.
    if not isinstance(source, dict) or not source:
        raise ValueError("logsource must be a non-empty mapping")
    if set(source) - {"product", "service", "category", "definition"}:
        raise ValueError("unsupported logsource keys")
    product = source.get("product", "windows")
    if not isinstance(product, str) or product.casefold() != "windows":
        raise ValueError(f"unsupported logsource product: {product!r}")
    predicates = [LogPredicate(
        "lower(channel) IN (SELECT unnest(?::VARCHAR[]))",
        [[SYSMON_CHANNEL, "security", "system", "microsoft-windows-powershell/operational", "windows powershell"]],
    )]
    for field, mapping in (("service", SOURCE_SERVICES), ("category", SOURCE_CATEGORIES)):
        if field not in source:
            continue
        value = source[field]
        if not isinstance(value, str) or value.casefold() not in mapping:
            raise ValueError(f"unsupported logsource {field}: {value!r}")
        entries = mapping[value.casefold()]
        if field == "service":
            predicates.append(LogPredicate("lower(channel) IN (SELECT unnest(?::VARCHAR[]))", [entries]))
        else:
            predicates.append(_join("OR", [LogPredicate(
                "(lower(channel) = ? AND event_id = ?)", [channel, event],
            ) for channel, event in entries]))
    return _join("AND", predicates)


def _join(operator: str, predicates: list[LogPredicate]) -> LogPredicate:
    if len(predicates) == 1:
        return predicates[0]
    return LogPredicate(
        "(" + f" {operator} ".join(item.clause for item in predicates) + ")",
        [param for item in predicates for param in item.params],
    )


def _like_pattern(value: str) -> str:
    def escape(match: re.Match[str]) -> str:
        token = match[0]
        if len(token) == 2:
            return token[1]
        return {"*": "%", "?": "_", "%": "!%", "_": "!_", "!": "!!"}[token]

    return re.sub(r"\\[\\*?]|[*?%_!]", escape, value)


def _field_match(field: str, value: object, modifier: str | None) -> LogPredicate:
    if value is None and modifier is None:
        return LogPredicate(f"{field} IS NULL", [])
    if type(value) not in (str, int) or (modifier and not isinstance(value, str)):
        raise ValueError("expected string, integer or unmodified null")
    prefix, suffix = MATCH_MODIFIERS.get(modifier, ("", ""))
    pattern = prefix + _like_pattern(str(value)) + suffix
    # SQL NULL evaluates as a failed match, including inside a negated filter.
    return LogPredicate(f"coalesce({field} ILIKE ? ESCAPE '!', false)", [pattern])


def _compile_selection(selection: object) -> LogPredicate:
    if isinstance(selection, list) and selection:
        if all(isinstance(value, str) for value in selection):
            return _join("OR", [_field_match("raw_msg", value, "contains") for value in selection])
        if all(isinstance(value, dict) for value in selection):
            return _join("OR", [_compile_selection(value) for value in selection])
    if not isinstance(selection, dict) or not selection:
        raise ValueError("expected a non-empty selection mapping or list")
    fields = []
    for label, value in selection.items():
        if not isinstance(label, str):
            raise ValueError("expected a string field name")
        field, *modifiers = label.split("|")
        expression = FIELD_MAP.get(field.lower())
        if expression is None and field in LOG_FIELDS:
            expression = f'"{field}"'
        if expression is None or set(modifiers) - (MATCH_MODIFIERS.keys() | {"all"}):
            raise ValueError(f"unsupported field or modifier: {label!r}")
        match_modes = [item for item in modifiers if item in MATCH_MODIFIERS]
        if len(match_modes) > 1 or len(set(modifiers)) != len(modifiers):
            raise ValueError(f"conflicting modifiers: {label!r}")
        values = value if isinstance(value, list) else [value]
        if not values or ("all" in modifiers and not isinstance(value, list)):
            raise ValueError(f"expected a non-empty list for {label!r}")
        mode = match_modes[0] if match_modes else None
        fields.append(_join("AND" if "all" in modifiers else "OR", [
            _field_match(expression, item, mode) for item in values
        ]))
    return _join("AND", fields)


class _Condition:
    def __init__(self, condition: str, selections: dict[str, LogPredicate]) -> None:
        self.tokens = deque(CONDITION_TOKEN.findall(condition))
        if len(self.tokens) > 256:
            raise ValueError("condition has too many tokens")
        self.selections = selections

    def _take(self, token: str) -> bool:
        if self.tokens and self.tokens[0].lower() == token:
            self.tokens.popleft()
            return True
        return False

    def compile(self) -> LogPredicate:
        result = self._or()
        if self.tokens:
            raise ValueError(f"unexpected condition token: {self.tokens[0]!r}")
        return result

    def _or(self) -> LogPredicate:
        terms = [self._and()]
        while self._take("or"):
            terms.append(self._and())
        return _join("OR", terms)

    def _and(self) -> LogPredicate:
        terms = [self._term()]
        while self._take("and"):
            terms.append(self._term())
        return _join("AND", terms)

    def _term(self) -> LogPredicate:
        if self._take("not"):
            term = self._term()
            return LogPredicate(f"(NOT {term.clause})", term.params)
        if self._take("("):
            term = self._or()
            if not self._take(")"):
                raise ValueError("missing closing parenthesis in condition")
            return term
        if not self.tokens:
            raise ValueError("expected a selection in condition")
        token = self.tokens.popleft()
        if token.lower() in {"1", "all"} and self._take("of"):
            pattern = self.tokens.popleft() if self.tokens else ""
            matches = [
                value for name, value in self.selections.items()
                if pattern.lower() == "them"
                or (pattern.endswith("*") and name.startswith(pattern[:-1]))
                or name == pattern
            ]
            if not matches:
                raise ValueError(f"condition pattern has no selections: {pattern!r}")
            return _join("AND" if token.lower() == "all" else "OR", matches)
        if token not in self.selections:
            raise ValueError(f"unknown selection: {token!r}")
        return self.selections[token]


class SigmaScanner:
    def __init__(self, rules_path: str | Path, *, alert_limit: int = DEFAULT_SIGMA_ALERT_LIMIT) -> None:
        if alert_limit < 1:
            raise ValueError("Sigma alert limit must be positive")
        self.rules_path = Path(rules_path)
        self.alert_limit = alert_limit

    @staticmethod
    def _selection(detection: object) -> LogPredicate:
        if not isinstance(detection, dict):
            raise ValueError("expected a detection mapping")
        condition = detection.get("condition", "selection")
        if not isinstance(condition, str) or not condition.strip():
            raise ValueError("expected a condition string")
        if any(not isinstance(name, str) for name in detection):
            raise ValueError("selection names must be strings")
        selections = {
            name: _compile_selection(selection)
            for name, selection in detection.items() if name != "condition"
        }
        return _Condition(condition, selections).compile()

    def scan(self, log_engine: LogEngine) -> list[InitialAlert]:
        if not self.rules_path.is_dir():
            raise ValueError(f"Sigma 规则目录不存在：{self.rules_path}")

        alerts: list[InitialAlert] = []
        for path in sorted(self.rules_path.iterdir()):
            if not path.is_file() or path.suffix.lower() not in {".yml", ".yaml"}:
                continue
            try:
                rule = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
                if not isinstance(rule, dict):
                    raise ValueError("expected a YAML mapping")
                name = rule.get("title", path.stem)
                severity = rule.get("level", "unknown")
                summary = rule.get("description", f"Matched Sigma selection in {path.name}")
                for label, value in (("title", name), ("level", severity), ("description", summary)):
                    if not isinstance(value, str) or not value.strip():
                        raise ValueError(f"{label} must be a non-empty string")
                selection = _join("AND", [
                    _compile_logsource(rule.get("logsource")), self._selection(rule.get("detection")),
                ])
            except (OSError, ValueError, yaml.YAMLError) as exc:
                LOGGER.warning("跳过 Sigma 规则 %s：%s", path.name, exc)
                continue
            for result in log_engine.match_selection(selection, self.alert_limit, rule_name=name):
                record = LogRecord.model_validate(result)
                alerts.append(
                    InitialAlert(
                        rule_name=name,
                        severity=severity,
                        matched_log_id=record.log_id,
                        host=record.host,
                        timestamp=record.timestamp,
                        summary=summary,
                    )
                )
        return alerts
