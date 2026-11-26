"""Load Sigma YAML and run the supported selection subset against local logs."""

from __future__ import annotations

import logging
from pathlib import Path

import yaml

from .log_engine import LOG_FIELDS, LogEngine, SQLValue
from .schema import InitialAlert, LogRecord

LOGGER = logging.getLogger(__name__)


class SigmaScanner:
    def __init__(self, rules_path: str | Path) -> None:
        self.rules_path = Path(rules_path)

    @staticmethod
    def _selection(detection: object) -> dict[str, SQLValue]:
        # pySigma extension point: replace this compiler for full conditions,
        # field mapping, lists, wildcards and modifiers.
        if not isinstance(detection, dict) or set(detection) - {"selection", "condition"}:
            raise ValueError("only detection.selection is supported")
        condition = detection.get("condition", "selection")
        selection = detection.get("selection")
        if not isinstance(selection, dict) or not selection or condition != "selection":
            raise ValueError("expected a selection mapping and condition: selection")

        compiled: dict[str, SQLValue] = {}
        for field, value in selection.items():
            if field not in LOG_FIELDS:
                raise ValueError(f"unsupported field or modifier: {field!r}")
            if type(value) not in (str, int) and value is not None:
                raise ValueError(f"unsupported value for {field!r}")
            if isinstance(value, str) and ("*" in value or "?" in value):
                raise ValueError(f"wildcards are unsupported for {field!r}")
            compiled[field] = value
        return compiled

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
                selection = self._selection(rule.get("detection"))
            except (OSError, ValueError, yaml.YAMLError) as exc:
                LOGGER.warning("跳过 Sigma 规则 %s：%s", path.name, exc)
                continue
            for result in log_engine.match_selection(selection):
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
