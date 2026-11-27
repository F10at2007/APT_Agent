"""CLI entry point for investigating one local alert and exporting Markdown."""

from __future__ import annotations

import argparse
import html
import json
import logging
import re
import sys
from string import punctuation
from pathlib import Path

import duckdb
import httpx
from openai import APIError, APIStatusError

from src.agent import APTHunterAgent, IncompleteStreamError
from src.config import Settings
from src.log_engine import LogEngine
from src.schema import AttackChainReport, InitialAlert
from src.sigma_scanner import SigmaScanner


def _read_alert(value: str) -> InitialAlert:
    if value.lstrip().startswith("{"):
        return InitialAlert.model_validate_json(value)
    return InitialAlert.model_validate_json(Path(value).read_text(encoding="utf-8-sig"))


def _text(value: str) -> str:
    one_line = " ".join(value.splitlines()).strip()
    # Escape a backslash only where Markdown could consume it as an escape.
    escaped = html.escape(one_line, quote=False)
    escaped = re.sub(r"\\(?=[" + re.escape(punctuation) + r"])", "&#92;", escaped)
    escaped = re.sub(r"[\x60*_\[\]|~]", lambda match: f"&#{ord(match[0])};", escaped)
    return re.sub(
        r"^(?:[#=+-](?=\s|$)|[-=]{2,}$|\d{1,9}[.)](?=\s))",
        lambda match: match[0][:-1] + f"&#{ord(match[0][-1])};",
        escaped,
    )


def _log_reference(value: str) -> str:
    delimiter = "`" * (1 + max((len(run) for run in re.findall(r"`+", value)), default=0))
    return f"{delimiter} {value} {delimiter}"


def render_report(report: AttackChainReport) -> str:
    hosts = ", ".join(_text(host) for host in report.affected_hosts) or "暂无"
    lines = [
        "# APT 日志溯源报告",
        "",
        "## 事件摘要",
        "",
        _text(report.incident_summary),
        "",
        "## 受影响主机",
        "",
        hosts,
        "",
        "## 证据时间线",
        "",
    ]
    if not report.timeline:
        lines.extend(["暂无可由日志支持的节点。", ""])
    for node in report.timeline:
        log_ids = ", ".join(_log_reference(log_id) for log_id in node.supporting_log_ids)
        lines.extend(
            [
                f"### {node.step_index}. {_text(node.stage)}",
                "",
                f"- 时间 · {_text(node.timestamp)}",
                f"- 主机 · {_text(node.host)}",
                f"- MITRE 技术编号 · {_text(node.mitre_technique) if node.mitre_technique else '未知'}",
                f"- 置信度 · {node.confidence}",
                f"- 证据日志 ID · {log_ids}",
                *([f"- 时钟偏差说明 · {_text(node.clock_skew_note)}"] if node.clock_skew_note else []),
                "",
                _text(node.description),
                "",
            ]
        )
    lines.extend(["## 未验证假设", ""])
    if report.unverified_hypotheses:
        lines.extend(f"- {_text(item)}" for item in report.unverified_hypotheses)
    else:
        lines.append("暂无。")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="从本地 JSONL 证据生成 APT 日志溯源报告")
    parser.add_argument("--log-path", type=Path, help="JSONL 文件或日志目录")
    parser.add_argument("--rules-path", type=Path, help="Sigma YAML 规则目录")
    parser.add_argument("--alert", help="手动告警的 JSON 文件路径或 JSON 对象")
    parser.add_argument("--alert-index", type=int, default=1, help="自动扫描命中序号，从 1 开始")
    parser.add_argument("--output", type=Path, default=Path("report.md"), help="Markdown 报告路径")
    parser.add_argument("--trace-output", type=Path, help="Override the default .trace.json path")
    parser.add_argument("--no-env-file", action="store_true", help="Only use process environment settings")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    try:
        settings = Settings.load(None) if args.no_env_file else Settings.load()
        report_path = args.output.with_suffix(".json")
        trace_path = args.trace_output or args.output.with_suffix(".trace.json")
        if len({path.resolve() for path in (args.output, report_path, trace_path)}) != 3:
            raise ValueError("Markdown, report JSON and trace JSON need distinct output paths")
        alert = _read_alert(args.alert) if args.alert is not None else None
        with LogEngine(args.log_path or settings.log_path) as engine:
            if not engine.record_count:
                if alert is not None:
                    raise ValueError("手动告警需要有一条可按 matched_log_id 查到的原始日志")
                return 0
            if alert is None:
                alerts = SigmaScanner(
                    args.rules_path or settings.sigma_rules_path, alert_limit=settings.sigma_alert_limit,
                ).scan(engine)
                if not alerts:
                    print("没有匹配的 Sigma 告警。可用 --alert 指定手动告警。")
                    return 0
                if not 1 <= args.alert_index <= len(alerts):
                    raise ValueError(f"--alert-index 必须在 1 到 {len(alerts)} 之间")
                alert = alerts[args.alert_index - 1]
                print(f"调查第 {args.alert_index}/{len(alerts)} 条告警：{alert.rule_name}", flush=True)
            agent = APTHunterAgent(engine, settings)
            report = agent.run(alert)
        args.output.write_text(render_report(report), encoding="utf-8")
        report_path.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
        trace_path.write_text(json.dumps(agent.trace, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"报告已生成：{args.output.resolve()}")
    except (APIError, httpx.TransportError, IncompleteStreamError) as exc:
        status = f" (HTTP {exc.status_code})" if isinstance(exc, APIStatusError) else ""
        print(f"Model request failed: {type(exc).__name__}{status}", file=sys.stderr)
        return 1
    except (ValueError, OSError, duckdb.Error) as exc:
        print(f"运行失败：{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
