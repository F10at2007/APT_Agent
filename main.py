"""CLI entry point for investigating local alerts and exporting Markdown."""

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
from src.attack_taxonomy import TACTIC_NAMES
from src.config import Settings
from src.log_engine import LogEngine
from src.orchestrator import investigate_alerts
from src.schema import AttackChainReport, InitialAlert, MultiIncidentReport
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


def _paragraphs(value: str) -> list[str]:
    return [_text(paragraph) for paragraph in value.split("\n\n") if paragraph.strip()]


def _report_lines(report: AttackChainReport, heading: str) -> list[str]:
    hosts = ", ".join(_text(host) for host in report.affected_hosts) or "暂无"
    lines = [
        f"{heading} 事件摘要",
        "",
        *_summary_lines(report),
        "",
        f"{heading} 受影响主机",
        "",
        hosts,
        "",
        f"{heading} 证据时间线",
        "",
    ]
    if not report.timeline:
        lines.extend(["暂无可由日志支持的节点。", ""])
    for node in report.timeline:
        log_ids = ", ".join(_log_reference(log_id) for log_id in node.supporting_log_ids)
        lines.extend(
            [
                f"{heading}# {node.step_index}. {_text(node.stage)}",
                "",
                f"- 时间 · {_text(node.timestamp)}",
                f"- 主机 · {_text(node.host)}",
                f"- MITRE 技术编号 · {_text(node.mitre_technique) if node.mitre_technique else '未知'}",
                *([f"- ATT&CK 战术阶段 · {node.tactic_id.value} ({' / '.join(TACTIC_NAMES[node.tactic_id])})"]
                  if node.tactic_id else []),
                f"- 置信度 · {node.confidence}",
                f"- 证据日志 ID · {log_ids}",
                *([f"- 时钟偏差说明 · {_text(node.clock_skew_note)}"] if node.clock_skew_note else []),
                "",
                _text(node.description),
                "",
            ]
        )
    if report.observations:
        lines.extend([f"{heading} 调查观察（未确认为攻击）", ""])
        for observed in report.observations:
            lines.extend([f"{heading}# {observed.step_index}. {_text(observed.stage)}", "",
                f"- 代表记录时间 · {_text(observed.timestamp)}",f"- 代表记录主机 · {_text(observed.host)}",
                '- 观察日志 ID · '+', '.join(_log_reference(key) for key in observed.supporting_log_ids),
                '',_text(observed.description),''])
    lines.extend([f"{heading} 未验证假设", ""])
    if report.unverified_hypotheses:
        lines.extend(f"- {_text(item)}" for item in report.unverified_hypotheses)
    else:
        lines.append("暂无。")
    return lines


def _summary_lines(report: AttackChainReport) -> list[str]:
    paragraphs = ["\n\n".join(_paragraphs(report.incident_summary)), f"研判结论 · {report.verdict}"]
    if report.verdict_rationale:
        paragraphs.append("研判依据 · " + "\n\n".join(_paragraphs(report.verdict_rationale)))
    return ["\n\n".join(paragraphs)]


def render_report(report: AttackChainReport) -> str:
    return "\n".join(["# APT 日志溯源报告", "", *_report_lines(report, "##")]) + "\n"


def render_multi_report(batch: MultiIncidentReport) -> str:
    lines = [
        "# APT 多告警溯源报告", "",
        "## 总览", "",
        f"- 原始告警 · {batch.total_raw_alerts}，折叠后 · {batch.folded_alert_count}，候选簇 · {batch.cluster_count}",
        f"- 已调查 · {batch.investigated_count}，已覆盖跳过 · {batch.skipped_covered_count}，"
        f"已合并 · {batch.merged_count}，最终 Incident · {len(batch.incidents)}",
        f"- 良性驳回 · {batch.benign_dismissed_count}，待定 · {len(batch.inconclusive_clusters)}",
    ]
    if batch.truncated_cluster_count:
        lines.append(f"- **调查上限截断 · {batch.truncated_cluster_count} 个候选簇未调查**")
    lines.extend(["", "## Incident 索引", ""])
    titles = {}
    for incident in batch.incidents:
        number = incident.incident_id
        rules = list(dict.fromkeys(item.alert.rule_name for item in incident.trigger_alerts))
        title = _text(rules[0]) + (f" 等 {len(rules)} 类规则" if len(rules) > 1 else "")
        titles[number] = title
        lines.append(f"- [Incident {number}](#incident-{number}) · {title}")
    if not batch.incidents:
        lines.append("暂无。")
    for incident in batch.incidents:
        number = incident.incident_id
        title = titles[number]
        lines.extend(["", f'<a id="incident-{number}"></a>', "", f"## Incident {number}：{title}", ""])
        for label, alerts in (("触发", incident.trigger_alerts), ("吸收", incident.absorbed_alerts)):
            duplicates = sum(item.duplicate_count for item in alerts)
            lines.append(f"- {label}告警 · {len(alerts)} 条代表告警，另折叠 {duplicates} 条重复命中")
            for item in alerts:
                alert = item.alert
                lines.append(f"  - {_text(alert.rule_name)} · {_text(alert.host)} · "
                             f"{_log_reference(alert.matched_log_id)} · 折叠 {item.duplicate_count} 条")
        lines.extend(["", *_report_lines(incident.report, "###")])
    for assessment in [*batch.dismissed_clusters, *batch.inconclusive_clusters]:
        lines.extend(["", f"## 候选簇 {assessment.cluster_id}", "", *_report_lines(assessment.report,'###')])
    return "\n".join(lines) + "\n"


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("必须是正整数")
    return number


def _preserve_failure_trace(agent: APTHunterAgent | None, path: Path | None, error: Exception) -> None:
    if agent is None or path is None:
        return
    failure_path = path.with_name(path.stem + ".failure" + path.suffix)
    try:
        failure_path.write_text(json.dumps(
            dict(agent.trace, failure={"error_type": type(error).__name__}), ensure_ascii=False, indent=2,
        ) + "\n", encoding="utf-8")
        print(f"Failure trace saved: {failure_path}", file=sys.stderr)
    except OSError:
        print("Could not save failure trace", file=sys.stderr)


def _baseline_alerts(engine: LogEngine, existing: list[InitialAlert], limit: int) -> list[InitialAlert]:
    groups = engine.profile_baselines(limit=min(limit, engine.max_query_limit))
    known = {alert.matched_log_id for alert in existing}
    reasons: dict[str, str] = {}
    for group, reason in (
        ("failed_then_successful_logons", "同主机同源登录失败后短时间内成功"),
        ("unusual_execution_paths", "非常规可执行文件路径"),
        ("rare_external_destinations", "低频外连目的地址和端口"),
        ("rare_processes", "低频父子进程组合"),
    ):
        for item in groups[group]:
            log_id = item["log_id"]
            if isinstance(log_id, str) and log_id not in known:
                reasons.setdefault(log_id, reason)
    return [
        InitialAlert(rule_name="Baseline Anomaly Triage", severity="low", matched_log_id=row["log_id"],
                     host=row["host"], timestamp=row["timestamp"], summary=reasons[row["log_id"]])
        for row in engine.get_logs_by_ids(list(reasons)[:limit])
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="从本地 JSONL 证据生成 APT 日志溯源报告")
    parser.add_argument("--log-path", type=Path, help="JSONL 文件或日志目录")
    parser.add_argument("--rules-path", type=Path, help="Sigma YAML 规则目录")
    alert_mode = parser.add_mutually_exclusive_group()
    alert_mode.add_argument("--alert", help="手动告警的 JSON 文件路径或 JSON 对象")
    alert_mode.add_argument("--all-alerts", action="store_true", help="按候选簇调查扫描命中的告警")
    parser.add_argument("--max-incidents", type=_positive_int, default=5, help="最多调查的候选簇数，默认 5")
    parser.add_argument("--alert-index", type=int, default=1, help="自动扫描命中序号，从 1 开始")
    parser.add_argument("--hunt-anomalies", action="store_true", help="在 Sigma 告警后追加基线异常候选")
    parser.add_argument("--output", type=Path, default=Path("report.md"), help="Markdown 报告路径")
    parser.add_argument("--trace-output", type=Path, help="Override the default .trace.json path")
    parser.add_argument("--no-env-file", action="store_true", help="Only use process environment settings")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    agent = None
    trace_path = None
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
                if args.hunt_anomalies or not alerts:
                    alerts.extend(_baseline_alerts(engine, alerts, settings.sigma_alert_limit))
                if not alerts:
                    print("没有匹配的 Sigma 告警或基线异常候选。可用 --alert 指定手动告警。")
                    return 0
                if not args.all_alerts:
                    if not 1 <= args.alert_index <= len(alerts):
                        raise ValueError(f"--alert-index 必须在 1 到 {len(alerts)} 之间")
                    alert = alerts[args.alert_index - 1]
                    print(f"调查第 {args.alert_index}/{len(alerts)} 条告警：{alert.rule_name}", flush=True)
            agent = APTHunterAgent(engine, settings)
            if args.all_alerts:
                report, trace = investigate_alerts(engine, agent, alerts, args.max_incidents)
                markdown = render_multi_report(report)
            else:
                report = agent.run(alert)
                trace = agent.trace
                markdown = render_report(report)
        args.output.write_text(markdown, encoding="utf-8")
        report_path.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
        trace_path.write_text(json.dumps(trace, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"报告已生成：{args.output.resolve()}")
    except (APIError, httpx.TransportError, IncompleteStreamError) as exc:
        _preserve_failure_trace(agent, trace_path, exc)
        status = f" (HTTP {exc.status_code})" if isinstance(exc, APIStatusError) else ""
        print(f"Model request failed: {type(exc).__name__}{status}", file=sys.stderr)
        return 1
    except (ValueError, OSError, duckdb.Error) as exc:
        _preserve_failure_trace(agent, trace_path, exc)
        print(f"运行失败：{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
