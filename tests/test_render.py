import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import main
from support import completion, node, record, report_data, settings, write_logs
from src.agent import APTHunterAgent
from src.schema import AttackChainReport, MultiIncidentReport


class RenderTests(unittest.TestCase):
    def test_failure_trace_is_saved_without_overwriting_previous_success(self):
        with tempfile.TemporaryDirectory() as directory:
            row = record('anchor', event_id='1', process_name='task.exe', parent_process='services.exe')
            logs = write_logs(directory, [row])
            output = Path(directory)/'report.md'
            successful = output.with_suffix('.trace.json')
            successful.write_text('{"previous":true}', encoding='utf-8')
            agent = Mock()
            agent.trace = {'model_requests': [{'phase': 'finalize'}], 'finalize_attempts': [{'content': 'invalid'}]}
            agent.run.side_effect = ValueError('Report invalid')
            with patch('main.Settings.load', return_value=settings(directory)), patch('main.APTHunterAgent', return_value=agent):
                status = main.main(['--log-path', str(logs), '--output', str(output)])
            self.assertEqual(status, 1)
            self.assertEqual(json.loads(successful.read_text()), {'previous': True})
            failure = json.loads((Path(directory)/'report.trace.failure.json').read_text(encoding='utf-8'))
            self.assertEqual(failure['failure']['error_type'], 'ValueError')
            self.assertEqual(failure['finalize_attempts'][0]['content'], 'invalid')

    def test_no_sigma_match_promotes_baseline_candidate_to_investigation(self):
        with tempfile.TemporaryDirectory() as directory:
            row = record("rare", event_id="1", process_name="task.exe", parent_process="services.exe")
            logs = write_logs(directory, [row])
            output = Path(directory) / "report.md"
            client = Mock()
            benign = report_data([]) | {"verdict": "benign"}
            client.chat.completions.create.side_effect = [completion(), completion(json.dumps(benign))]
            with patch("main.Settings.load", return_value=settings(directory)), patch(
                "main.APTHunterAgent", side_effect=lambda engine, config: APTHunterAgent(engine, config, client)
            ):
                self.assertEqual(main.main(["--no-env-file", "--log-path", str(logs), "--output", str(output)]), 0)
            trace = json.loads(output.with_suffix(".trace.json").read_text(encoding="utf-8"))
            self.assertEqual(trace["initial_alert"]["rule_name"], "Baseline Anomaly Triage")
            self.assertEqual(trace["initial_alert"]["matched_log_id"], "rare")
            self.assertEqual(trace["report"]["verdict"], "benign")

    def test_multi_report_preserves_paragraphs_and_counts_distinct_rules(self):
        row = record("ref")
        alerts = [
            {"alert": dict(rule_name=rule, severity="high", matched_log_id="ref", host=row["host"],
                           timestamp=row["timestamp"], summary="Review"), "duplicate_count": 0,
             "folded_log_ids": ["ref"]}
            for rule in ("Rule A", "Rule B", "Rule A")
        ]
        data = report_data([node(row)]) | {"incident_summary": "First\n\n# Second", "verdict_rationale": "Evidence"}
        batch = MultiIncidentReport.model_validate(dict(
            total_raw_alerts=3, folded_alert_count=3, cluster_count=1, investigated_count=1,
            skipped_covered_count=0, merged_count=0, truncated_cluster_count=0,
            incidents=[dict(incident_id=1, report=data, trigger_alerts=alerts, absorbed_alerts=[])],
        ))
        markdown = main.render_multi_report(batch)
        self.assertIn("## Incident 1：Rule A 等 2 类规则", markdown)
        self.assertIn("First\n\n&#35; Second\n\n研判结论 · malicious", markdown)
        self.assertIn("研判依据 · Evidence", markdown)
        self.assertIn("ATT&CK 战术阶段 · TA0002 (执行 / Execution)", markdown)

    def test_safe_and_copyable_markdown(self):
        row = record("ref", "2025-01-01T08:02:00+08:00")
        description = r"C:\Windows\cmd.exe {1234-ABCD} <script> [link](example) **bold**"
        data = report_data([node(row, description=description)])
        data["incident_summary"] = "# external heading"
        markdown = main.render_report(AttackChainReport.model_validate(data))
        self.assertIn(row["timestamp"], markdown)
        self.assertIn(r"C:\Windows\cmd.exe {1234-ABCD}", markdown)
        self.assertIn("&lt;script&gt;", markdown)
        for text in (r"\-", r"\+", r"\{", "[link]", "**bold**", "\n# external"):
            self.assertNotIn(text, markdown)

    def test_clock_skew_note_is_node_metadata(self):
        row = record("ref")
        data = report_data([node(row, description="进程启动。", clock_skew_note="同主机时钟偏差 1 秒。")])

        markdown = main.render_report(AttackChainReport.model_validate(data))

        self.assertIn("- 证据日志 ID · ` ref `\n- 时钟偏差说明 · 同主机时钟偏差 1 秒。\n\n进程启动。\n", markdown)

    def test_cli_writes_trace_and_structured_report(self):
        with tempfile.TemporaryDirectory() as directory:
            row = record("ref")
            report = report_data([node(row)])
            alert = dict(rule_name="sample", severity="high", matched_log_id="ref",
                         host=row["host"], timestamp=row["timestamp"], summary="sample alert")
            logs = write_logs(directory, [row])
            output = Path(directory) / "report.md"
            client = Mock()
            client.chat.completions.create.side_effect = [completion(), completion(json.dumps(report))]
            with patch("main.Settings.load", return_value=settings(directory)) as load, patch(
                "main.APTHunterAgent", side_effect=lambda engine, config: APTHunterAgent(engine, config, client)
            ):
                status = main.main(["--no-env-file", "--log-path", str(logs), "--alert", json.dumps(alert),
                                    "--output", str(output)])
                load.assert_called_once_with(None)
            self.assertEqual(status, 0)
            self.assertTrue(output.is_file())
            trace = json.loads(output.with_suffix(".trace.json").read_text(encoding="utf-8"))
            exported = json.loads(output.with_suffix(".json").read_text(encoding="utf-8"))
            self.assertEqual(trace["report"], exported)
            self.assertEqual(trace["initial_alert"], alert)
            self.assertEqual(trace["tool_calls"][0]["returned_count"], 1)
            self.assertGreaterEqual(trace["tool_calls"][0]["duration_ms"], 0)
            self.assertEqual(trace["model_requests"][-1]["usage"]["total_tokens"], 30)
