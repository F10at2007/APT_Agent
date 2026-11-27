import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from eval.run_eval import Case, Trace, run_case, score_report
from src.log_engine import LogEngine
from src.schema import AttackChainReport
from support import node, record, report_data, write_logs


class EvalTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.anchor = record("anchor", channel="Sysmon", event_id="1", image=r"C:\example\sample.exe")
        self.remote = record("remote", host="host-b", channel="Security", event_id="4624", user="example-user")
        self.log_path = write_logs(self.directory, [self.anchor, self.remote])
        self.engine = self.enterContext(LogEngine(self.log_path))
        self.case = Case.model_validate({
            "id": "test", "log_path": self.log_path, "report_path": self.directory / "report.json",
            "rule_name": "Example alert", "anchor_log_id": "anchor", "expected_hosts": ["host-a", "host-b"],
            "expected_entities": ["sample.exe", "example-user"], "expected_channels": ["Sysmon", "Security"],
            "expected_events": [{"channel": "Sysmon", "event_id": "1"}, {"channel": "Security", "event_id": "4624"}],
            "mitre_candidates": ["T1059.003"], "max_validation_retries": 0,
        })
        self.report = report_data([
            node(self.anchor, description="Observed sample.exe", mitre_technique="T1059.003"),
            node(self.remote, 2, description="Authentication for example-user"),
        ])

    def trace(self, report):
        return Trace.model_validate({
            "initial_alert": {
                "rule_name": self.case.rule_name, "severity": "medium", "matched_log_id": "anchor",
                "host": self.anchor["host"], "timestamp": self.anchor["timestamp"], "summary": "Example event",
            },
            "model_requests": [{"phase": "finalize", "duration_ms": 1500, "usage": {"total_tokens": 52}}],
            "report": report, "validation_retries": [],
        })

    def score(self):
        report = AttackChainReport.model_validate(self.report)
        return score_report(self.case, self.engine, report, self.trace(report))

    def test_offline_reads_artifacts_and_passes_without_model(self):
        self.case.report_path.write_text(json.dumps(self.report), encoding="utf-8")
        self.case.report_path.with_suffix(".trace.json").write_text(self.trace(self.report).model_dump_json(), encoding="utf-8")
        rules = self.directory / "rules"
        rules.mkdir()
        (rules / "alert.yml").write_text(
            "title: Example alert\ndetection:\n  selection:\n    EventID: 1\n  condition: selection\n", encoding="utf-8",
        )
        with patch("eval.run_eval.RULES_PATH", rules), patch("eval.run_eval.investigate") as model:
            score = run_case(self.case, live=False)
        model.assert_not_called()
        self.assertEqual(score.issues, [])
        self.assertEqual((score.reference_hit, score.coordinate_hit, score.host_recall, score.entity_recall), (1, 1, 1, 1))
        self.assertEqual((score.channel_coverage, score.event_coverage, score.mitre_reasonable), (1, 1, 1))
        self.assertEqual((score.request_seconds, score.tokens, score.validation_retries), (1.5, 52, 0))

    def test_missing_host_and_channel_reduce_recall(self):
        self.report["affected_hosts"] = ["host-a"]
        self.report["timeline"].pop()
        score = self.score()
        self.assertEqual((score.host_recall, score.channel_coverage, score.event_coverage), (0.5, 0.5, 0.5))
        self.assertTrue(any("Missing hosts" in issue for issue in score.issues))

    def test_forged_id_reduces_reference_and_coordinate_hit(self):
        self.report["timeline"][1]["supporting_log_ids"] = ["made-up"]
        score = self.score()
        self.assertEqual((score.reference_hit, score.coordinate_hit), (0.5, 0.5))
        self.assertIn("Unknown log IDs: made-up", score.issues)

    def test_entity_in_source_still_requires_report_mention(self):
        self.report["timeline"][1]["description"] = "Authentication observed"
        score = self.score()
        self.assertEqual(score.entity_recall, 0.5)
        self.assertIn("Missing entities: example-user", score.issues)

    def test_existing_id_with_wrong_coordinates_is_rejected(self):
        self.report["timeline"][1]["timestamp"] = "2025-01-01T01:02:00Z"
        score = self.score()
        self.assertEqual((score.reference_hit, score.coordinate_hit), (1, 0.5))
        self.assertTrue(score.issues)

    def test_trace_detects_context_limit_and_validation_retry(self):
        report = AttackChainReport.model_validate(self.report)
        trace = self.trace(report)
        trace.model_requests[0].finish_reason = "length"
        trace.validation_retries.append("invalid schema")
        score = score_report(self.case, self.engine, report, trace)
        self.assertIn("Trace shows a context or output length limit", score.issues)
        self.assertIn("Validation retries exceed limit (1/0)", score.issues)

    def test_live_scores_outputs_from_main_cli(self):
        trace = self.trace(self.report)

        def write_outputs(arguments):
            output = Path(arguments[arguments.index("--output") + 1])
            alert = json.loads(arguments[arguments.index("--alert") + 1])
            self.assertEqual(alert["matched_log_id"], "anchor")
            self.assertEqual(arguments[arguments.index("--log-path") + 1], str(self.log_path))
            output.with_suffix(".json").write_text(json.dumps(self.report), encoding="utf-8")
            output.with_suffix(".trace.json").write_text(trace.model_dump_json(), encoding="utf-8")
            return 0

        results = self.directory / "results"
        with patch("eval.run_eval.RESULTS_PATH", results), patch("eval.run_eval.resolve_alert", return_value=trace.initial_alert), \
                patch("eval.run_eval.investigate", side_effect=write_outputs) as cli:
            score = run_case(self.case, live=True)
        cli.assert_called_once()
        self.assertEqual(score.issues, [])
