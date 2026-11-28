import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from eval.run_eval import Case, EvalReport, Trace, resolve_alert, run_case, score_report
from src.log_engine import LogEngine
from src.schema import AttackChainReport
from support import node, record, report_data, write_logs


class EvalTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.anchor = record("anchor", channel="Sysmon", event_id="1", image=r"C:\example\sample.exe",
                             process_guid="{sample}")
        self.network = record("network", "2025-01-01T00:01:59Z", channel="Sysmon", event_id="3",
                              process_guid="{sample}")
        self.remote = record("remote", host="host-b", channel="Security", event_id="4624", user="example-user")
        self.log_path = write_logs(self.directory, [self.anchor, self.remote, self.network])
        self.engine = self.enterContext(LogEngine(self.log_path))
        self.case = Case.model_validate({
            "id": "test", "log_path": self.log_path, "report_path": self.directory / "report.json",
            "rule_name": "Example alert", "anchor_log_id": "anchor", "expected_hosts": ["host-a", "host-b"],
            "expected_entities": ["sample.exe", "example-user"], "expected_channels": ["Sysmon", "Security"],
            "expected_events": [{"channel": "Sysmon", "event_id": "1"}, {"channel": "Security", "event_id": "4624"}],
            "expected_mitre": [["T1059", "T1059.003"]], "max_validation_retries": 0,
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
            "report": report if isinstance(report, dict) else report.model_dump(), "validation_retries": [],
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
        self.assertEqual((score.channel_coverage, score.event_coverage, score.mitre_recall), (1, 1, 1))
        self.assertEqual((score.request_seconds, score.tokens, score.validation_retries), (1.5, 52, 0))

    def test_missing_host_and_channel_reduce_recall(self):
        self.report["affected_hosts"] = ["host-a"]
        self.report["timeline"].pop()
        score = self.score()
        self.assertEqual((score.host_recall, score.channel_coverage, score.event_coverage), (0.5, 0.5, 0.5))
        self.assertTrue(any("Missing hosts" in issue for issue in score.issues))

    def test_score_declares_exact_labels_or_coverage_proxy(self):
        self.assertEqual(self.score().attack_log_metric, "coverage_proxy")
        self.case.expected_attack_log_ids = ["anchor", "remote"]
        score = self.score()
        self.assertEqual(score.attack_log_metric, "exact_f1")
        self.assertEqual((score.attack_log_precision, score.attack_log_recall), (1.0, 1.0))

    def test_valid_extra_mitre_is_informational(self):
        self.report["timeline"][1]["mitre_technique"] = "T1021.002"
        self.report["timeline"][1]["tactic_id"] = "TA0008"
        score = self.score()
        self.assertEqual(score.issues, [])
        self.assertEqual(score.extra_mitre, ["T1021.002"])

    def test_missing_mitre_group_lowers_recall(self):
        self.case.expected_mitre.append(["T1021.002"])
        score = self.score()
        self.assertEqual(score.mitre_recall, 0.5)
        self.assertIn("Missing MITRE groups: T1021.002", score.issues)

    def test_forbidden_mitre_fails(self):
        self.case.forbidden_mitre = ["T1021.002"]
        self.report["timeline"][1]["mitre_technique"] = "T1021.002"
        score = self.score()
        self.assertIn("Forbidden MITRE codes: T1021.002", score.issues)
        self.assertEqual(score.extra_mitre, [])

    def test_malformed_mitre_fails_scoring(self):
        self.report["timeline"][1]["mitre_technique"] = "T1021.02"
        report = EvalReport.model_validate_json(json.dumps(self.report))
        score = score_report(self.case, self.engine, report, self.trace(report))
        self.assertIn("Malformed MITRE codes: T1021.02", score.issues)
        self.assertEqual(score.extra_mitre, [])

    def test_same_process_creation_after_network_is_diagnostic(self):
        for order in ([1, 2, 3], [2, 1, 3]):
            with self.subTest(order=order):
                self.report["timeline"] = sorted([
                    node(self.network, order[0]),
                    node(self.anchor, order[1], description="Observed sample.exe", mitre_technique="T1059.003"),
                    node(self.remote, order[2], description="Authentication for example-user"),
                ], key=lambda entry: entry["step_index"])
                score = self.score()
                self.assertEqual(score.issues, [])
                self.assertEqual(len(score.causal_warnings), 1)
                self.assertIn("EventID 3", score.causal_warnings[0])
                self.assertIn("timestamps differ by 1s", score.causal_warnings[0])
                self.assertEqual("timeline order" in score.causal_warnings[0], order[0] == 1)
                self.assertEqual(score.attack_chain_score, 0.0 if order[0] == 1 else 1.0)

    def test_competition_weights_use_evidence_backed_tactics_and_exact_log_set(self):
        self.case.expected_tactics = ["TA0002", "TA0008"]
        self.case.expected_attack_log_ids = ["anchor", "network"]
        score = self.score()
        self.assertAlmostEqual(score.tactic_f1, 2 / 3)
        self.assertEqual(score.attack_log_score, 0.5)
        self.assertEqual((score.attack_log_precision, score.attack_log_recall), (0.5, 0.5))
        self.assertEqual(score.attack_chain_score, 1.0)
        self.assertEqual(score.competition_score, 80.0)
        self.assertIn("Missing evidence-backed tactics: TA0008", score.issues)

        self.case.expected_tactics = ["TA0002"]
        self.case.expected_attack_log_ids = ["anchor", "remote"]
        self.report["verdict"] = "malicious"
        score = self.score()
        self.assertEqual(score.competition_score, 100)
        self.assertEqual(score.issues, [])

        self.report["timeline"][0]["timestamp"] = "2025-01-01T01:02:00Z"
        self.report["timeline"][1]["tactic_id"] = None
        score = self.score()
        self.assertEqual(score.tactic_f1, 0)
        self.assertEqual(score.attack_log_score, 0.5)
        self.assertAlmostEqual(score.attack_chain_score, 1 / 6)
        self.assertTrue(score.issues)

    def test_fallback_log_score_combines_precision_and_expected_coverage(self):
        self.report["timeline"][1]["supporting_log_ids"].append("forged")
        self.report["timeline"][1]["description"] = "Authentication"
        score = self.score()
        self.assertAlmostEqual(score.attack_log_score, (2 / 3) * (1 + 1 + 0.5) / 3)
        self.assertAlmostEqual(score.attack_chain_score, (1 + 0.5 + 1) / 3)

    def test_benign_pass_requires_no_attack_evidence(self):
        for expected in ("expected_hosts", "expected_entities", "expected_channels",
                         "expected_events", "expected_mitre"):
            setattr(self.case, expected, [])
        self.case.expected_verdict = "benign"
        self.case.expected_attack_log_ids = []
        self.case.alert_path = self.directory / "manual.json"
        self.case.alert_path.write_text(self.trace(self.report).initial_alert.model_dump_json(), encoding="utf-8")
        self.assertEqual(resolve_alert(self.case, self.engine).matched_log_id, "anchor")
        malicious = self.score()
        self.assertEqual(malicious.competition_score, 0)
        self.assertTrue(malicious.issues)
        self.report["verdict"] = "benign"
        false_evidence = self.score()
        self.assertEqual(false_evidence.competition_score, 0)
        self.assertTrue(false_evidence.issues)
        self.report = report_data([]) | {"verdict": "benign", "verdict_rationale": "Routine job"}
        clean = self.score()
        self.assertEqual((clean.verdict, clean.tactic_f1, clean.competition_score), ("benign", 1.0, 100))
        self.assertEqual(clean.issues, [])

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
