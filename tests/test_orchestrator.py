import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import main
from src.agent import APTHunterAgent
from src.log_engine import LogEngine
from src.orchestrator import investigate_alerts, plan_alerts
from src.schema import AttackChainReport, InitialAlert, LogRecord, MultiIncidentReport
from support import completion, node, record, report_data, settings, write_logs


def alert_for(row, rule="Example", severity="high"):
    return InitialAlert(
        rule_name=rule, severity=severity, matched_log_id=row["log_id"],
        host=row["host"], timestamp=row["timestamp"], summary="Review log evidence",
    )


def chain(*rows):
    return AttackChainReport.model_validate(report_data([node(row, index) for index, row in enumerate(rows, 1)]))


class OrchestratorTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def engine(self, *rows):
        return self.enterContext(LogEngine(write_logs(self.directory, rows)))

    def test_fold_repeats_and_batch_lookup(self):
        rows = [record(str(i), event_id="10", process_guid="{same}") for i in range(20)]
        rows.extend([
            record("later", "2025-01-01T00:07:01Z", event_id="10", process_guid="{same}"),
            record("legacy-a", pid="0x1c", process_name="app.exe"),
            record("legacy-b", pid="28", process_name="APP.EXE"),
        ])
        alerts = [alert_for(row) for row in rows]
        engine = self.enterContext(LogEngine(write_logs(self.directory, rows), max_query_limit=7))
        with patch.object(engine, "get_logs_by_ids", wraps=engine.get_logs_by_ids) as fetch:
            clusters = plan_alerts(engine, alerts)
        self.assertEqual([len(call.args[0]) for call in fetch.call_args_list], [7, 7, 7, 2])
        folded = {item.alert.matched_log_id: item for cluster in clusters for item in cluster}
        self.assertEqual(set(folded), {"0", "later", "legacy-a"})
        self.assertEqual(folded["0"].duplicate_count, 19)
        self.assertEqual(set(folded["0"].folded_log_ids), {str(i) for i in range(20)})
        self.assertEqual(folded["legacy-a"].folded_log_ids, ["legacy-a", "legacy-b"])

    def test_strong_edges_and_no_proximity_or_substring_edge(self):
        parent = record("parent", pid="77", process_guid="{parent}", host="source", event_id="1")
        child = record("child", process_guid="{child}", parent_process_guid="{parent}", host="source",
                       command_line=r"example \server.example.test\share")
        legacy = record("legacy", host="source", event_id="4688", parent_pid="0x4d")
        target = record("target", host="server.example.test")
        near = record("near", host="source", pid="78", query_name="notserver.example.test")
        engine = self.engine(parent, child, legacy, target, near)
        alerts = [alert_for(row, row["log_id"]) for row in (parent, child, legacy, target, near)]
        clusters = plan_alerts(engine, list(reversed(alerts)))
        memberships = [{item.alert.matched_log_id for item in cluster} for cluster in clusters]
        self.assertCountEqual(memberships, [{"parent", "child", "legacy", "target"}, {"near"}])
        self.assertEqual(clusters, plan_alerts(engine, alerts))

    def test_cross_host_ip_alias_is_directional_and_window_bounded(self):
        source = record("source", host="source", dst_ip="192.0.2.21", command_line="look up node")
        target = record("target", "2025-01-01T00:12:00Z", host="node.first.test",
                        event_id="3", channel="Microsoft-Windows-Sysmon/Operational", src_ip="192.0.2.21",
                        raw_msg='{"Initiated": true}')
        ambiguous = record("ambiguous", host="node.second.test")
        remote = record("remote", "2025-01-01T00:12:01Z", host="192.0.2.22", dst_ip="192.0.2.21")
        engine = self.engine(source, target, ambiguous, remote)
        alerts = [alert_for(row, row["log_id"]) for row in (source, target, ambiguous, remote)]
        clusters = plan_alerts(engine, alerts)
        memberships = [{item.alert.matched_log_id for item in cluster} for cluster in clusters]
        self.assertCountEqual(memberships, [{"source", "target", "remote"}, {"ambiguous"}])
        late = remote | {"dst_ip": None}
        no_target_ref = source | {"dst_ip": "192.0.2.22"}
        engine = self.engine(no_target_ref, late)
        self.assertEqual(len(plan_alerts(engine, [alert_for(no_target_ref), alert_for(late)])), 2)

    def test_covered_early_skip_does_not_call_model_again(self):
        first = record("first", host="first-host")
        covered = record("covered", host="second-host", process_guid="{target}")
        related = record("related", host="second-host", process_guid="{target}")
        for use_guid in (False, True):
            with self.subTest(use_guid=use_guid):
                anchor = related if use_guid else covered
                engine = self.engine(first, covered, related)
                report = chain(first, covered)
                client = Mock()
                client.chat.completions.create.side_effect = [
                    completion(tool_calls=[{
                        "id": "evidence", "type": "function",
                        "function": {"name": "get_log_by_id", "arguments": '{"log_id":"covered"}'},
                    }]),
                    completion(),
                    completion(report.model_dump_json()),
                ]
                agent = APTHunterAgent(engine, settings(self.directory, stream_completions=False), client)
                batch, trace = investigate_alerts(engine, agent, [
                    alert_for(first, severity="critical"), alert_for(anchor),
                ], 1)
                self.assertEqual(client.chat.completions.create.call_count, 3)
                self.assertEqual((batch.investigated_count, batch.skipped_covered_count, batch.truncated_cluster_count),
                                 (1, 1, 0))
                self.assertEqual(batch.incidents[0].absorbed_alerts[0].alert.matched_log_id, anchor["log_id"])
                self.assertEqual(trace["skipped"], [{
                    "cluster_id": 2, "skipped_reason": "covered_by_existing_incident",
                    "covered_by_cluster_ids": [1], "incident_ids": [1],
                }])

    def test_merge_transitive_evidence_and_keep_unrelated_incident(self):
        anchors = [record(str(i), host=f"host-{i}") for i in range(4)]
        network = record("net", host="OTHER", process_guid="{same}", event_id="3")
        creation = record("create", "2025-01-01T00:02:01Z", host="other",
                          process_guid="{same}", event_id="1")
        aux = record("aux", host="OTHER")
        rows = [*anchors, network, creation, aux]
        engine = self.engine(*rows)
        evidence = {row["log_id"]: LogRecord.model_validate(row) for row in rows}
        first = report_data([node(anchors[0]), node(network, 2, confidence="medium")])
        second = report_data([node(anchors[1]), node(
            network, 2, supporting_log_ids=["net", "aux"], mitre_technique="T1007", tactic_id="TA0007",
            description="A longer observation supported by two log records.", clock_skew_note="1 s",
        )])
        third = chain(anchors[2], creation).model_dump()
        third["incident_summary"] = "Separate observation of the same process"
        third["unverified_hypotheses"] = ["An unverified hypothesis"]
        fake = Mock()
        fake.run.side_effect = [
            AttackChainReport.model_validate(value)
            for value in (first, second, third, chain(anchors[3]).model_dump())
        ]
        fake.trace = {}
        batch, trace = investigate_alerts(engine, fake, [
            alert_for(row, row["log_id"]) for row in anchors
        ], 4)
        self.assertEqual((batch.investigated_count, batch.merged_count, len(batch.incidents)), (4, 2, 2))
        self.assertEqual(trace["merge_mapping"], [
            {"incident_id": 1, "cluster_ids": [1, 2, 3]}, {"incident_id": 2, "cluster_ids": [4]},
        ])
        self.assertEqual(fake.run.call_count, 4)
        merged = batch.incidents[0].report
        APTHunterAgent._verify_report(merged, evidence)
        self.assertEqual(merged.incident_summary.splitlines()[::2],
                         ["Observed activity", "Separate observation of the same process"])
        self.assertEqual(merged.unverified_hypotheses, ["An unverified hypothesis"])
        points = [point for point in merged.timeline if point.host.casefold() == "other"]
        self.assertEqual([point.supporting_log_ids for point in points], [["create"], ["net", "aux"]])
        self.assertEqual((points[1].confidence, points[1].mitre_technique, points[1].clock_skew_note),
                         ("high", "T1007", "1 s"))
        self.assertIn("longer observation", points[1].description)
        self.assertEqual(batch.incidents[1].report, chain(anchors[3]))

    def test_benign_cluster_is_counted_and_isolated(self):
        benign, malicious = record("benign"), record("malicious", host="other")
        agent = Mock(trace={})
        agent.run.side_effect = [
            AttackChainReport.model_validate(report_data([]) | {"verdict": "benign"}),
            chain(malicious),
        ]
        batch, trace = investigate_alerts(self.engine(benign, malicious), agent, [
            alert_for(benign, severity="critical"), alert_for(malicious),
        ], 2)
        self.assertEqual(batch.investigated_count, 2)
        self.assertEqual(batch.benign_dismissed_count, 1)
        self.assertEqual(batch.dismissed_clusters[0].cluster_id, 1)
        self.assertEqual(trace["dismissed_clusters"][0]["verdict"], "benign")
        self.assertEqual(trace["merge_mapping"], [{"incident_id": 1, "cluster_ids": [2]}])

    def test_cap_and_deduplicate_representative_anchors(self):
        rows = [record(str(i), host="cluster", process_guid="{family}") for i in range(7)]
        independent = record("independent", host="another")
        engine = self.engine(*rows, independent)
        fake = Mock()
        fake.run.return_value = chain(rows[0])
        fake.trace = {}
        alerts = [alert_for(row, row["log_id"], severity="critical") for row in rows]
        alerts += [alert_for(rows[0], "same event, another rule", severity="critical"), alert_for(independent)]
        batch, trace = investigate_alerts(engine, fake, alerts, 1)
        self.assertEqual((batch.cluster_count, batch.investigated_count, batch.truncated_cluster_count), (2, 1, 1))
        fake.run.assert_called_once()
        selected = [fake.run.call_args.args[0], *fake.run.call_args.kwargs["extra_alerts"]]
        self.assertEqual([a.matched_log_id for a in selected], ["0", "1", "2", "3", "4"])
        self.assertEqual(trace["cluster_plan"][1]["status"], "truncated")
        self.assertEqual(len(batch.incidents[0].trigger_alerts), 8)

    def test_cli_exports_multi_report_and_preserves_single_report(self):
        rows = [
            record("a", event_id="1", process_guid="{parent}"),
            record("b", event_id="1", process_guid="{child}", parent_process_guid="{parent}"),
            record("c", host="host-c", event_id="1"),
        ]
        log_path = write_logs(self.directory, rows)
        (self.directory / "rule.yml").write_text(
            "title: Example [alert]\ndetection:\n  selection:\n    EventID: 1\n  condition: selection\n",
            encoding="utf-8",
        )
        output = self.directory / "report.md"
        args = ["--no-env-file", "--log-path", str(log_path), "--output", str(output)]
        client = Mock()

        def respond(**kwargs):
            messages = kwargs["messages"]
            initial = json.loads(messages[1]["content"])
            if "tools" in kwargs:
                if len(messages) == 2 and len(initial["get_log_by_id_result"]) > 1:
                    self.assertEqual([alert["matched_log_id"] for alert in initial["trigger_alerts"]], ["a", "b"])
                    self.assertEqual([row["log_id"] for row in initial["get_log_by_id_result"]], ["a", "b"])
                    self.assertTrue(all(row["raw_msg"] == "sample" for row in initial["get_log_by_id_result"]))
                    return completion(tool_calls=[{
                        "id": "repeat", "type": "function",
                        "function": {"name": "get_logs_by_ids", "arguments": '{"log_ids":["a","b"]}'},
                    }])
                return completion()
            for message in messages:
                if message["role"] == "tool":
                    result = json.loads(message["content"])
                    self.assertEqual(result["records"], [])
                    self.assertEqual(result["previously_returned_log_ids"], ["a", "b"])
            return completion(chain(*initial["get_log_by_id_result"]).model_dump_json())

        client.chat.completions.create.side_effect = respond
        config = settings(self.directory, stream_completions=False)
        with patch("main.Settings.load", return_value=config), patch(
            "main.APTHunterAgent", side_effect=lambda engine, settings: APTHunterAgent(engine, settings, client),
        ):
            self.assertEqual(main.main([*args, "--all-alerts", "--max-incidents", "1"]), 0)
            markdown = output.read_text(encoding="utf-8")
            batch = MultiIncidentReport.model_validate_json(output.with_suffix(".json").read_text(encoding="utf-8"))
            trace = json.loads(output.with_suffix(".trace.json").read_text(encoding="utf-8"))
            self.assertIn("## Incident 1：Example &#91;alert&#93;", markdown)
            self.assertIn("调查上限截断", markdown)
            self.assertIn("#### 2. observed", markdown)
            self.assertEqual(batch.truncated_cluster_count, 1)
            self.assertEqual(trace["statistics"]["truncated_cluster_count"], 1)
            child = trace["incidents"][0]["investigations"][0]["trace"]
            self.assertEqual([alert["matched_log_id"] for alert in child["trigger_alerts"]], ["a", "b"])
            self.assertEqual([call["step"] for call in child["tool_calls"]], [0, 0, 1])

            self.assertEqual(main.main(args), 0)
            report = AttackChainReport.model_validate_json(output.with_suffix(".json").read_text(encoding="utf-8"))
            trace = json.loads(output.with_suffix(".trace.json").read_text(encoding="utf-8"))
            self.assertEqual(output.read_text(encoding="utf-8"), main.render_report(report))
            self.assertEqual(trace["initial_alert"]["matched_log_id"], "a")
            self.assertNotIn("trigger_alerts", trace)
            self.assertEqual(trace["report"], report.model_dump())

    def test_cli_rejects_invalid_mode_and_limit(self):
        for args in (["--all-alerts", "--alert", "{}"], ["--max-incidents", "0"]):
            with self.subTest(args=args), patch("sys.stderr"):
                with self.assertRaises(SystemExit) as error:
                    main.main(args)
                self.assertEqual(error.exception.code, 2)
