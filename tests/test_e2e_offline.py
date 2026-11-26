import json
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock, patch

import main
from import_otrf_sysmon import main as import_logs
from src.agent import APTHunterAgent
from src.schema import parse_timestamp
from support import completion, node, report_data, settings


RULES = Path(__file__).resolve().parents[1] / "data" / "sigma_rules"


def run_offline(log_path, output, timeline, *, process_guid, alert_index=1):
    anchor = next(row for row in timeline if row["stage"] == "sc.exe")
    host, stamp = anchor["host"], anchor["timestamp"]
    cited_ids = list(dict.fromkeys(log_id for row in timeline for log_id in row["supporting_log_ids"]))
    report = report_data(timeline)
    script = [
        ("summarize_logs", {"host": host}),
        ("get_process_tree", {"host": host, "process_guid": process_guid}),
        ("query_time_window", {"host": host, "center_time": stamp, "event_ids": ["1", "3", "17", "18"]}),
        ("get_logs_by_ids", {"log_ids": cited_ids}),
    ]
    client = Mock()
    requests = []

    def respond(**kwargs):
        messages = deepcopy(kwargs["messages"])
        requests.append(messages)
        index = len(requests) - 1
        if index < len(script):
            name, arguments = script[index]
            return completion(tool_calls=[{
                "id": f"call-{index}", "type": "function",
                "function": {"name": name, "arguments": json.dumps(arguments)},
            }])
        return completion() if index == len(script) else completion(json.dumps(report))

    client.chat.completions.create.side_effect = respond
    with patch("main.Settings.load", return_value=settings(log_path.parent)), patch(
        "main.APTHunterAgent", side_effect=lambda engine, config: APTHunterAgent(engine, config, client),
    ):
        status = main.main([
            "--no-env-file", "--log-path", str(log_path), "--rules-path", str(RULES),
            "--alert-index", str(alert_index), "--output", str(output),
        ])
    if status:
        raise AssertionError(f"offline CLI returned {status}")
    results = [json.loads(msg["content"]) for msg in requests[-1] if msg["role"] == "tool"]
    return results, json.loads(output.with_suffix(".trace.json").read_text(encoding="utf-8"))


class OfflineEndToEndTests(unittest.TestCase):
    def test_import_scan_tool_calls_verify_and_export(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "fixture.ndjson"
            imported = root / "logs.jsonl"
            output = root / "report.md"
            common = {"Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": "host-a"}
            source_rows = [
                dict(EventID=1, UtcTime="2020-08-05 07:48:25.500", Image=r"C:\Lab\GruntHTTP.exe", ProcessGuid="{grunt}"),
                dict(EventID=1, UtcTime="2020-08-05 07:48:29.139", Image=r"C:\Windows\cmd.exe",
                     ProcessGuid="{cmd}", ParentProcessGuid="{grunt}", ParentImage=r"C:\Lab\GruntHTTP.exe"),
                dict(EventID=1, UtcTime="2020-08-05 07:48:29.192", Image=r"C:\Windows\sc.exe",
                     ProcessGuid="{svc}", ParentProcessGuid="{cmd}", ParentImage=r"C:\Windows\cmd.exe"),
                dict(EventID=3, UtcTime="2020-08-05 07:48:27.280", Image=r"C:\Windows\sc.exe",
                     ProcessGuid="{svc}", DestinationIp="192.0.2.2"),
            ]
            source.write_text("".join(json.dumps(common | row) + "\n" for row in source_rows), encoding="utf-8")
            self.assertEqual(import_logs([str(source), "--output", str(imported)]), 0)
            rows = [json.loads(line) for line in imported.read_text(encoding="utf-8").splitlines()]
            timeline = [node(row, index) for index, row in enumerate(rows, 1)]
            timeline[3]["stage"] = "Network activity"
            results, trace = run_offline(imported, output, timeline, process_guid="{svc}")
            self.assertEqual(trace["initial_alert"]["matched_log_id"], rows[2]["log_id"])
            self.assertEqual(len(trace["model_requests"]), 6)
            self.assertEqual(len(trace["tool_calls"]), 5)
            self.assertEqual(trace["validation_retries"], [])
            self.assertTrue(results[0]["groups"]["event_id"])
            self.assertTrue(all("raw_msg" not in row for row in results[1]["records"]))
            self.assertEqual(results[2]["records"], [])
            self.assertEqual(len(results[3]["records"]), 3)
            self.assertTrue(all("raw_msg" in row for row in results[3]["records"]))
            exported = json.loads(output.with_suffix(".json").read_text(encoding="utf-8"))
            self.assertEqual(exported, trace["report"])
            by_id = {row["log_id"]: row for row in rows}
            for point in exported["timeline"]:
                self.assertTrue(set(point["supporting_log_ids"]) <= by_id.keys())
                self.assertTrue(any(
                    by_id[key]["host"] == point["host"]
                    and parse_timestamp(by_id[key]["timestamp"]) == parse_timestamp(point["timestamp"])
                    for key in point["supporting_log_ids"]
                ))
            self.assertIn(rows[2]["timestamp"], output.read_text(encoding="utf-8"))
