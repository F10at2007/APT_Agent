import tempfile
import unittest
from pathlib import Path

import yaml

from support import record, write_logs
from src.log_engine import LogEngine
from src.sigma_scanner import SigmaScanner


class SigmaScannerTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.rules = self.directory / "rules"
        self.rules.mkdir()

    def rule(self, detection):
        (self.rules / "standard.yml").write_text(
            yaml.safe_dump({"title": "Standard", "detection": detection}), encoding="utf-8",
        )

    def test_bundled_otrf_rules_match_their_own_windows_event_types(self):
        sysmon = {"event_id": "10", "channel": "Microsoft-Windows-Sysmon/Operational",
                  "image": r"C:\Windows\PowerShell.exe", "target_image": r"C:\Windows\LSASS.EXE"}
        script = {"event_id": "4104", "channel": "Microsoft-Windows-PowerShell/Operational",
                  "command_line": "Invoke-Command -ComputerName example.invalid"}
        sdclt = {"event_id": "1", "channel": sysmon["channel"], "image": r"C:\Windows\SDCLT.exe",
                 "parent_image": r"C:\Windows\cmd.exe"}
        service = {"event_id": "7045", "channel": "System", "service_name": "PSEXESVC"}
        rows = [
            record("process-access", **sysmon),
            record("other-target", **(sysmon | {"target_image": r"C:\Windows\Notepad.exe"})),
            record("remote-script", **script),
            record("local-script", **(script | {"command_line": "Invoke-Command"})),
            record("wrong-channel", **(script | {"channel": "Security"})),
            record("original", event_id="1", process_name="sc.exe", channel=sdclt["channel"]),
            record("sdclt", **sdclt),
            record("sdclt-other-parent", **(sdclt | {"parent_image": r"C:\Windows\explorer.exe"})),
            record("psexec", **service),
            record("other-service", **(service | {"service_name": "Other"})),
            record("service-event-in-security", **(service | {"channel": "Security"})),
        ]
        rules = Path(__file__).resolve().parents[1] / "data" / "sigma_rules"
        with LogEngine(write_logs(self.directory, rows)) as engine:
            alerts = {alert.matched_log_id: alert.rule_name for alert in SigmaScanner(rules).scan(engine)}
        self.assertEqual(alerts, {
            "process-access": "OTRF Sysmon PowerShell Access to LSASS",
            "remote-script": "OTRF PowerShell Remote Script Block",
            "original": "OTRF Sysmon Service Control Process",
            "sdclt": "OTRF Sysmon SDCLT From Command Prompt",
            "psexec": "OTRF System PsExec Service Installation",
        })

    def test_standard_fields_bool_lists_and_modifiers(self):
        self.rule({
            "selection_exe": {
                "EventID": [1, 4688],
                "Image|endswith": [r"\sc.exe", r"\service.exe"],
                "ParentImage|endswith": r"\cmd.exe",
                "CommandLine|contains|all": ["QUERY", "SERVICE"],
            },
            "selection_network": {
                "PipeName|startswith": r"\svc",
                "QueryName": "srv?.example",
                "SourceIp": "10.0.0.1",
                "DestinationIp": "10.0.0.2",
            },
            "filter": {"User": "Benign"},
            "condition": "(1 of selection*) and not filter",
        })
        process = {
            "event_id": "1", "image": r"C:\Windows\SC.EXE", "parent_image": r"C:\Windows\CMD.EXE",
            "command_line": "sc query service",
        }
        rows = [
            record("process", **process),
            record("filtered", **process, user="benign"),
            record("partial", **(process | {"command_line": "sc query"})),
            record("network", pipe_name=r"\SVCCTL", query_name="SRV1.Example",
                   src_ip="10.0.0.1", dst_ip="10.0.0.2"),
            record("unrelated", pipe_name=r"\other", query_name="srv1.example"),
        ]
        with LogEngine(write_logs(self.directory, rows)) as engine:
            self.assertEqual(
                [alert.matched_log_id for alert in SigmaScanner(self.rules).scan(engine)],
                ["network", "process"],
            )

    def test_legacy_image_and_legacy_rule_without_fifty_row_cutoff(self):
        root = Path(__file__).resolve().parents[1]
        legacy = root / "data/sigma_rules/otrf_sc_process.yml"
        (self.rules / legacy.name).write_bytes(legacy.read_bytes())
        self.rule({
            "selection": {"Image|endswith": r"\sc.exe", "CommandLine|contains": "quote'_%!"},
            "condition": "selection",
        })
        data = [
            record(f"{index:03d}", event_id="1", process_name="sc.exe", channel="Microsoft-Windows-Sysmon/Operational",
                   raw_msg=r'{"Image":"C:\\Windows\\SC.EXE"}', command_line="quote'_%!")
            for index in range(65)
        ]
        data.append(record("invalid", raw_msg="malformed JSON"))
        with LogEngine(write_logs(self.directory, data)) as engine:
            self.assertEqual(len(SigmaScanner(self.rules).scan(engine)), 130)
            self.assertEqual(len(engine.match_selection({"event_id": "1"})), 65)
            with self.assertLogs("src.log_engine", "WARNING") as logs:
                alerts = SigmaScanner(self.rules, alert_limit=60).scan(engine)
            self.assertEqual(len(alerts), 120)
            self.assertEqual(len(logs.output), 2)
            self.assertTrue(all("alert limit (60)" in msg for msg in logs.output))

    def test_boolean_precedence_and_invalid_condition(self):
        self.rule({
            "selection": {"EventID": 1},
            "network": {"EventID": 3},
            "filter": {"User": "known"},
            "condition": "selection or network and not filter",
        })
        rows = [
            record("allowed", event_id="1", user="known"),
            record("filtered", event_id="3", user="known"),
            record("other", event_id="3"),
        ]
        with LogEngine(write_logs(self.directory, rows)) as engine:
            self.assertEqual(
                [alert.matched_log_id for alert in SigmaScanner(self.rules).scan(engine)], ["allowed", "other"],
            )
            self.rule({"selection": {"EventID": 1}, "condition": "selection OR 1=1"})
            with self.assertLogs("src.sigma_scanner", "WARNING"):
                self.assertEqual(SigmaScanner(self.rules).scan(engine), [])

    def test_logsource_filters_product_category_and_service(self):
        rule = {"title": "Source scoped", "logsource": {"product": "windows", "category": "process_creation"},
                "detection": {"selection": {"Image|endswith": "powershell.exe"}, "condition": "selection"}}
        path = self.rules / "source.yml"
        rows = [record("sysmon", event_id="1", channel="Microsoft-Windows-Sysmon/Operational", process_name="powershell.exe"),
                record("security", event_id="4688", channel="Security", process_name="powershell.exe"),
                record("wrong-source", event_id="1", channel="zeek/conn", process_name="powershell.exe"),
                record("wrong-event", event_id="3", channel="Microsoft-Windows-Sysmon/Operational", process_name="powershell.exe")]
        with LogEngine(write_logs(self.directory, rows)) as engine:
            path.write_text(yaml.safe_dump(rule), encoding="utf-8")
            self.assertEqual({a.matched_log_id for a in SigmaScanner(self.rules).scan(engine)}, {"sysmon", "security"})
            rule["logsource"]["service"] = "security"
            path.write_text(yaml.safe_dump(rule), encoding="utf-8")
            self.assertEqual([a.matched_log_id for a in SigmaScanner(self.rules).scan(engine)], ["security"])
            for source in ({"product": "linux"}, {"category": "unsupported"}, {"service": "unsupported"}):
                rule["logsource"] = source
                path.write_text(yaml.safe_dump(rule), encoding="utf-8")
                with self.assertLogs("src.sigma_scanner", "WARNING"):
                    self.assertEqual(SigmaScanner(self.rules).scan(engine), [])
