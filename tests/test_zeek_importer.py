import json
import tempfile
import unittest
from pathlib import Path

from import_zeek import main
from src.log_engine import LogEngine
from src.tools import LogTools
from support import record, write_logs


class ZeekImporterTests(unittest.TestCase):
    def test_import_directory_and_correlate_network_flow(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        source = directory / "zeek"
        source.mkdir()
        endpoints = {"id.orig_h": "10.1.1.2", "id.orig_p": 51515, "id.resp_h": "10.1.1.3", "id.resp_p": 445}
        conn = {"ts": 1735689600.125, "uid": "C1", "proto": "tcp", **endpoints}
        (source / "conn.log").write_text(json.dumps(conn) + "\n", encoding="utf-8")
        (source / "dce_rpc.log").write_text(
            "#separator \\x09\n#path\tdce_rpc\n"
            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tendpoint\toperation\n"
            "1735689600.250\tC1\t10.1.1.2\t51515\t10.1.1.3\t445\tsvcctl\tOperation\n", encoding="utf-8",
        )
        data = {
            "dns": dict(query="files.example.test", sensor="zeek-1"),
            "http": dict(method="GET", host="app.example.test", uri="/health"),
            "smb_files": dict(path=r"\\files\IPC$", name=r"srvsvc"),
            "smb_mapping": dict(path=r"\\files\team"),
            "kerberos": dict(client="svc.test"),
            "ssl": dict(uid="C2"),
            "files": dict(name="health.txt", conn_uids=["C2"]),
        }
        for kind, fields in data.items():
            (source / f"{kind}.jsonl").write_text(json.dumps(
                {"ts": "2025-01-01T08:00:00+08:00", **fields, **endpoints}
            ) + "\n", encoding="utf-8")
        output = directory / "normalized.jsonl"
        self.assertEqual(main([str(source), "-o", str(output)]), 0)
        stamp = "2025-01-01T00:00:01Z"
        sysmon = dict(channel="Microsoft-Windows-Sysmon/Operational", event_id="3")
        write_logs(directory, [
            record("windows", stamp, src_ip="10.1.1.3", src_port="445", dst_ip="10.1.1.2",
                   dst_port="51515", protocol="tcp", **sysmon),
            record("other-port", stamp, src_ip="10.1.1.2", src_port="51516", dst_ip="10.1.1.3",
                   dst_port="445", protocol="tcp", **sysmon),
            record("other-protocol", stamp, src_ip="10.1.1.2", src_port="51515", dst_ip="10.1.1.3",
                   dst_port="445", protocol="udp", **sysmon),
            record("outside-window", "2025-01-01T00:10:00Z", src_ip="10.1.1.2", src_port="51515",
                   dst_ip="10.1.1.3", dst_port="445", **sysmon),
            record("audit", stamp, channel="Security", event_id="5145", host="10.1.1.3",
                   src_ip="10.1.1.2", src_port="51515"),
        ])
        with LogEngine(directory) as engine:
            tools = LogTools(engine)
            self.assertEqual(engine.record_count, 14)
            grouped = {row["event_id"]: row for row in engine.query_logs(event_ids=list(data))}
            self.assertEqual(grouped["dns"]["query_name"], "files.example.test")
            self.assertEqual(grouped["dns"]["host"], "zeek-1")
            self.assertEqual(grouped["http"]["command_line"], "GET app.example.test /health")
            self.assertEqual(grouped["smb_mapping"]["share_name"], r"\\files\team")
            self.assertEqual(grouped["smb_files"]["pipe_name"], "srvsvc")
            self.assertEqual(grouped["kerberos"]["user"], "svc.test")
            self.assertEqual(grouped["files"]["network_uid"], "C2")
            self.assertEqual(grouped["http"]["timestamp"], "2025-01-01T00:00:00+00:00")
            results = tools.execute_tool("correlate_network_flow", {"network_uid": "C1"})
            self.assertTrue({"zeek:conn.log:1", "zeek:dce_rpc.log:4", "windows", "audit"} <= {
                row["log_id"] for row in results
            })
            self.assertFalse({"other-port", "other-protocol", "outside-window"} & {
                row["log_id"] for row in results
            })
            results = engine.correlate_network_flow(
                src_ip="10.1.1.2", dst_ip="10.1.1.3", src_port="51515", dst_port="445",
                protocol="tcp", center_time=stamp,
            )
            ids = {row["log_id"] for row in results}
            self.assertTrue({"windows", "audit"} <= ids)
            self.assertFalse({"other-port", "other-protocol", "outside-window"} & ids)

    def test_tsv_custom_separator_null_and_escaped_fields(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        source = directory / "custom.tsv"
        source.write_text(
            "#separator \\x7c\n#path|dns\n#empty_field|EMPTY\n#unset_field|UNSET\n"
            "#fields|ts|uid|sensor|id.orig_h|query\n"
            "1735689600|UNSET|EMPTY|10.0.0.1|hello\\x7cworld.test\n",
            encoding="utf-8",
        )
        output = directory / "normalized.jsonl"
        self.assertEqual(main([str(source), "--output", str(output)]), 0)
        with LogEngine(output) as engine:
            row = engine.query_logs()[0]
        self.assertEqual(row["host"], "10.0.0.1")
        self.assertIsNone(row["network_uid"])
        self.assertEqual(row["query_name"], "hello|world.test")
        self.assertIn(r"hello\x7cworld.test", row["raw_msg"])
