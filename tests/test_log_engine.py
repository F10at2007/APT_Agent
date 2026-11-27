import tempfile
import unittest

from support import record, write_logs
from src.log_engine import LogEngine
from src.schema import LogRecord


class LogEngineTests(unittest.TestCase):
    def setUp(self):
        self.directory = self.enterContext(tempfile.TemporaryDirectory())

    def engine(self, rows, **kwargs):
        return self.enterContext(LogEngine(write_logs(self.directory, rows), **kwargs))

    def test_legacy_records_and_timestamp_offsets(self):
        engine = self.engine([record("legacy", "2025-01-01T08:02+08:00")])
        row = LogRecord.model_validate(engine.get_log_by_id("legacy")[0])
        self.assertIsNone(row.process_guid)
        self.assertIsNone(row.channel)
        self.assertEqual(engine.query_time_window("host-a", "2025-01-01T00:02:00Z")[0]["log_id"], "legacy")

    def test_noisy_window(self):
        noise = [
            record(f"noise-{i}", f"2025-01-01T00:{i // 60:02}:{i % 60:02}Z", event_id="10")
            for i in range(120)
        ]
        engine = self.engine(noise + [
            record("anchor", event_id="1"),
            record("followup", "2025-01-01T00:02:01Z", event_id="3"),
        ])
        center = "2025-01-01T00:02:00Z"
        around = engine.query_time_window("host-a", center)
        self.assertEqual([row["log_id"] for row in around[-2:]], ["anchor", "followup"])
        self.assertEqual(around[0]["log_id"], "noise-95")
        self.assertEqual(engine.query_time_window("host-a", center, direction="before", offset=1)[0]["log_id"], "noise-119")
        self.assertEqual(engine.query_time_window("host-a", center, direction="after", offset=1)[0]["log_id"], "followup")
        filtered = engine.query_time_window("host-a", center, event_ids=["1", "3"], exclude_event_ids=["3"])
        self.assertEqual([row["log_id"] for row in filtered], ["anchor"])

    def test_process_guid_multihop_excludes_unrelated_instances(self):
        engine = self.engine([
            record("a", process_guid="A"),
            record("b", process_guid="B", parent_process_guid="a"),
            record("c", process_guid="C", parent_process_guid="b", process_name="cmd.exe", pid="42"),
            record("d", process_guid="D", parent_process_guid="c"),
            record("e", process_guid="E", parent_process_guid="d"),
            record("sibling", process_guid="F", parent_process_guid="b"),
            record("unrelated", process_guid="G", process_name="cmd.exe"),
            record("other-host", host="host-b", process_guid="C"),
        ])
        for selector in ({"process_guid": "c"}, {"pid": "42"}):
            rows = engine.get_process_tree("host-a", **selector)
            self.assertEqual([row["log_id"] for row in rows], ["a", "b", "c", "d", "e"])

    def test_process_tree_includes_guidless_security_events_by_pid(self):
        engine = self.engine([
            record("sysmon-parent", process_guid="A", pid="24", event_id="1"),
            record("sysmon-child", process_guid="B", parent_process_guid="A", pid="42",
                   process_name="cmd.exe", event_id="1"),
            record("security-parent", channel="Security", event_id="4688", process_guid=None, pid="24"),
            record("security-child", channel="Security", event_id="4688", process_guid=None, pid="0x2A"),
            record("security-descendant", channel="Security", event_id="4688", pid="59", parent_pid="0x2a"),
            record("security-requested", channel="Security", event_id="4688", pid="100"),
            record("different-guid", process_guid="C", pid="24"),
            record("different-host", host="host-b", channel="Security", event_id="4688", pid="42"),
        ])
        expected = {"sysmon-parent", "sysmon-child", "security-parent", "security-child", "security-descendant"}
        for selector in ({"process_guid": "b"}, {"pid": "42"}, {"process_name": "cmd.exe"}):
            with self.subTest(selector=selector):
                rows = engine.get_process_tree("host-a", **selector)
                self.assertEqual({row["log_id"] for row in rows}, expected)
        rows = engine.get_process_tree("host-a", process_guid="B", pid="100")
        self.assertEqual({row["log_id"] for row in rows}, expected | {"security-requested"})

    def test_filtered_search_summary_and_exact_batch(self):
        engine = self.engine([
            record("1", event_id="3", dst_ip="10.0.0.1"),
            record("2", event_id="3", dst_ip="10.0.0.1"),
            record("3", event_id="10", host="host-b"),
        ], max_query_limit=2)
        filters = dict(host="host-a", start_time="2025-01-01T00:02Z", event_ids=["3"])
        result = engine.search_entity_across_hosts("SAMPLE", offset=1, **filters)
        self.assertEqual([row["log_id"] for row in result], ["2"])
        self.assertEqual(engine.summarize_logs(**filters)["dst_ip"], [{"dst_ip": "10.0.0.1", "count": 2}])
        self.assertEqual([row["log_id"] for row in engine.get_logs_by_ids(["3", "1", "3", "' OR 1=1"])], ["3", "1"])
        with self.assertRaises(ValueError):
            engine.search_entity_across_hosts("sample", limit=3)
