import tempfile
import unittest

from support import record, write_logs
from src.log_engine import LogEngine
from src.schema import LogRecord
from src.tools import LogTools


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

    def test_literal_search_in_raw_structured_and_across_fields(self):
        engine = self.engine([
            record("first", target_filename="Alpha", raw_msg="Tail_Only rest"),
            record("second", target_filename="tail_only", raw_msg="Another payload"),
            record("other", raw_msg="TailXOnly"),
        ])
        for term, expected in (
            ("TAIL_ONLY", ["first", "second"]),
            ("Tail_Only rest", ["first"]),
            ("Alpha Tail_Only", ["first"]),
        ):
            with self.subTest(term=term):
                rows = engine.search_entity_across_hosts(term)
                self.assertEqual([row["log_id"] for row in rows], expected)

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
        self.assertEqual(around[0]["log_id"], "noise-105")
        self.assertEqual(len(around), 17)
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

    def test_process_tree_event_filters_preserve_guid_expansion(self):
        tools = LogTools(self.engine([
            record("root", process_guid="A", event_id="1"),
            record("bridge", process_guid="B", parent_process_guid="A", event_id="7"),
            record("seed", process_guid="C", parent_process_guid="B", process_name="cmd.exe", event_id="10"),
            record("descendant-bridge", process_guid="D", parent_process_guid="C", event_id="12"),
            record("descendant-noise", process_guid="E", parent_process_guid="D", event_id="13"),
            record("descendant", process_guid="F", parent_process_guid="E", event_id="1"),
            record("network", process_guid="F", event_id="3"),
        ]))
        filters = {"host": "host-a", "process_name": "cmd.exe", "exclude_event_ids": ["7", "10", "12", "13"]}
        rows = tools.execute_tool("get_process_tree", filters)
        self.assertEqual([row["log_id"] for row in rows], ["descendant", "network", "root"])
        rows = tools.execute_tool("get_process_tree", filters | {"event_ids": ["1", "7"]})
        self.assertEqual([row["log_id"] for row in rows], ["descendant", "root"])

    def test_process_tree_event_filters_apply_without_guids(self):
        engine = self.engine([
            record("parent", process_name="cmd.exe", event_id="4688"),
            record("child", parent_process="cmd.exe", event_id="4688"),
            record("noise", process_name="cmd.exe", event_id="10"),
        ])
        rows = engine.get_process_tree("host-a", "cmd.exe", exclude_event_ids=["10"])
        self.assertEqual([row["log_id"] for row in rows], ["child", "parent"])

    def test_summary_groups_all_channels(self):
        engine = self.engine([
            record("1", channel="Sysmon"),
            record("2", channel="Sysmon"),
            record("3", channel="Security", host="host-b"),
            record("4", channel="System", host="host-b"),
            record("5"),
        ])
        counts = {row["channel"]: row["count"] for row in engine.summarize_logs()["channel"]}
        self.assertEqual(counts, {"Sysmon": 2, "Security": 1, "System": 1, None: 1})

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
