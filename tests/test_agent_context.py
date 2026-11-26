import json
import tempfile
import unittest

from support import record, settings, write_logs
from src.agent import APTHunterAgent, TOOL_TEXT_LIMIT
from src.log_engine import LogEngine


class AgentContextTests(unittest.TestCase):
    def test_summary_then_raw_and_dedup_keep_full_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            raw = "x" * 40_000
            row = record("id", raw_msg=raw)
            with LogEngine(write_logs(directory, [row])) as engine:
                agent = APTHunterAgent(engine, settings(directory))
                evidence, seen, raw_seen = {}, set(), set()

                def execute(name, **args):
                    return json.loads(agent._execute_call(name, json.dumps(args), evidence, 1, seen, raw_seen))

                result = execute("search_entity_across_hosts", keyword="xxx")
                self.assertNotIn("raw_msg", result["records"][0])
                self.assertTrue(result["records"][0]["has_raw_msg"])
                self.assertLess(len(json.dumps(result)), len(json.dumps(row)) // 100)
                dupe = execute("query_time_window", host=row["host"], center_time=row["timestamp"])
                self.assertEqual(dupe["records"], [])
                self.assertEqual(dupe["previously_returned_log_ids"], ["id"])
                detail = execute("get_logs_by_ids", log_ids=["id"])
                self.assertEqual(len(detail["records"][0]["raw_msg"]), TOOL_TEXT_LIMIT)
                self.assertEqual(execute("get_log_by_id", log_id="id")["records"], [])
                self.assertEqual(evidence["id"].raw_msg, raw)
