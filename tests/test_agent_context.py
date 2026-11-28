import json
import tempfile
import unittest

from support import record, settings, write_logs
from src.agent import APTHunterAgent, TOOL_TEXT_LIMIT
from src.log_engine import LogEngine
from src.schema import LogRecord


class AgentContextTests(unittest.TestCase):
    def test_compact_packet_preserves_evidence_and_requested_raw_without_drafts(self):
        with tempfile.TemporaryDirectory() as directory:
            rows = [record('raw-requested', raw_msg='original payload'), record('structured-only', raw_msg='not requested')]
            with LogEngine(write_logs(directory, rows)) as engine:
                agent = APTHunterAgent(engine, settings(directory))
                agent._tool_trace = [{'tool': 'get_logs_by_ids', 'arguments': {'log_ids': ['raw-requested']}}]
                evidence = {row['log_id']: LogRecord.model_validate(row) for row in rows}
                messages = [{'role': 'system', 'content': 'investigation policy'},
                            {'role': 'user', 'content': 'alert'},
                            {'role': 'assistant', 'content': 'UNVERIFIED_DRAFT'*1000},
                            {'role': 'tool', 'content': json.dumps({'groups': {'host': [{'host': 'host-a', 'count': 2}]}})}]
                packet = agent._report_context(messages, evidence)
                data = json.loads(packet[-1]['content'])
                by_id = {row['log_id']: row for row in data['records']}
                self.assertEqual(set(by_id), set(evidence))
                self.assertEqual(by_id['raw-requested']['raw_msg'], 'original payload')
                self.assertNotIn('raw_msg', by_id['structured-only'])
                self.assertNotIn('UNVERIFIED_DRAFT', json.dumps(packet))
                self.assertEqual(data['aggregates'][0]['host'][0]['count'], 2)
                self.assertLess(agent.trace['report_context']['packet_bytes'], agent.trace['report_context']['history_bytes'])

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
