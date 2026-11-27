import json
import tempfile
import unittest
from unittest.mock import Mock, patch

import httpx
from openai import APIConnectionError, BadRequestError, RateLimitError

from support import completion, node, record, report_data, settings, write_logs
from src.agent import APTHunterAgent
from src.log_engine import LogEngine
from src.schema import AttackChainReport, LogRecord


class AgentResilienceTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.rows = [
            record("creation", "2025-01-01T00:02:01.900Z", event_id="1"),
            record("network", "2025-01-01T00:02:00Z", event_id="3"),
            record("remote", "2025-01-01T00:01:00Z", host="host-b"),
            record("old", "2025-01-01T00:01:50Z"),
        ]
        self.evidence = {row["log_id"]: LogRecord.model_validate(row) for row in self.rows}
        engine = self.enterContext(LogEngine(write_logs(directory, self.rows)))
        self.agent = APTHunterAgent(engine, settings(directory))

    def test_fenced_json_format_fallback_and_evidence_retry(self):
        client = Mock()
        request = httpx.Request("POST", "https://example.invalid")
        unsupported = BadRequestError(
            "response_format is unsupported", response=httpx.Response(400, request=request), body=None,
        )
        invalid = report_data([node(self.rows[0], supporting_log_ids=["forged"])])
        valid = report_data([node(self.rows[0])])
        client.chat.completions.create.side_effect = [
            unsupported, completion(json.dumps(invalid)),
            completion("\x60\x60\x60json\r\n" + json.dumps(valid) + "\r\n\x60\x60\x60"),
        ]
        messages = []
        report = self.agent._finalize(client, messages, self.evidence)
        self.assertEqual(report.timeline[0].supporting_log_ids, ["creation"])
        self.assertEqual(len(self.agent._validation_retries), 1)
        first, second, third = client.chat.completions.create.call_args_list
        self.assertEqual(first.kwargs["response_format"], {"type": "json_object"})
        self.assertNotIn("response_format", second.kwargs)
        self.assertNotIn("response_format", third.kwargs)

    def test_chinese_bad_request_disables_json_mode(self):
        client = Mock()
        request = httpx.Request("POST", "https://example.invalid")
        unsupported = BadRequestError(
            "参数不支持", response=httpx.Response(400, request=request), body=None,
        )
        client.chat.completions.create.side_effect = [
            unsupported, completion(json.dumps(report_data([node(self.rows[0])]))),
        ]

        report = self.agent._finalize(client, [], self.evidence)

        self.assertEqual(report.timeline[0].supporting_log_ids, ["creation"])
        first, second = client.chat.completions.create.call_args_list
        self.assertEqual(first.kwargs["response_format"], {"type": "json_object"})
        self.assertNotIn("response_format", second.kwargs)
        self.assertEqual(self.agent._model_trace[0]["fallback"], "json_mode_unsupported")

    def test_retry_reports_evidence_coordinates_for_each_mismatched_node(self):
        client = Mock()
        invalid = report_data([node(row, index, host="wrong-host") for index, row in enumerate(self.rows[:2], 1)])
        valid = report_data([node(row, index) for index, row in enumerate(self.rows[:2], 1)])
        client.chat.completions.create.side_effect = [completion(json.dumps(invalid)), completion(json.dumps(valid))]
        messages = []

        self.agent._finalize(client, messages, self.evidence)

        feedback = messages[-1]["content"]
        for index, row in enumerate(self.rows[:2], 1):
            candidates = [{key: row[key] for key in ("log_id", "host", "timestamp")}]
            self.assertIn(json.dumps({"step_index": index, "candidates": candidates}), feedback)

    def test_bounded_exponential_retry(self):
        request = httpx.Request("POST", "https://example.invalid")
        transient = APIConnectionError(request=request)
        limited = RateLimitError("limited", response=httpx.Response(429, request=request), body=None)
        client = Mock()
        client.chat.completions.create.side_effect = [transient, limited, completion("finished")]
        with patch("src.agent.sleep") as sleep:
            self.agent._complete(client, [], "investigate", 1)
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [0.5, 1.0])
        self.assertEqual(self.agent._model_trace[-1]["usage"]["total_tokens"], 30)
        client.chat.completions.create.reset_mock(side_effect=True)
        client.chat.completions.create.side_effect = transient
        with patch("src.agent.sleep"), self.assertRaises(APIConnectionError):
            self.agent._complete(client, [], "investigate", 1)
        self.assertEqual(client.chat.completions.create.call_count, 3)

    def test_thinking_mode_by_phase(self):
        for disable, finalize, expected in (
            (True, True, ("disabled", "enabled")),
            (True, False, ("disabled", "disabled")),
            (False, True, (None, None)),
        ):
            for phase, thinking in zip(("investigate", "finalize"), expected):
                with self.subTest(disable=disable, finalize=finalize, phase=phase):
                    configured = self.agent.settings.model_copy(update={
                        "disable_thinking": disable, "finalize_thinking": finalize,
                    })
                    agent = APTHunterAgent(self.agent.tools.log_engine, configured)
                    client = Mock()
                    client.chat.completions.create.return_value = completion("finished")
                    agent._complete(client, [], phase, 1)
                    kwargs = client.chat.completions.create.call_args.kwargs
                    if thinking is None:
                        self.assertNotIn("extra_body", kwargs)
                    else:
                        self.assertEqual(kwargs["extra_body"], {"thinking": {"type": thinking}})

    def test_causal_skew_preserves_evidence_and_host_validation(self):
        nodes = [node(row, index) for index, row in enumerate(self.rows[:3], 1)]
        valid = report_data(nodes)
        self.agent._verify_report(AttackChainReport.model_validate(valid), self.evidence)
        cases = [
            report_data([node(self.rows[0], supporting_log_ids=["forged"])]),
            report_data([node(self.rows[0], timestamp=self.rows[1]["timestamp"])]),
            report_data([node(self.rows[0], host="host-b")]),
            report_data([node(self.rows[0], supporting_log_ids=["creation", "creation"])]),
            valid | {"affected_hosts": ["host-a", "unverified"]},
            valid | {"affected_hosts": ["host-a", "host-a"]},
            report_data([*nodes, node(self.rows[3], 4)]),
        ]
        for case in cases:
            with self.subTest(case=case), self.assertRaises(ValueError):
                self.agent._verify_report(AttackChainReport.model_validate(case), self.evidence)
