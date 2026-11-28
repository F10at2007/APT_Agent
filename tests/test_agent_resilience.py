import json
import tempfile
import unittest
from unittest.mock import MagicMock, Mock, patch

import httpx
from openai import APIConnectionError, BadRequestError, RateLimitError
from openai.types.chat import ChatCompletionChunk
from pydantic import SecretStr

from support import completion, node, record, report_data, settings, write_logs
from src.agent import APTHunterAgent, _assistant_turn
from src.log_engine import LogEngine
from src.schema import AttackChainReport, EvidenceNode, LogRecord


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

    def test_provider_session_headers_are_scoped_to_each_opencode_investigation(self):
        for base_url, needs_session in (
            ("https://opencode.ai/inference/go/openai/v1", True),
            ("https://example.invalid/v1", False),
        ):
            configured = self.agent.settings.model_copy(update={
                "base_url": base_url, "api_key": SecretStr("test-key"),
            })
            agent = APTHunterAgent(self.agent.tools.log_engine, configured)
            with patch("src.agent.OpenAI") as factory, patch.object(agent, "_investigate") as investigate:
                for _ in range(2):
                    agent._run_with_configured_client([], {}, set(), set())
                self.assertEqual(investigate.call_count, 2)
                headers = [call.kwargs["default_headers"] for call in factory.call_args_list]
                self.assertTrue(all(item["User-Agent"] == "apt-hunter-agent/0.1" for item in headers))
                if needs_session:
                    self.assertTrue(all(item.get("x-opencode-session") for item in headers))
                    self.assertNotEqual(headers[0]["x-opencode-session"], headers[1]["x-opencode-session"])
                else:
                    self.assertTrue(all("x-opencode-session" not in item for item in headers))

    def test_stream_aggregates_interleaved_tool_calls_and_terminal_usage(self):
        def chunk(delta, finish=None):
            return ChatCompletionChunk.model_validate({
                "id": "stream", "created": 0, "model": "offline", "object": "chat.completion.chunk",
                "choices": [{"index": 0, "delta": delta, "finish_reason": finish}] if delta is not None else [],
                "usage": None if delta is not None else {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            })

        client = Mock()
        client.chat.completions.create.return_value = iter([
            chunk({"content": "first ", "reasoning_content": "look ", "tool_calls": [
                {"index": 1, "id": "call_b", "type": "function", "function": {"name": "summarize_logs", "arguments": "{"}},
                {"index": 0, "id": "call_a", "type": "function", "function": {"name": "get_log_", "arguments": "{"}},
            ]}),
            chunk({"content": "second", "reasoning_content": "here", "tool_calls": [
                {"index": 0, "function": {"name": "by_id", "arguments": '"log_id":"creation"}'}},
                {"index": 1, "function": {"arguments": "}"}},
            ]}),
            chunk({}, "tool_calls"),
            chunk(None),
        ])
        response = self.agent._complete(client, [], "investigate", 1)
        turn = _assistant_turn(response.choices[0].message)
        self.assertEqual(turn["content"], "first second")
        self.assertEqual(turn["reasoning_content"], "look here")
        calls = turn["tool_calls"]
        self.assertEqual([call["id"] for call in calls], ["call_a", "call_b"])
        self.assertEqual(calls[0]["function"], {"name": "get_log_by_id", "arguments": '{"log_id":"creation"}'})
        self.assertEqual(calls[1]["function"]["arguments"], "{}")
        self.assertEqual(response.usage.total_tokens, 15)
        self.assertEqual(self.agent._model_trace[-1]["stream_chunks"], 4)

    def test_stream_options_fallback_keeps_stream_and_json_mode(self):
        client = Mock()
        request = httpx.Request("POST", "https://example.invalid")
        unsupported = BadRequestError(
            "stream_options not supported", response=httpx.Response(400, request=request), body=None,
        )
        client.chat.completions.create.side_effect = [unsupported, completion("ok"), completion("ok")]
        with patch("builtins.print") as output:
            for step in (1, 2):
                self.agent._complete(client, [], "finalize", step, response_format={"type": "json_object"})
        first, second, third = [call.kwargs for call in client.chat.completions.create.call_args_list]
        self.assertEqual(first["stream_options"], {"include_usage": True})
        for request_options in (second, third):
            self.assertTrue(request_options["stream"])
            self.assertNotIn("stream_options", request_options)
            self.assertEqual(request_options["response_format"], {"type": "json_object"})
        self.assertEqual(self.agent._model_trace[0]["fallback"], "stream_options_unsupported")
        self.assertIn("stream_options", output.call_args.args[0])

    def test_mid_stream_timeout_retries_and_closes_partial_response(self):
        def interrupted():
            raise httpx.ReadTimeout("no data")
            yield

        stream = MagicMock(spec=["__iter__", "close"])
        stream.__iter__.return_value = interrupted()
        client = Mock()
        client.chat.completions.create.side_effect = [stream, completion("complete")]
        with patch("src.agent.sleep"), patch("builtins.print") as output:
            response = self.agent._complete(client, [], "finalize", 1)
        stream.close.assert_called_once_with()
        self.assertIn("[Retry] finalize", output.call_args.args[0])
        self.assertIn("ReadTimeout", output.call_args.args[0])
        self.assertEqual(response.choices[0].message.content, "complete")

    def test_mitre_technique_format(self):
        for value in (None, "T1003", "T1003.001"):
            with self.subTest(value=value):
                self.assertEqual(EvidenceNode.model_validate(node(self.rows[0], mitre_technique=value)).mitre_technique, value)
        for value in ("T123", "T12345", "T1003.01", "T1003.0001", "t1003", "T1003\n", "unknown"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                EvidenceNode.model_validate(node(self.rows[0], mitre_technique=value))

    def test_verdict_and_tactic_gate(self):
        valid = report_data([node(self.rows[0], tactic_id="TA0007", mitre_technique="T1007")])
        self.agent._verify_report(AttackChainReport.model_validate(valid), self.evidence)
        benign = report_data([]) | {"verdict": "benign"}
        self.agent._verify_report(AttackChainReport.model_validate(benign), self.evidence)
        for data, error in (
            (valid | {"verdict": "benign"}, "benign"),
            (benign | {"affected_hosts": ["host-a"]}, "benign"),
            (report_data([]), "malicious"),
            (report_data([node(self.rows[0], tactic_id=None)]), "malicious"),
            (report_data([node(self.rows[0], mitre_technique="T1021.002")]), "T1021"),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                self.agent._verify_report(AttackChainReport.model_validate(data), self.evidence)

    def test_report_schema_exposes_full_timestamp_format_to_model(self):
        timestamp = AttackChainReport.model_json_schema()["$defs"]["EvidenceNode"]["properties"]["timestamp"]
        example = timestamp["examples"][0]
        self.assertRegex(example, timestamp["pattern"])
        self.assertNotRegex(example.split("T", 1)[1], timestamp["pattern"])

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
        with patch("builtins.print") as output:
            report = self.agent._finalize(client, messages, self.evidence)
        progress = [call.args[0] for call in output.call_args_list]
        self.assertTrue(progress[0].startswith("[Finalize]"))
        self.assertIn("json_mode", progress[1])
        self.assertIn("log_id", progress[2])
        self.assertIn("2/2", progress[3])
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
