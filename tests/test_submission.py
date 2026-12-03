from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr
from dataclasses import replace
from io import StringIO
import json
import os
from pathlib import Path
import re
import tempfile
import time
from threading import Barrier, Event, Thread
from unittest import TestCase
from unittest.mock import patch

import httpx

from submission_agent.agent import (APTHunterAgent, Candidate, INITIAL_CONTEXT_ROWS, Lead, TACTIC_LABELER, compact_history,
                                    grounded_challenge, pack_challenges,
                                    incident_record_ids, message_bytes, read_nodes, read_short_verdict,
                                    reconcile_votes, render, short_packet, shrink_verifier)
from submission_agent.closure import ARTIFACT_EDGES, novel_groups, resolve
from submission_agent.corroboration import expand, same_action, unique_termination
from submission_agent.detection import Alert, evaluate
from submission_agent.gateway import ALL_EFFORTS, BudgetPool, Gateway, parse_models
from submission_agent.log_engine import LogEngine, ROW_VALUES
from submission_agent.orchestrator import cluster_alerts
from submission_agent.prediction import (EvidenceNode, build_prediction, empty_prediction, supported_tactics,
                                         validate_prediction)
from submission_agent.provenance import ProvenanceGraph
from submission_agent.records import HostAliases, LogRecord, file_records, grouped_index, parse, source_type, syslog
from submission_agent.runner import contest_budget, main
from submission_agent.signals import PRECEDING_LOGIN, strong_signals

TRAIN = Path(__file__).resolve().parents[1] / "data" / "train"


class V11RegressionTests(TestCase):
    def test_audit_drop_survives_retained_evidence_and_termination_expansion(self):
        start = row("pr-start", "ecar", action="create", ts=1, pid="12", image="/opt/demo")
        stop = replace(start, log_id="pr-stop", action="terminate", ts=2)
        alert = Alert(start, 8, ("TA0002",), ())
        gateway = Gateway("http://localhost", "test", parse_models('["glm-5.3","hy4"]'))
        events = {r.log_id: r for r in (start, stop)}
        packet = {"records": {}, "candidate_nodes": [
            {"cid": "c1", "supporting_log_ids": list(events), "tactic_ids": ["TA0002"]}]}
        retained = EvidenceNode([stop.log_id], ["TA0002"], "high")
        with LogEngine(Path(".")) as engine:
            engine._insert(list(map(ROW_VALUES, events.values())))
            graph = ProvenanceGraph(engine, [alert])
            agent = APTHunterAgent(engine, gateway, BudgetPool().allocate(1), graph=graph)
            with (patch.dict(os.environ, {"AGENT_VERIFIER_VOTES": "2"}),
                  patch.object(agent, "_triage", return_value=[]),
                  patch.object(agent, "_fallback_leads", return_value=[]),
                  patch.object(agent, "_hunt"),
                  patch.object(agent, "_verification_packet", return_value=(packet, events)),
                  patch.object(agent, "_skeptic", return_value=([], set())),
                  patch.object(agent, "_label_tactics", side_effect=lambda nodes, _: nodes),
                  patch.object(gateway, "complete", side_effect=[(0, {"content": '{"keep":["c1"]}'}),
                      (1, {"content": '{"keep":["c1"],"drop_ids":{"c1":["n2"]}}'})])):
                nodes = agent.run([alert], [], retained=[retained])
            prediction = build_prediction(engine, nodes, {}, set(events), closed=True)
            self.assertEqual(prediction["physical_id_set"], [start.log_id])
            self.assertEqual(prediction["ta_physical_ids"], {"TA0002": [start.log_id]})

    def test_skeptic_requires_membership_in_the_counted_behavior_and_account(self):
        login = row("login", "security", action="login", user="operator")
        reads = [replace(login, log_id=f"read-{i}", action="read") for i in range(3)]
        with LogEngine(Path(".")) as engine:
            engine._insert(list(map(ROW_VALUES, [login, *reads])))
            for sql in ('SELECT action AS behavior, "user", count(*) FROM logs GROUP BY action,"user"',
                        """SELECT "user", count(*) FROM logs WHERE action='read' GROUP BY "user" """):
                result = engine.query_sql(sql)
                fact = next(r for r in result["rows"] if r[-1] == 3)
                receipt = {"q": (sql, result["columns"], result["rows"])}
                proof = "q:" + render(fact)
                self.assertTrue(grounded_challenge(proof, receipt, reads))
                self.assertFalse(grounded_challenge(proof, receipt, [login, *reads]))
                self.assertFalse(grounded_challenge(proof, receipt, [replace(reads[0], user="other")]))

    def test_verdict_reserves_the_entire_allowed_completion(self):
        messages = [{"role": "user", "content": "synthetic"}]
        gateway = Gateway("http://localhost", "test", parse_models("hy4"))
        model = gateway.routes["verdict"][0]
        reserve = gateway.reserve_cost(model, messages, tier="verdict", output_tokens=12288)
        reply = {"choices": [{"message": {"content": "{}"}}],
                 "usage": {"prompt_tokens": 50, "completion_tokens": 12288}}
        for cap, admitted in ((.11362, False), (reserve, True)):
            budget = BudgetPool(cap=cap).allocate(1)
            with patch.object(gateway, "send", return_value=reply) as send:
                result = gateway.complete(messages, [], budget, tier="verdict", stage="verifier",
                                          output_tokens=12288, json_mode=True)
            self.assertEqual(result is not None, admitted)
            self.assertEqual(send.call_count, int(admitted))
            self.assertLessEqual(budget.spent, cap)
            if admitted:
                self.assertEqual(send.call_args.args[0]["max_tokens"], 12288)
                self.assertEqual(budget.spent, model.cost(50, 12288))

    def test_admits_second_vote_across_21_scenes_does_not_multiply_extra(self):
        admitted_pool = BudgetPool(cap=19, scene_count=21, spent=0.50)
        self.assertTrue(admitted_pool.allocate(21).admits_second_vote(0.0, 0.31))
        rejected_pool = BudgetPool(cap=19, scene_count=21, spent=0.80)
        self.assertFalse(rejected_pool.allocate(21).admits_second_vote(0.0, 0.31))

    def test_audit_explicit_candidate_drop_survives_merge(self):
        rows = {i: row(i, "security", action="login") for i in ("a", "b")}
        packet = {"records": {}, "candidate_nodes": [
            {"cid": "c1", "supporting_log_ids": ["a", "b"], "tactic_ids": []}]}
        gateway = Gateway("http://localhost", "test", parse_models('["glm-5.3","hy4"]'))
        agent = APTHunterAgent(None, gateway, BudgetPool().allocate(1))
        with patch.dict(os.environ, {"AGENT_VERIFIER_VOTES": "2"}), patch.object(
                gateway, "complete", side_effect=[(0, {"content": '{"keep":["c1"]}'}),
                (1, {"content": '{"keep":["c1"],"drop_ids":{"c1":["b"]}}'})]):
            verdict, agreed, disputed, excluded = agent._decide(packet, rows, False)
        self.assertEqual([node.supporting_log_ids for node in verdict], [["a"]])
        self.assertEqual(agreed, {"a"})
        self.assertEqual(excluded, {"b"})
        self.assertFalse(disputed)
        wire, aliases = short_packet(packet, rows)
        for add, dropped in (([], {"b"}), (["n2"], set())):
            answer = render({"keep": ["c1"], "drop_ids": {"c1": ["n2"]}, "add": add})
            _, real_ids = read_short_verdict(answer, wire, aliases, {}, return_dropped=True)
            self.assertEqual(real_ids, dropped)
        self.assertEqual(read_short_verdict("{}", wire, aliases, {}, return_dropped=True), (None, set()))

    def test_skeptic_count_must_be_outer_projection_and_at_least_three(self):
        event = row("one", "security", action="login", ts=100)
        with LogEngine(Path(".")) as engine:
            for added, count in ((["one"], 1), (["two", "three"], 3)):
                engine._insert([ROW_VALUES(replace(event, log_id=i)) for i in added])
                for sql, direct in (
                        ("SELECT action, max(ts), count(*) FROM logs GROUP BY action", True),
                        ("SELECT action, coalesce(max(ts), 0), count(*) AS occurrences FROM logs GROUP BY action", True),
                        ("SELECT action, max(ts), count(*) /* count(*),1 */ FROM logs "
                         "WHERE 'count(*),2' = 'count(*),2' GROUP BY action", True),
                        ("WITH q AS (SELECT action, max(ts) AS t, count(*) AS n FROM logs GROUP BY action) "
                         "SELECT action,t,n FROM q", False),
                        ("SELECT action, max(ts) AS occurrences, count(*)+0 FROM logs GROUP BY action", False)):
                    result = engine.query_sql(sql)
                    self.assertEqual(result["rows"], [["login", 100.0, count]])
                    proof = "q1:" + json.dumps(result["rows"][0])
                    receipt = (sql, result["columns"], result["rows"])
                    self.assertEqual(grounded_challenge(proof, {"q1": receipt}, [event]), direct and count == 3)
                    self.assertFalse(grounded_challenge(proof, {"q1": (sql, result["rows"])}, [event]))

    def test_gap_reordering_same_tactics_keeps_medium(self):
        event = row("one", "security", ts=1, action="login")
        agent = APTHunterAgent(None, None, BudgetPool().allocate(1))
        old = Candidate(EvidenceNode(["one"], ["TA0002", "TA0008"], "medium"), "Tentative")
        new = replace(old, node=replace(old.node, tactic_ids=["TA0008", "TA0002"]))
        batches = [[("lead", old)]]
        with patch.object(agent, "_investigate", return_value=([new], {"one": event}, {})):
            agent._hunt([], batches, {"one": event}, True)
        self.assertEqual(batches, [[("lead", old)]])

    def test_reduced_audit_passes_only_visible_challenges_to_closure(self):
        rows = {i: row(i, "security", action="login", ts=100) for i in ("kept", "trimmed")}
        packet = {"records": {}, "candidate_nodes": [
            {"cid": "c1", "supporting_log_ids": list(rows), "tactic_ids": []}]}
        challenge = {"cids": ["c1"], "challenge_level": "strong"}
        mapping = {}
        full = pack_challenges(packet, [{**challenge, "log_ids": ["kept"]},
            {**challenge, "log_ids": ["trimmed"], "note": "x" * 8000}], mapping)
        self.assertEqual(full, set(rows))
        gateway = Gateway("http://localhost", "test", parse_models("hy4"))
        with LogEngine(Path(".")) as engine:
            engine._insert(list(map(ROW_VALUES, rows.values())))
            graph = ProvenanceGraph(engine, [Alert(r, 8, (), ()) for r in rows.values()])
            agent = APTHunterAgent(engine, gateway, BudgetPool().allocate(1), graph=graph)
            with patch.dict(os.environ, {"AGENT_VERIFIER_VOTES": "auto"}), patch.object(
                    gateway, "complete", side_effect=[None, (0, {"content": '{"keep":["c1"]}'})]) as send:
                verdict, agreed, active, excluded = agent._decide(packet, rows, True, effective_disputed=full,
                                                        challenge_map=mapping)
            audit = json.loads(send.call_args.args[0][1]["content"])
            self.assertEqual(len(audit["challenges"]), 1)
            self.assertEqual(active, {"kept"})
            with (patch.object(agent, "_triage", return_value=[]),
                  patch.object(agent, "_fallback_leads", return_value=[]),
                  patch.object(agent, "_hunt"),
                  patch.object(agent, "_verification_packet", return_value=(packet, rows)),
                  patch.object(agent, "_skeptic", return_value=([
                      {**challenge, "log_ids": list(rows)}], set(rows))),
                  patch.object(agent, "_decide", return_value=(verdict, agreed, active, excluded)),
                  patch.object(agent, "_label_tactics", side_effect=lambda nodes, _: nodes),
                  patch("submission_agent.agent.resolve", wraps=resolve) as close):
                output = agent.run(list(graph.alerts.values()), [])
            self.assertEqual(close.call_args.kwargs["challenged"], {"kept"})
            self.assertEqual([n.supporting_log_ids for n in output], [["trimmed"]])

    def test_second_vote_at_gateway_reservation_boundary(self):
        packet = {"candidate_nodes": [], "records": {}}
        for margin in (-1e-8, 1e-8):
            gateway = Gateway("http://localhost", "test", parse_models('["glm-5.3","hy4"]'))
            budget = BudgetPool(scene_count=1).allocate(1)
            agent = APTHunterAgent(None, gateway, budget)
            admit = budget.admits_second_vote

            def at_boundary(first, second):
                budget.cap = budget.spent + second + margin
                return admit(first, second)

            reply = {"choices": [{"message": {"content": '{"keep":[]}'}, "finish_reason": "stop"}],
                     "usage": {"prompt_tokens": 1, "completion_tokens": 1}}
            with patch.dict(os.environ, {"AGENT_VERIFIER_VOTES": "2"}), patch.object(
                    budget, "admits_second_vote", side_effect=at_boundary) as gate, patch.object(
                    budget, "begin_request", wraps=budget.begin_request) as begin, patch.object(
                    gateway, "send", return_value=reply) as send:
                agent._decide(packet, {}, False)
            gate.assert_called_once()
            expected = 2 if margin > 0 else 1
            self.assertEqual(begin.call_count, expected)
            self.assertEqual(send.call_count, expected)
            if margin > 0:
                self.assertEqual(begin.call_args.args[0], gate.call_args.args[1])

    def test_blinded_mock_pipeline_scores_unknown_chains_and_rejects_benign_activity(self):
        from scoring.score_predictions_v2 import score_submission

        actor = {"user": "temporary-operator", "logon_id": "61"}
        unknown = [
            row("exec", "ecar", ts=1, action="create", image="/opt/client", **actor),
            row("directory", "security", ts=2, action="ad_access", **actor),
            row("ticket", "security", ts=3, action="kerberos", **actor),
            replace(row("remote", "security", ts=4, action="explicit_login", user=actor["user"],
                        src_ip="192.0.2.25", detail="LogonType=3"), canonical_host="second.lab"),
            replace(row("egress", "zeek_conn", ts=5, action="conn", user=actor["user"],
                        dst_ip="203.0.113.25", detail="orig_bytes=5000000 resp_bytes=100"), canonical_host="second.lab"),
        ]
        web = [
            row("web-entry", "web", ts=100, action="http", target="/synthetic-entry", detail="POST 200"),
            row("web-child", "ecar", ts=101, action="create", image="/tmp/test-worker", pid="41", **actor),
            row("web-stage", "ecar", ts=102, action="file_write", target="/tmp/test-artifact", pid="41", **actor),
        ]
        benign = [replace(row(f"admin-{i:02}", "security", ts=90 + i * 60, action="login",
                              user="scheduler", src_ip="192.0.2.40", detail="LogonType=10"),
                          canonical_host="maintenance.lab") for i in range(60)]
        benign.extend(replace(row(f"health-{i:02}", "zeek_http", ts=95 + i * 60, action="http",
                                  target="/status", detail="GET 200"), canonical_host="maintenance.lab")
                      for i in range(20))
        cases = [
            ("unknown", unknown, dict(zip((item.log_id for item in unknown),
                                         ("TA0002", "TA0007", "TA0006", "TA0008", "TA0010")))),
            ("web", [*web, *benign], {"web-entry": "TA0001", "web-child": "TA0002", "web-stage": "TA0002"}),
            ("benign", benign, {}),
        ]
        for name, events, expected in cases:
            with (self.subTest(scene=name),
                  patch.dict(os.environ, {"DISABLE_LEGACY_SIGNALS": "1", "AGENT_VERIFIER_VOTES": "auto"}),
                  LogEngine(Path(".")) as engine):
                engine._insert(list(map(ROW_VALUES, events)))
                chosen = dict(expected)
                if name == "web":
                    chosen["admin-00"] = "TA0008"
                alerts = [Alert(event, 8 if event.log_id == "web-entry" else 6,
                                (chosen[event.log_id],), ("synthetic telemetry",))
                          for event in events if event.log_id in chosen]
                graph = ProvenanceGraph(engine, alerts)
                if name == "unknown":
                    self.assertFalse(novel_groups(graph))
                    self.assertFalse(getattr(graph, "high_lateral", ()))
                    self.assertFalse({kind for _, _, kind in graph._edge_set} & ARTIFACT_EDGES)
                observed = []

                def send(body, _seconds):
                    messages = body["messages"]
                    prompt, packet = messages[0]["content"], json.loads(messages[1]["content"])
                    if "You are Triage" in prompt:
                        visible = {node["log_id"] for group in packet["candidate_clusters"] for node in group}
                        visible.update(node["log_id"] for story in packet["candidate_storylines"] for node in story["nodes"])
                        anchors = [i for i in chosen if i in visible]
                        reply = {"leads": [{"lead_id": "incident", "anchor_ids": anchors, "focus": "Find linked steps"}]
                                 if anchors else []}
                    elif "You are the Gap Hunter" in prompt or "You are the Second-Chance Hunter" in prompt:
                        reply = {"nodes": []}
                    elif "You are Skeptic" in prompt:
                        group = next((group for group in packet["candidate_groups"]
                                      if any(event.get("canonical_host") == "maintenance.lab"
                                             for event in group["events"])), None)
                        if group and not any(message["role"] == "tool" for message in messages):
                            observed.append("query_sql")
                            query = ("SELECT action, count(*) FROM logs "
                                     "WHERE canonical_host='maintenance.lab' AND action='login' GROUP BY action")
                            return {"choices": [{"message": {"tool_calls": [{"id": "baseline", "type": "function",
                                "function": {"name": "query_sql", "arguments": render({"sql": query})}}]}}],
                                "usage": {"prompt_tokens": 30, "completion_tokens": 10}}
                        if group:
                            result = next(json.loads(message["content"]) for message in messages
                                          if message["role"] == "tool")
                            reply = {"challenges": [{"group_id": group["group_id"], "cids": group["cids"],
                                "challenge_level": "strong", "benign_hypothesis": "Recurring maintenance activity",
                                "sql_evidence": f"{result['receipt']}: {render(result['rows'][0])}"}]}
                        else:
                            reply = {"challenges": []}
                    elif "You are Explorer" in prompt:
                        visible = {item["event"]["log_id"] for item in packet["anchors"]}
                        visible.update(item["log_id"] for item in packet["context"])
                        reply = {"nodes": [{"supporting_log_ids": [i], "tactic_ids": [tactic],
                                            "rationale": "Observed synthetic evidence", "confidence": "high"}
                                           for i, tactic in chosen.items() if i in visible]}
                    elif "You are Verifier" in prompt:
                        reply = {"keep": [item["cid"] for item in packet["candidate_nodes"]]}
                        observed.extend(item["challenge_level"] for item in packet["challenges"])
                    else:
                        reply = {}
                    return {"choices": [{"message": {"content": render(reply)}}],
                            "usage": {"prompt_tokens": 30, "completion_tokens": 10}}

                gateway = Gateway("http://localhost", "test", parse_models("hy4"), send=send)
                agent = APTHunterAgent(engine, gateway, BudgetPool().allocate(1), graph=graph,
                                       storylines=graph.storylines())
                self.assertFalse(strong_signals(engine, alerts, lambda: None))
                nodes = agent.run(alerts, [])
                ids = {item.log_id for item in events}
                prediction = build_prediction(engine, nodes, {item.row.log_id: item.score for item in alerts},
                                              ids, closed=True)
                validate_prediction(prediction, ids)
                gold_tactics = {}
                for i, tactic in expected.items():
                    gold_tactics.setdefault(tactic, []).append(i)
                report = score_submission({"ta_physical_ids": gold_tactics, "physical_id_set": list(expected),
                    "storyline_attack_steps": {f"S{index}": [i] for index, i in enumerate(expected, 1)}}, prediction)
                self.assertEqual(report["storyline_attack_steps"]["hit_steps"], len(expected))
                self.assertGreaterEqual(report["physical_id_set"]["f1"], .8)
                self.assertGreaterEqual(report["ta_stage"]["f1"], .8)
                if name == "web":
                    self.assertIn("query_sql", observed)
                    self.assertIn("strong", observed)
                    self.assertEqual(set(prediction["physical_id_set"]), expected.keys())
                if name == "benign":
                    self.assertEqual(prediction, empty_prediction())

    def test_sql_limits_and_evidence_registration(self):
        with LogEngine(Path(".")) as engine:
            records = [row(f"record-{i:03}", "ecar", ts=i, action="create", detail="界" * 160)
                       for i in range(100)]
            engine._insert(list(map(ROW_VALUES, records)))
            for sql in ("", "SELECT 1; SELECT 2", "DELETE FROM logs", "CREATE TABLE x(a int)",
                        "SELECT * FROM pragma_database_list()", "SELECT * FROM information_schema.tables",
                        "SELECT * FROM query('SELECT 1')", "SELECT * FROM read_text('missing.txt')",
                        "SELECT getenv('UNKNOWN')", "SELECT * FROM \"missing.csv\"",
                        "WITH x AS (SELECT * FROM logs) DELETE FROM logs"):
                with self.subTest(sql=sql), self.assertRaises(ValueError):
                    engine.query_sql(sql)
            result = engine.query_sql("/* evidence */ WITH x AS (SELECT log_id FROM logs "
                                      "WHERE action='create') SELECT * FROM x ORDER BY log_id;")
            self.assertEqual(result["columns"], ["log_id"])
            self.assertEqual(result["rows"], [[item.log_id] for item in records[:30]])
            self.assertTrue(result["truncated"])
            small = engine.query_sql("SELECT log_id, detail FROM logs ORDER BY log_id", max_chars=300)
            self.assertTrue(small["truncated"])
            self.assertLessEqual(len(render(small)), 300)
            with self.assertRaises(TimeoutError):
                engine.query_sql("SELECT sum(a.ts*b.ts*c.ts*d.ts) FROM logs a, logs b, logs c, logs d",
                                 timeout_seconds=.08)
            self.assertEqual(engine.query_sql("SELECT count(*) FROM logs")["rows"], [[100]])
            agent = APTHunterAgent(engine, None, BudgetPool().allocate(1))
            seen = {}
            result = agent._tool("query_sql", {"sql": "SELECT log_id FROM logs ORDER BY log_id"}, seen, 4000)
            self.assertEqual(set(seen), {record[0] for record in result["rows"]})

    def test_statistical_dimensions_rank_and_exclude_common_groups(self):
        items = [
            row("rare-process", "ecar", ts=1, action="create", parent="/bin/service", image="/tmp/python"),
            row("plain-process", "ecar", ts=2, action="create", parent="/bin/service", image="/srv/worker"),
            row("rare-auth", "security", ts=3, action="explicit_login", user="reviewer", src_ip="192.0.2.21"),
            row("loopback", "security", ts=3, action="login", user="reviewer", src_ip="127.0.0.2"),
            row("dns-entropy", "zeek_dns", ts=4, action="dns", target="q1w2e3r4t5y6u7i8o9p0aszx.example"),
            row("dns-simple", "zeek_dns", ts=4, action="dns", target="aaaaaaaaaaaaaaaaaaaaaaaaaaa.example"),
            row("post", "zeek_http", ts=5, action="http", detail="POST 200", target="/synthetic"),
            row("egress", "zeek_conn", ts=5, action="conn", dst_ip="198.51.100.21",
                detail="SF orig_bytes=5000000 resp_bytes=100"),
            row("external-first", "ecar", ts=6, action="flow", image="/opt/client", dst_ip="203.0.113.4"),
            row("external-repeat", "ecar", ts=7, action="flow", image="/opt/client", dst_ip="203.0.113.4"),
            row("rare-sensitive", "security", ts=8, action="clear_log"),
            row("ordinary-sensitive", "security", ts=9, action="script_block"),
        ]
        for i in range(3):
            items.extend((row(f"common-process-{i}", "ecar", ts=20+i, action="create",
                              image="/tmp/daemon", parent="/bin/service"),
                          row(f"common-auth-{i}", "security", ts=20+i, action="login",
                              user="repeated", src_ip="192.0.2.10")))
        with LogEngine(Path(".")) as engine:
            engine._insert(list(map(ROW_VALUES, items)))
            outliers = engine.statistical_anomalies()
            top = engine.statistical_anomalies(4)
        self.assertEqual({item["dimension"] for item in top}, {"process", "authentication", "network", "sensitive"})
        grouped = {dimension: [item["log_id"] for item in outliers if item["dimension"] == dimension]
                   for dimension in {item["dimension"] for item in outliers}}
        self.assertEqual(grouped["process"], ["rare-process", "plain-process"])
        self.assertEqual(grouped["authentication"], ["rare-auth"])
        self.assertEqual(grouped["network"], ["dns-entropy", "egress", "post", "external-first"])
        self.assertEqual(grouped["sensitive"], ["rare-sensitive", "ordinary-sensitive"])

    def test_hunters_are_exclusive_and_do_not_reuse_lead_seeds_or_candidates(self):
        anchor = row("covered", "ecar", ts=1000, action="create")
        gap = row("omitted", "ecar", ts=1002, action="kerberos")
        lead = Lead("first", [Alert(anchor, 6, ("TA0002",), ())], "review")
        gateway = Gateway("http://localhost", "test", parse_models("hy4"))
        with LogEngine(Path(".")) as engine:
            engine._insert(list(map(ROW_VALUES, (anchor, gap))))
            agent = APTHunterAgent(engine, gateway, BudgetPool().allocate(1))
            agent.outliers = [{"log_id": i, "priority": 4} for i in ("covered", "omitted")]
            candidate = Candidate(EvidenceNode(["covered", "omitted"], ["TA0006"], "high"), "Correlated evidence")
            existing = Candidate(EvidenceNode(["covered"], ["TA0002"], "high"), "Observed execution")
            for stage, batches, seen in (
                    ("gap", [[("first", existing)]], {"covered": anchor}),
                    ("second_chance", [], {})):
                if stage == "second_chance":
                    candidate = replace(candidate, node=replace(candidate.node, supporting_log_ids=["omitted"]))
                with patch.object(agent, "_investigate", return_value=([candidate], {"omitted": gap}, {})) as search:
                    agent._hunt([lead], batches, seen, True)
                args, options = search.call_args
                self.assertEqual(options["stage"], stage)
                self.assertEqual(batches[-1][0][1].node.supporting_log_ids, ["omitted"])
                self.assertIn("omitted", seen)
                if stage == "gap":
                    self.assertEqual(args[0]["search_interval"], [-2600, 4600])
                    self.assertEqual(args[0]["covered_tactics"], ["TA0002"])
                else:
                    self.assertEqual([item["log_id"] for item in args[0]["seeds"]], ["omitted"])
            with patch.object(agent, "_investigate") as search:
                agent.outliers = []
                agent._hunt([lead], [], {}, False)
                search.assert_not_called()

    def test_skeptic_receipts_require_exact_scoped_sql_facts(self):
        event = row("item", "security", action="login", user="operator")
        sql = "SELECT action, count(*) FROM logs WHERE action='login' GROUP BY action"
        receipts = {"q1": (sql, ["action", "count_star()"], [["login", 12], ["login", 2]]),
                    "q2": ("SELECT canonical_host,count(*) FROM logs GROUP BY canonical_host", ["canonical_host", "count_star()"], [["node.lab", 100]])}
        for claim, expected in (('q1: ["login",12]', True), ('q1: ["login",13]', False),
                                ('q1: ["login",2]', False), ('q2: ["node.lab",100]', False),
                                ('q9: ["login",12]', False), ("12 regular logins", False)):
            self.assertEqual(grounded_challenge(claim, receipts, [event]), expected)
        self.assertFalse(grounded_challenge('q1: ["login",12]', {}, [event]))
        self.assertFalse(grounded_challenge('q1: ["login",12]', receipts, [replace(event, action="create")]))

    def test_strong_skeptic_requires_candidate_refs(self):
        event = row("item", "security", action="login")
        agent = APTHunterAgent(None, None, BudgetPool().allocate(1))
        packet = {"candidate_nodes": [{"cid": "c1", "supporting_log_ids": ["item"]}]}
        receipts = {"q1": ("SELECT action,count(*) FROM logs GROUP BY action", ["action", "count_star()"], [["login", 3]])}
        claim = {"group_id": "g1", "challenge_level": "strong", "benign_hypothesis": "Routine login",
                 "sql_evidence": 'q1: ["login",3]'}
        for refs, level in (([], "weak"), (["invalid"], "weak"), (["c1"], "strong")):
            with patch.object(agent, "_investigate", return_value=([{**claim, "cids": refs}], {}, receipts)):
                challenges, _ = agent._skeptic(packet, {"item": event})
            self.assertEqual(challenges[0]["challenge_level"], level)
            self.assertEqual(pack_challenges(packet, challenges), {"item"} if level == "strong" else set())

    def test_challenge_budget_preserves_full_ids_only_for_packed_items(self):
        ids = [f"id-{i}" for i in range(20)]
        rows = {i: row(i, "security", ts=1, action="login") for i in ids}
        packet = {"records": {}, "candidate_nodes": [
            {"cid": "c1", "supporting_log_ids": [ids[-1]], "tactic_ids": []},
            {"cid": "c2", "supporting_log_ids": ["independent"], "tactic_ids": []}]}
        rows["independent"] = row("independent", "security", ts=2, action="login")
        challenge = {"cids": ["c1"], "log_ids": ids, "challenge_level": "strong"}
        effective = pack_challenges(packet, [challenge, {**challenge, "log_ids": ["excluded"], "note": "x"*28000}])
        self.assertEqual(effective, set(ids))
        self.assertNotIn(ids[-1], packet["challenges"][0]["log_ids"])
        self.assertEqual(packet["challenges"][0]["total_ids"], 20)
        gateway = Gateway("http://localhost", "test", parse_models('["glm-5.3","hy4"]'))
        agent = APTHunterAgent(None, gateway, BudgetPool().allocate(1))
        with patch.dict(os.environ, {"AGENT_VERIFIER_VOTES": "auto"}), patch.object(
                gateway, "complete", side_effect=[(0, {"content": '{"keep":["c1","c2"]}'}),
                                                  (1, {"content": '{"keep":[]}'})]) as complete:
            verdict, _, _, _ = agent._decide(packet, rows, False, effective_disputed=effective)
        self.assertEqual(complete.call_count, 2)
        self.assertEqual([node.supporting_log_ids for node in verdict], [["independent"]])

    def test_sql_visible_graph_external_record_survives_agreed_verdict(self):
        event = row("outside", "bash", action="command")
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(event)])
            graph = ProvenanceGraph(engine, [])
            agent = APTHunterAgent(engine, None, BudgetPool().allocate(1), graph=graph)
            seen = {}
            agent._tool("query_sql", {"sql": "SELECT log_id FROM logs"}, seen, 4000)
            self.assertIn("outside", seen)
            self.assertNotIn("outside", graph.rows)
            node = EvidenceNode(["outside"], ["TA0002"], "high")
            self.assertEqual(resolve(graph, [node], set(), agreed={"outside"})[0].supporting_log_ids, ["outside"])
            self.assertEqual(resolve(graph, [node], set(), agreed={"outside"}, challenged={"outside"}), [])

    def test_gap_upgrades_medium_candidate_for_fallback(self):
        event = row("one", "security", ts=1, action="login")
        agent = APTHunterAgent(None, None, BudgetPool().allocate(1))
        old = Candidate(EvidenceNode(["one"], ["TA0002"], "medium"), "Tentative")
        new = Candidate(EvidenceNode(["one"], ["TA0008"], "high"), "Confirmed by another source")
        batches = [[("lead", old)]]
        with patch.object(agent, "_investigate", return_value=([new], {"one": event}, {})) as search:
            agent._hunt([], batches, {"one": event}, True)
        self.assertEqual(search.call_args.args[0]["covered_tactics"], [])
        self.assertEqual(search.call_args.args[0]["unconfirmed_tactics"], ["TA0002"])
        self.assertEqual(batches[0][0][1].node.confidence, "high")
        self.assertEqual(batches[0][0][1].node.tactic_ids, ["TA0008", "TA0002"])
        self.assertEqual(batches[0][0][1].rationale, new.rationale)

    def test_queue_uses_remaining_request_window(self):
        gateway = Gateway("http://localhost", "test", parse_models("hy4"))
        now = [0.]
        budget = BudgetPool(clock=lambda: now[0]).allocate(1)
        budget.request_deadline = 5

        def wait_for_occupied_slot(*, timeout):
            self.assertEqual(timeout, 5)
            now[0] += timeout
            return False

        with patch.object(gateway._semaphore, "acquire", side_effect=wait_for_occupied_slot), \
                patch.object(gateway, "send") as send:
            self.assertIsNone(gateway.complete([], [], budget, tier="verdict"))
        send.assert_not_called()
        self.assertEqual(budget.remaining_time(True), 0)

    def test_full_gateway_queue_times_out_before_sending(self):
        with patch.dict(os.environ, {"AGENT_MAX_INFLIGHT": "1"}):
            gateway = Gateway("http://localhost", "test", parse_models("hy4"))
        budget = BudgetPool().allocate(1)

        def queued_request():
            budget.request_deadline = time.monotonic() + .05
            return gateway.complete([], [], budget, tier="verdict")

        self.assertTrue(gateway._semaphore.acquire(timeout=1))
        try:
            with patch.object(gateway, "send") as send, ThreadPoolExecutor(max_workers=1) as workers:
                request = workers.submit(queued_request)
                self.assertIsNone(request.result(timeout=1))
                send.assert_not_called()
        finally:
            gateway._semaphore.release()

    def test_economy_routing_and_sequential_optional_cutoffs(self):
        gateway = Gateway("http://localhost", "test", parse_models(
            '["glm-5.3","hy4","deepseek-v4.1-flash","glm-5.3-flash","hy4-flash"]'))
        self.assertEqual(gateway.routes["skeptic"][0].name, "glm-5.3-flash")
        self.assertEqual(gateway.routes["hunter"][0].name, "deepseek-v4.1-flash")
        self.assertEqual(gateway.routes["economy"][0].name, "glm-5.3-flash")
        budget = BudgetPool(cap=2.7, scene_count=3, spent=2.5).allocate(1)
        self.assertFalse(budget.admits_second_vote(0, .01))
        agent = APTHunterAgent(None, gateway, budget)
        with patch.object(gateway, "complete", return_value=(0, {"content": '{"nodes":[]}'})) as complete:
            agent._investigate({}, {}, "test", stage="gap", steps=1)
        self.assertEqual(complete.call_args.kwargs["tier"], "economy")
        now = [0]
        budget = BudgetPool(seconds=130, clock=lambda: now[0]).allocate(1)
        agent = APTHunterAgent(None, gateway, budget)
        event = row("one", "ecar", ts=1, action="create")
        packet = {"confirmed_anchors": [{"log_id": "one"}], "candidate_nodes": [], "storylines": []}
        with patch.object(agent, "_investigate", return_value=([], {}, {})) as investigate:
            agent.outliers = [{"priority": 5, "log_id": "one"}]
            agent._hunt([], [], {}, True)
            investigate.assert_not_called()
            agent._skeptic(packet, {"one": event})
            investigate.assert_called_once()
            now[0] = 15
            agent._skeptic(packet, {"one": event})
            investigate.assert_called_once()

class V10RegressionTests(TestCase):
    @staticmethod
    def node(*ids, tactics=("TA0002",)):
        return EvidenceNode(list(ids), list(tactics), "high")

    def test_two_429_responses_then_success_respect_retry_after_cap(self):
        waits, requests = [], []

        def send(body, timeout):
            requests.append(body)
            if len(requests) == 3:
                return {"choices": [{"message": {"content": "{}"}}],
                        "usage": {"prompt_tokens": 1, "completion_tokens": 1}}
            request = httpx.Request("POST", "http://localhost")
            headers = {"Retry-After": "120"} if len(requests) == 2 else {}
            raise httpx.HTTPStatusError("limited", request=request,
                                        response=httpx.Response(429, request=request, headers=headers))

        gateway = Gateway("http://localhost", "test", parse_models("hy4"), send=send,
                          sleep=waits.append, jitter=lambda low, high: high)
        budget = BudgetPool().allocate(1)
        self.assertIsNotNone(gateway.complete([], [], budget, tier="verdict", stage="verifier"))
        self.assertEqual(waits, [2.6, 15])
        self.assertEqual(len(requests), 3)

    def test_truncated_thinking_route_switches_to_none_with_full_packet(self):
        requests = []

        def send(body, timeout):
            requests.append(body)
            choice = {"finish_reason": "length"} if len(requests) == 1 else {"message": {"content": "{}"}}
            return {"choices": [choice], "usage": {"prompt_tokens": 1, "completion_tokens": 1}}

        gateway = Gateway("http://localhost", "test", parse_models('["glm-5.3","hy4"]'), send=send)
        program = [{"role": "user", "content": "fixture evidence"}]
        result = gateway.complete(program, [], BudgetPool().allocate(1), tier="verdict", stage="verifier")
        self.assertEqual(result[0], 1)
        self.assertEqual([(body["model"], body["reasoning_effort"], body["messages"]) for body in requests],
                         [("glm-5.3", "low", program), ("hy4", "none", program)])

    def test_failure_charges_only_for_potentially_billed_requests(self):
        request = httpx.Request("POST", "http://localhost")
        for failure, estimate in ((429, 0), (503, 1024), (408, 1024),
                                  (httpx.ConnectError("refused"), 0),
                                  (httpx.ConnectTimeout("connect"), 0),
                                  (httpx.ReadTimeout("read"), 1024),
                                  (TimeoutError(), 1024), (ValueError(), 0)):
            with self.subTest(failure=failure):
                error = (httpx.HTTPStatusError("fixture", request=request,
                         response=httpx.Response(failure, request=request))
                         if isinstance(failure, int) else failure)
                gateway = Gateway("http://localhost", "test", parse_models("glm-5.3"))
                pool = BudgetPool()
                budget = pool.allocate(1)
                with patch.object(gateway, "send", side_effect=error), patch.object(budget, "charge",
                                                                                  wraps=budget.charge) as charge:
                    self.assertIsNone(gateway.complete([], [], budget, tier="verdict", stage="verifier",
                                                       output_tokens=8192, single_attempt=True))
                self.assertEqual(charge.call_count, int(bool(estimate)))
                self.assertEqual(budget.counters.estimated_completion, estimate)
                self.assertEqual(budget.counters.failed_requests, 1)
                self.assertEqual(bool(pool.spent), bool(estimate))
                self.assertEqual(pool.in_flight, 0)

    def test_default_injection_is_off_and_local_switch_only_injects_once(self):
        for env, expected in (
                ({}, 0),
                ({"AGENT_LOCAL_INJECT_VERIFIER_429": "1"}, 0),
                ({"AGENT_LOCAL_INJECT_VERIFIER_429": "1", "ALLOW_CUSTOM_MODEL": "1"}, 1)):
            with self.subTest(env=env), patch.dict(os.environ, env, clear=True):
                waits, actual = [], []

                def send(body, timeout):
                    actual.append(body)
                    return {"choices": [{"message": {"content": "{}"}}],
                            "usage": {"prompt_tokens": 1, "completion_tokens": 1}}

                gateway = Gateway("http://localhost", "test", parse_models("hy4"), send=send, sleep=waits.append)
                pool = BudgetPool()
                budgets = [pool.allocate(2), pool.allocate(1)]
                for budget in budgets:
                    self.assertIsNotNone(gateway.complete([], [], budget, tier="verdict", stage="verifier"))
                self.assertEqual(len(actual), 2)
                self.assertEqual(waits, [2] if expected else [])
                self.assertEqual(sum(b.counters.injected_429 for b in budgets), expected)

    def test_congestion_limits_shared_scene_slots_and_recovers_after_success(self):
        gateway = Gateway("http://localhost", "test", parse_models("hy4"))
        for ts in (1, 31, 60):
            gateway._observe_response(429, ts)
        self.assertTrue(gateway._congested)
        pool = BudgetPool()
        self.assertTrue(gateway._enter(pool.allocate(3), False))
        self.assertTrue(gateway._enter(pool.allocate(2), False))
        expired = BudgetPool(seconds=0).allocate(1)
        self.assertFalse(gateway._enter(expired, False))
        gateway._leave()
        gateway._leave()
        for ts in (61, 62, 63):
            gateway._observe_response(200, ts)
        self.assertFalse(gateway._congested)

    def test_vote_resolution_and_budget_gate(self):
        first = [self.node("a", "b")]
        second = [self.node("b", "c")]
        for left, right, expected, agreed in (
                (first, second, {"a", "b", "c"}, {"b"}),
                (None, second, {"b", "c"}, set()),
                (first, None, {"a", "b"}, set()),
                (None, None, None, set())):
            result, shared = reconcile_votes(left, right)
            self.assertEqual(None if result is None else {i for n in result for i in n.supporting_log_ids}, expected)
            self.assertEqual(shared, agreed)
        for spent, expected in ((0, 2), (16.5, 1)):
            budget = BudgetPool(cap=19, scene_count=21, spent=spent).allocate(21)
            gateway = Gateway("http://localhost", "test", parse_models('["glm-5.3","hy4","deepseek-v4.1-flash"]'))
            self.assertEqual([(m.name, m.effort) for m in gateway.routes["verdict"]],
                             [("glm-5.3", "low"), ("hy4", "low"), ("deepseek-v4.1-flash", "low")])
            self.assertEqual([(m.name, m.effort) for m in gateway.routes["tactics"]],
                             [("hy4", "low"), ("deepseek-v4.1-flash", "low"), ("glm-5.3", "low")])
            agent = APTHunterAgent(None, gateway, budget)
            order = []

            def send(messages, *args, model_hint, **kwargs):
                order.append((model_hint, budget.remaining_time(True)))
                return model_hint, {"content": '{"keep":[],"add":[]}'}

            with patch.dict(os.environ, {"AGENT_VERIFIER_VOTES": "2"}), \
                    patch.object(gateway, "complete", side_effect=send) as complete:
                agent._decide({"candidate_nodes": [], "records": {}}, {}, False)
                self.assertEqual(complete.call_count, expected)
                self.assertEqual([item[0] for item in order], list(range(expected)))
                self.assertTrue(all(call.kwargs["output_tokens"] == 12288 for call in complete.call_args_list))
                self.assertAlmostEqual(order[0][1], 95, delta=1)
                if expected == 2:
                    self.assertAlmostEqual(order[1][1], 75, delta=1)

        with patch.dict(os.environ, {"ALLOW_CUSTOM_MODEL": "1", "AGENT_CUSTOM_MODEL_NONTHINKING": "1"}):
            custom = Gateway("http://localhost", "test", parse_models("custom-model"))
        self.assertEqual(custom.routes["verdict"][0].effort, "low")
        self.assertEqual(custom.routes["tactics"][0].effort, "low")

    def test_tactics_require_confirmed_primary_or_two_secondary_nodes(self):
        rows = [row(f"id-{i}", "ecar", ts=i, action="command") for i in range(6)]
        nodes = [self.node("id-0", "id-1", "id-2", tactics=("TA0002", "TA0009")),
                 self.node("id-3", tactics=("TA0002", "TA0007")),
                 self.node("id-4", tactics=("TA0002", "TA0007")),
                 self.node("id-5", tactics=("TA0002",))]
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(r) for r in rows])
            prediction = build_prediction(engine, nodes, {"id-1": 9, "id-0": 8, "id-2": 7},
                                          {r.log_id for r in rows}, closed=True,
                                          confirmed_tactics={"id-5": ["TA0112"]})
        tactics = prediction["ta_physical_ids"]
        self.assertIn("TA0002", tactics)
        self.assertNotIn("TA0009", tactics)
        self.assertEqual(set(tactics["TA0007"]), {"id-3", "id-4"})
        self.assertIn("TA0112", tactics)
        self.assertEqual(len(tactics["TA0002"]), 3)
        self.assertEqual(len(set(tactics["TA0002"]) & {"id-0", "id-1", "id-2"}), 1)

    def test_session_bootstrap_termination_and_preceding_login_boundaries(self):
        identity = {"session_id": "session-x", "user": "operator"}
        events = [
            row("entry", "syslog", ts=10, action="session_open", **identity),
            row("manager", "ecar", ts=11, action="create", image="/bin/systemd", command="systemd --user", **identity),
            row("shell", "ecar", ts=20, action="create", image="/bin/sh", pid="15", **identity),
            row("shell-stop", "ecar", ts=25, action="terminate", image="/bin/sh", pid="15", **identity),
            row("late-shell", "ecar", ts=21, action="create", image="/bin/bash", pid="14", **identity),
            row("fresh-a", "ecar", ts=26, action="create", image="/opt/unique-a", **identity),
            row("fresh-b", "ecar", ts=27, action="create", image="/opt/unique-b", **identity),
            row("fresh-c", "ecar", ts=28, action="create", image="/opt/unique-c", **identity),
            row("login-121", "security", ts=179, action="login", user="test", detail="LogonType=10"),
            row("login-120", "security", ts=180, action="login", user="test", detail="LogonType=2"),
            row("login-network", "security", ts=250, action="login", user="test", detail="LogonType=3"),
            row("malicious", "ecar", ts=300, action="create", image="/opt/confirmed", user="test"),
        ]
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(record) for record in events])
            graph = ProvenanceGraph(engine, [])
            result = resolve(graph, [self.node("fresh-a"), self.node("malicious", tactics=("TA0005", "TA0002"))],
                             {"malicious"})
        self.assertEqual({i for node in result for i in node.supporting_log_ids},
                         {"fresh-a", "entry", "manager", "shell", "shell-stop", "malicious", "login-120"})
        self.assertEqual(next(n.tactic_ids for n in result if "login-120" in n.supporting_log_ids), ["TA0005"])

    def test_preceding_login_is_not_inferred_for_system_accounts(self):
        login = row("entry", "syslog", ts=10, action="session_open", user="root")
        process = row("background", "ecar", ts=130, action="create", image="/opt/job", user="local\\ROOT")
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(record) for record in (login, process)])
            graph = ProvenanceGraph(engine, [])
            result = resolve(graph, [self.node("background")], {"background"})
        self.assertEqual([i for node in result for i in node.supporting_log_ids], ["background"])

    def test_novel_sessions_need_independent_host_or_session_evidence(self):
        normal = [
            row("normal-a", "ecar", ts=10, action="create", image="/tmp/app-a",
                session_id="normal", user="operator"),
            row("normal-b", "ecar", ts=11, action="create", image="/usr/bin/app-b",
                session_id="normal", user="operator"),
        ]
        unusual = [replace(normal[0], log_id=f"unusual-{i}", canonical_host="other.lab",
                           session_id="unusual", image=f"/opt/task-{i}") for i in range(3)]
        endpoint = dict(src_ip="192.0.2.2", src_port="1234", dst_ip="198.51.100.2", dst_port="443")
        flow = row("flow", "ecar", ts=15, action="flow", **endpoint)
        tls = replace(row("tls", "zeek_ssl", ts=16, action="ssl", file_links=["cert-uid"], **endpoint),
                      canonical_host="sensor.lab")
        cert = replace(row("certificate", "zeek_x509", ts=17, action="x509", file_uid="cert-uid"),
                       canonical_host="sensor.lab")
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(record) for record in [*normal, *unusual, flow, tls, cert]])
            writable_alert = evaluate(normal[0], 1, 1)
            self.assertEqual(writable_alert.score, 6)
            graph = ProvenanceGraph(engine, [writable_alert])
            self.assertEqual(list(novel_groups(graph).values()), [{r.log_id for r in unusual}])
            self.assertEqual(resolve(graph, [self.node("normal-a")], set(), fallback=True), [])
            graph.alerts[cert.log_id] = Alert(cert, 8, (), ())
            self.assertIn({"normal-a", "normal-b"}, novel_groups(graph).values())
            result = resolve(graph, [self.node("normal-a")], set(), fallback=True)
            self.assertEqual([i for node in result for i in node.supporting_log_ids], ["normal-a"])

    def test_single_remote_management_command_cannot_seed_independent_host(self):
        remote = row("admin", "ecar", ts=10, action="command",
                     command="Invoke-Command -ComputerName example.test")
        anchor = replace(row("confirmed", "ecar", ts=11, action="create", image="/usr/bin/example"),
                         canonical_host="incident.test")
        alert = evaluate(remote, 1, 1)
        self.assertEqual((alert.score, alert.tactics), (7, ("TA0008",)))
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(record) for record in (remote, anchor)])
            graph = ProvenanceGraph(engine, [alert])
            result = resolve(graph, [self.node("admin"), self.node("confirmed")], {"confirmed"})
            confirmed = resolve(graph, [self.node("admin"), self.node("confirmed")], {"confirmed"}, agreed={"admin"})
        self.assertEqual([i for node in result for i in node.supporting_log_ids], ["confirmed"])
        self.assertEqual([i for node in confirmed for i in node.supporting_log_ids], ["admin", "confirmed"])

    def test_cross_process_load_adds_writer_and_loader_lifecycles(self):
        artifact = "/opt/work/example.dll"
        writer = row("writer", "ecar", ts=1, action="create", pid="10", image="/opt/work/writer")
        loader = row("loader", "ecar", ts=2, action="create", pid="20", image="/opt/work/loader")
        write = replace(writer, log_id="write", ts=3, action="file_write", target=artifact)
        load = replace(loader, log_id="load", ts=4, action="module", target=artifact)
        stop = replace(loader, log_id="stop", ts=5, action="terminate")
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(record) for record in (writer, loader, write, load, stop)])
            graph = ProvenanceGraph(engine, [])
            self.assertIn(("write", "load", "cross_pid_write_load"), graph._edge_set)
            for anchor in ("write", "load"):
                result = resolve(graph, [self.node(anchor)], set())
                self.assertEqual({i for node in result for i in node.supporting_log_ids},
                                 {"write", "load", "writer", "loader", "stop"})
            graph.rows["writer"] = replace(writer, parent="/usr/bin/dpkg")
            result = resolve(graph, [self.node("load")], set())
            self.assertEqual({i for node in result for i in node.supporting_log_ids},
                             {"write", "load", "loader", "stop"})

    def test_fallback_labels_tactics_only_with_live_gateway_time_and_budget(self):
        process = row("primary", "ecar", ts=10, action="create", image="/opt/program")
        alert = Alert(process, 8, ("TA0002",), ())
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(process)])
            graph = ProvenanceGraph(engine, [alert])
            for success, seconds, cap, should_label in ((True, 100, 3, True), (False, 100, 3, False),
                                                        (True, 10, 3, False), (True, 100, 0, False)):
                with self.subTest(success=success, seconds=seconds, cap=cap):
                    budget = BudgetPool(cap=cap, seconds=seconds).allocate(1)
                    budget.counters.calls = 1
                    budget.counters.failed_requests = int(not success)
                    if not cap:
                        budget.spent = .01
                    gateway = Gateway("http://localhost", "test", parse_models("hy4"))
                    agent = APTHunterAgent(engine, gateway, budget, graph=graph)
                    node = self.node("primary")
                    with patch.object(agent, "_triage", return_value=[]), \
                         patch.object(agent, "_fallback_leads", return_value=[]), \
                         patch.object(agent, "_decide", return_value=(None, set(), set(), set())), \
                         patch.object(gateway, "complete", return_value=(0, {"content": render({
                             "c1": {"primary": "TA0005"}})})) as complete:
                        result = agent.run([alert], [alert], retained=[node])
                    self.assertEqual(complete.call_count, int(should_label))
                    self.assertEqual(result[0].tactic_ids, ["TA0005" if should_label else "TA0002"])
                    if should_label:
                        self.assertIn("Use TA0003 only when logs directly show", TACTIC_LABELER)
                        self.assertEqual(complete.call_args.args[0][0]["content"], TACTIC_LABELER)

    def test_write_exec_closure_periodic_siblings_and_cross_host_link(self):
        write = row("write", "ecar", ts=19, action="file_write", target="/opt/program")
        events = [write, *[
            row(f"run-{n}", "ecar", ts=10 * n, action="create", pid=str(n), image="/opt/program",
                command=f"program --input value-{n}")
            for n in (1, 2, 400)
        ], row("origin", "ecar", ts=21, action="flow", pid="2"),
            replace(row("remote", "security", ts=22, action="login"), canonical_host="target"),
            replace(row("independent", "ecar", ts=23, action="command"), canonical_host="unlinked"),
            row("sibling-flow", "ecar", ts=4001, action="flow", pid="400")]
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(record) for record in events])
            graph = ProvenanceGraph(engine, [])
            graph.add(graph.rows["origin"], graph.rows["remote"], "lateral")
            result = resolve(graph, [self.node("run-1", "run-2", "run-400", "sibling-flow"),
                                     self.node("remote"), self.node("independent", tactics=("TA0009",))],
                             set())
        self.assertEqual({i for node in result for i in node.supporting_log_ids}, {"write", "run-2", "remote"})

    def test_strong_and_novel_roots_each_get_a_lead_and_survive_resolution(self):
        strong = row("strong", "ecar", ts=1, action="create", image="/opt/anchor")
        entry = row("novel-entry", "syslog", ts=3, action="session_open", session_id="novel", user="operator")
        first = replace(entry, log_id="first", ts=4, action="create", image="/opt/new-one")
        second = replace(first, log_id="second", ts=5, image="/opt/new-two")
        alert = Alert(strong, 10, ("TA0002",), ())
        from submission_agent.agent import Lead
        from submission_agent.provenance import StorylineSubgraph
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(record) for record in (strong, entry, first, second)])
            graph = ProvenanceGraph(engine, [alert])
            story = StorylineSubgraph(["novel-entry", "first", "second"], [], 5, (), "novel_session")
            agent = APTHunterAgent(engine, None, None, graph=graph, storylines=[story])
            leads = agent._reserve_leads([Lead("s1", [alert], "test"), Lead("s2", [alert], "test")], {"strong"})
            self.assertEqual({item.row.log_id for item in leads[0].anchors}, {"novel-entry", "first", "second"})
            self.assertEqual([lead.lead_id for lead in leads[1:]], ["s1"])
            result = resolve(graph, [self.node("strong"), self.node("first")], {"strong"})
        self.assertEqual({i for node in result for i in node.supporting_log_ids}, {"strong", "novel-entry", "first"})


class ParsingTests(TestCase):
    def test_all_public_sources_keep_official_ordinals(self):
        if not TRAIN.is_dir():
            self.skipTest("Public data directory unavailable")
        seen = set()
        for scenario in sorted(TRAIN.iterdir()):
            data_dir = scenario / "data"
            grouped = grouped_index(scenario / "Label_Index.json", data_dir)
            alias = HostAliases(path.relative_to(data_dir).parts[0] for path in grouped)
            for file, positions in grouped.items():
                source = source_type(file)
                if source in seen:
                    continue
                seen.add(source)
                sample = sorted(positions)[:3]
                with file.open(encoding="utf-8-sig") as stream:
                    if file.suffix == ".xml":
                        expected = re.findall(r"<Event\b.*?</Event>", stream.read(262144), re.S)
                    elif file.suffix == ".bash_history":
                        text = stream.read()
                        expected = re.split(r"(?m)^#(\d+)\s*?\n", text)
                        pending = expected[0].rstrip("\n")
                        expected = [(int(expected[i]), expected[i+1].rstrip("\n"))
                                    for i in range(1, len(expected), 2)]
                        if pending and expected:
                            ts, command = expected[0]
                            expected[0] = (ts, f"{pending}\n{command}")
                    else:
                        expected = [stream.readline() for _ in range(max(sample))]
                for linenumber, raw in enumerate(file_records(file, source), 1):
                    if linenumber not in sample:
                        continue
                    reference = expected[linenumber - 1]
                    if file.suffix == ".xml":
                        self.assertIn(raw["System.EventID"], reference)
                        self.assertIn(raw["System.TimeCreated"], reference)
                    else:
                        self.assertEqual(raw.rstrip() if isinstance(raw, str) else raw,
                                         reference.rstrip() if isinstance(reference, str) else reference)
                    row = parse(positions[linenumber], file.relative_to(data_dir), linenumber,
                                source, raw, alias, 1717000000)
                    self.assertEqual(row.log_id, positions[linenumber])
                    self.assertTrue(row.canonical_host)
                    if linenumber == max(sample):
                        break
        self.assertTrue({"ecar","sysmon","security","web","syslog","bash","zeek_conn",
                         "zeek_ssl","zeek_files","zeek_x509","zeek_dns","zeek_http",
                         "zeek_ocsp","zeek_pe","zeek_smtp","zeek_dhcp"} <= seen)

    def test_aliases_and_rfc3164_year_boundary(self):
        aliases = HostAliases(["node.lab.example", "name.domain1", "name.domain2"])
        self.assertEqual(aliases("NODE", "node.lab.example"), "node.lab.example")
        self.assertEqual(aliases("name", "other"), "name")
        row = parse("pr-a", Path("node.lab.example/syslog.log"), 1, "syslog",
                    "Dec 31 23:59:59 node sshd[12]: Accepted password for test from 10.1.1.1 port 34",
                    aliases, 1735689600)
        self.assertEqual((row.ts, row.canonical_host, row.action, row.user, row.src_port),
                         (1735689599, "node.lab.example", "login", "test", "34"))

    def test_bash_preamble_and_no_timestamps(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "user.bash_history"
            path.write_text("preamble\n#10\nfirst\nsecond\n#11\n", encoding="utf-8")
            self.assertEqual(list(file_records(path, "bash")), [(10, "preamble\nfirst\nsecond"), (11, "")])
            path.write_text("one\n\n two \n", encoding="utf-8")
            self.assertEqual(list(file_records(path, "bash")), [(None, "one"), (None, " two ")])


def row(log_id, source, **kwargs):
    return LogRecord(log_id, "source", 1, source, canonical_host="node.lab", **kwargs)


class EvidenceTests(TestCase):
    def test_certificate_and_endpoint_are_clustered_through_tracking_ids(self):
        flow = dict(src_ip="192.0.2.2", src_port="1234", dst_ip="198.51.100.2",
                    dst_port="443", protocol="tcp")
        records = [
            row("cert", "zeek_x509", ts=100, action="x509", file_uid="CERT"),
            row("tls", "zeek_ssl", ts=101, action="ssl", file_links=["CERT"], network_uid="CONN"),
            row("conn", "zeek_conn", ts=102, action="conn", network_uid="CONN", **flow),
            row("flow", "ecar", ts=103, action="flow", pid="10", image="/bin/test", **flow),
        ]
        alerts = [Alert(record, 10, (), ()) for record in records]
        self.assertEqual(len(cluster_alerts(alerts)), 1)
        self.assertEqual({alert.row.log_id for alert in cluster_alerts(alerts)[0]},
                         {"cert", "tls", "conn", "flow"})

        start = row("start", "ecar", ts=99, action="create", pid="10", image="/bin/test")
        def complete(messages, *_args, **_kwargs):
            return None

        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(record) for record in [*records, start]])
            agent = APTHunterAgent(engine, Gateway("", "", [], send=complete), BudgetPool().allocate(1))
            agent.gateway.complete = complete
            with patch.object(engine, "process_tree", wraps=engine.process_tree) as tree, \
                    patch.object(engine, "host_activity", wraps=engine.host_activity) as host:
                agent.investigate(alerts)
                self.assertEqual([call.args[0].log_id for call in tree.call_args_list], ["flow"])
                self.assertEqual([call.args[0].log_id for call in host.call_args_list], ["flow"])
                tree.reset_mock()
                recovered, sessions = agent._initial_context(alerts[:1])
                self.assertEqual([call.args[0].log_id for call in tree.call_args_list], ["start", "flow"])
                self.assertTrue({"start", "flow"} <= {record.log_id for record in recovered})
                self.assertEqual(sessions, [])

    def test_writable_root_recovers_preceding_logins_per_source(self):
        identity = {"user": "LAB\\Alex", "logon_id": "70", "session_id": "8"}
        root = row("root", "sysmon", ts=200, action="create", pid="10", image="/tmp/stage/front", **identity)
        module = row("module", "sysmon", ts=201, action="module", pid="10",
                     image=root.image, target="/tmp/stage/plugin.so")
        shell = row("shell", "sysmon", ts=202, action="create", pid="11", ppid="10",
                    image="/bin/sh", parent=root.image)
        ecar = row("ecar-login", "ecar", ts=90, action="login", user="alex", logon_id="70", session_id="8")
        security = row("security-login", "security", ts=90, action="login", user="alex", logon_id="70")
        wrong = row("wrong-session", "ecar", ts=100, action="login", user="alex", logon_id="70", session_id="9")
        other = row("wrong-user", "security", ts=100, action="login", user="different", logon_id="70")
        duplicate = row("duplicate", "ecar", ts=160, action="login", user="alex", logon_id="70")
        records = [root, module, shell, ecar, security, wrong, other]
        alert = Alert(root, 8, (), ("process from writable path",))
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(record) for record in records])
            signals = strong_signals(engine, [alert], lambda: None)
            self.assertEqual({a.row.log_id for a in signals if PRECEDING_LOGIN in a.reasons},
                             {"ecar-login", "security-login"})
            engine._insert([ROW_VALUES(duplicate)])
            signals = strong_signals(engine, [alert], lambda: None)
            login_ids = {a.row.log_id for a in signals if PRECEDING_LOGIN in a.reasons}
            self.assertEqual(login_ids, {"security-login"})
            prediction = build_prediction(engine, [EvidenceNode(list(login_ids), ["TA0002"], "high")],
                                          {}, {r.log_id for r in [*records, duplicate]},
                                          preceding_login_ids=login_ids)
            self.assertEqual(prediction["physical_id_set"], ["security-login"])

    def test_unique_termination_observes_source_pid_boundaries(self):
        start = row("start", "sysmon", ts=100, action="create", pid="10", image="C:\\Apps\\Agent.exe")
        stop = row("a-stop", "sysmon", ts=900, action="terminate", pid="10", image="c:/apps/agent.exe")
        reuse = row("z-reused", "sysmon", ts=901, action="create", pid="10", image="/bin/other")
        duplicate = row("b-stop", "sysmon", ts=900, action="terminate", pid="10", image=start.image)
        for records, expected in (
                ([], None), ([stop], stop), ([stop, reuse], stop),
                ([row("early", "sysmon", ts=101, action="create", pid="10", image=start.image), stop], None),
                ([row("other-image", "sysmon", ts=101, action="terminate", pid="10", image=reuse.image)], None),
                ([row("late", "sysmon", ts=86501, action="terminate", pid="10", image=start.image)], None),
                ([stop, duplicate, row("z-tied", "sysmon", ts=900, action="create", pid="10")], None)):
            with self.subTest(records=[r.log_id for r in records]), LogEngine(Path(".")) as engine:
                engine._insert([ROW_VALUES(record) for record in [start, *records]])
                self.assertEqual(unique_termination(engine, start), expected)

    def test_long_lived_confirmed_process_still_stops_at_pid_reuse(self):
        start = row("start", "ecar", ts=100, action="create", pid="42", image="/opt/worker")
        stop = row("stop", "ecar", ts=start.ts + 12 * 3600, action="terminate", pid="42", image=start.image)
        reuse = row("reuse", "ecar", ts=200, action="create", pid="42", image="/opt/other")
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(record) for record in [start, stop]])
            self.assertEqual(unique_termination(engine, start), stop)
            engine._insert([ROW_VALUES(reuse)])
            self.assertIsNone(unique_termination(engine, start))

    def test_confirmed_interpreter_can_stage_elsewhere_but_unrelated_writer_cannot(self):
        root = row("root", "ecar", ts=100, action="create", pid="10", image="/tmp/stage/front")
        module = row("module", "ecar", ts=101, action="module", pid="10",
                     image=root.image, target="/tmp/stage/plugin.so")
        child = row("child", "ecar", ts=102, action="create", pid="11", ppid="10",
                    image="/bin/bash", parent=root.image)
        write = row("write", "ecar", ts=103, action="file_write", pid="11",
                    image=child.image, target="/var/tmp/next/payload.sh")
        unrelated = row("unrelated", "ecar", ts=104, action="file_write", pid="99",
                        image=child.image, target="/var/tmp/next/maintenance.sh")
        reuse = row("reuse", "ecar", ts=102.5, action="create", pid="11", image=child.image)
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(record) for record in [root, module, child, write, unrelated]])
            alerts = [Alert(root, 8, (), ("process from writable path",))]
            signals = strong_signals(engine, alerts, lambda: None)
            self.assertIn("write", {signal.row.log_id for signal in signals})
            self.assertNotIn("unrelated", {signal.row.log_id for signal in signals})
            engine._insert([ROW_VALUES(reuse)])
            self.assertNotIn("write", {signal.row.log_id for signal in strong_signals(engine, alerts, lambda: None)})

    def test_prediction_adds_termination_of_confirmed_creation_mirror(self):
        start = row("start", "sysmon", ts=100, action="create", pid="10", image="/bin/agent")
        mirror = row("start-mirror", "ecar", ts=101, action="create", pid="10", image=start.image)
        stop = row("stop", "ecar", ts=900, action="terminate", pid="10", image=start.image)
        stop_mirror = row("stop-mirror", "security", ts=901, action="terminate", pid="10", image=start.image)
        module = row("ordinary-module", "ecar", ts=109, action="module", pid="10", image=start.image)
        records = [start, mirror, stop, stop_mirror, module]
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(record) for record in records])
            prediction = build_prediction(engine, [EvidenceNode(["start"], ["TA0002"], "high")],
                                          {}, {r.log_id for r in records})
        self.assertEqual(set(prediction["physical_id_set"]), {"start", "start-mirror", "stop", "stop-mirror"})
        self.assertEqual(prediction["ta_physical_ids"]["TA0002"][:2], ["start", "start-mirror"])

    def test_prediction_requires_node_local_tactic_evidence(self):
        records = [
            row("local", "ecar", ts=1, action="create", pid="1", image="/bin/worker", command="sync --local"),
            row("file", "ecar", ts=2, action="file_write", image="/bin/worker"),
            row("network", "ecar", ts=3, action="flow"),
            row("download", "ecar", ts=4, action="command", command="curl https://example.test"),
            row("web", "web", ts=5, action="http"),
            row("login", "security", ts=6, action="login", src_ip="8.8.4.4"),
            row("document", "sysmon", ts=7, action="create", image="/bin/bash", parent="winword.exe"),
        ]
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(record) for record in records])
            ids = {r.log_id for r in records}

            def tactics(*log_ids, trusted=frozenset()):
                result = build_prediction(engine, [EvidenceNode(list(log_ids), ["TA0002", "TA0001", "TA0011"],
                                                                 "high")], {}, ids, c2_signal_ids=trusted,
                                          confirmed_tactics={i: ["TA0001", "TA0011"] for i in log_ids})
                self.assertTrue(set(log_ids) <= set(result["physical_id_set"]))
                return set(result["ta_physical_ids"])

            self.assertEqual(tactics("local", "file"), {"TA0002"})
            self.assertEqual(tactics("network"), {"TA0002", "TA0011"})
            self.assertEqual(tactics("download"), {"TA0002", "TA0011"})
            self.assertEqual(tactics("local", trusted={"local"}), {"TA0011"})
            self.assertEqual(tactics("local", "download", trusted={"local"}), {"TA0002", "TA0011"})
            for log_id in ("web", "login", "document"):
                self.assertIn("TA0001", tactics(log_id))

    def test_writable_chain_crosses_four_edges_and_stops_after_pid_reuse(self):
        root = row("root", "ecar", ts=100, action="create", pid="10", image="/tmp/stage/front")
        module = row("module", "ecar", ts=101, action="module", pid="10",
                     image=root.image, target="/tmp/stage/plugin.so")
        script = "/tmp/stage/work.sh"
        shell = row("shell", "ecar", ts=102, action="create", pid="11", ppid="10",
                    image="/bin/sh", parent=root.image)
        write = row("write", "ecar", ts=103, action="file_write", pid="11", image=shell.image, target=script)
        child = row("child", "ecar", ts=104, action="create", pid="12", ppid="11",
                    image="/bin/sh", parent=shell.image)
        runner = row("runner", "ecar", ts=105, action="create", pid="13", ppid="12",
                     image="/bin/sh", parent=child.image)
        execution = row("execution", "ecar", ts=106, action="create", pid="14", ppid="13",
                        image="/bin/sh", parent=runner.image, command=f"/bin/sh {script}")
        stop = row("stop", "ecar", ts=107, action="terminate", pid="14", image=execution.image)
        reused = row("reused", "ecar", ts=108, action="create", pid="13", image=runner.image)
        unrelated = row("unrelated", "ecar", ts=109, action="file_write", pid="13",
                        image=runner.image, target="/tmp/stage/unrelated.sh")
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(record) for record in
                            [root, module, shell, write, child, runner, execution, stop, reused, unrelated]])
            alerts = strong_signals(engine, [Alert(root, 8, (), ("process from writable path",))], lambda: None)
            self.assertEqual({alert.row.log_id for alert in alerts},
                             {"root", "module", "shell", "write", "execution", "stop"})

    def test_protected_write_links_unique_loader_and_rejects_competing_writer(self):
        target = "C:/Windows/example/patched.exe"
        cmd = "C:/Windows/System32/cmd.exe"
        start = row("writer", "ecar", ts=100, action="create", pid="5", image=cmd)
        write = row("write", "ecar", ts=101, action="file_write", pid="5", image=cmd, target=target)
        loader = row("loader", "ecar", ts=104, action="create", pid="6", image="C:/Windows/service.exe")
        load = row("load", "ecar", ts=108, action="module", pid="6", image=loader.image, target=target)
        child = row("execute", "ecar", ts=109, action="create", pid="7", ppid="6",
                    image=target, parent=loader.image)
        competing = row("other-write", "ecar", ts=106, action="file_write", pid="8",
                        image="C:/Windows/update.exe", target=target)
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(record) for record in [start, write, loader, load, child]])
            self.assertEqual({alert.row.log_id for alert in strong_signals(engine, [], lambda: None)},
                             {"writer", "write", "loader", "load", "execute"})
            engine._insert([ROW_VALUES(competing)])
            self.assertEqual(strong_signals(engine, [], lambda: None), [])

    def test_process_mirrors_and_ambiguity(self):
        a = row("pr-a", "ecar", ts=100, action="create", pid="16", image="C:\\data\\agent.exe")
        b = row("pr-b", "sysmon", ts=103, action="create", pid="16", image="c:/data/agent.exe")
        c = row("pr-c", "sysmon", ts=101, action="create", pid="16", image="c:/data/agent.exe")
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(a), ROW_VALUES(b)])
            self.assertEqual([item.log_id for item in expand(engine, a)], ["pr-b"])
            engine._insert([ROW_VALUES(c)])
            self.assertEqual(expand(engine, a), [])
        b.ts = 106
        self.assertFalse(same_action(a, b))

    def test_login_requires_matching_account_and_identity(self):
        first = row("pr-a", "ecar", ts=100, action="login", user="LAB\\Alex", src_ip="10.1.1.1")
        second = row("pr-b", "syslog", ts=104, action="login", user="alex", src_ip="10.1.1.1")
        self.assertTrue(same_action(first, second))
        second.src_ip = ""
        self.assertFalse(same_action(first, second))

    def test_network_mirrors_exact_tuple_and_uid(self):
        flow = dict(src_ip="10.1.1.1", dst_ip="10.2.1.1", src_port="40101", dst_port="443", protocol="tcp")
        a = row("pr-a", "ecar", ts=100, action="flow", **flow)
        b = row("pr-b", "zeek_conn", ts=101, action="conn", network_uid="CID", **flow)
        c = row("pr-c", "zeek_files", ts=102, action="files", network_links=["CID"])
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(item) for item in (a, b, c)])
            self.assertEqual({item.log_id for item in expand(engine, a)}, {"pr-b", "pr-c"})
        b.src_port = "40102"
        self.assertFalse(same_action(a, b))

    def test_confirmed_certificate_bypasses_generic_alert_cap(self):
        flow = dict(src_ip="10.1.1.1", dst_ip="8.8.4.4", src_port="40101", dst_port="443", protocol="tcp")
        cert = row("pr-a", "zeek_x509", ts=100, action="x509", file_uid="CERT",
                   target="CN=8.8.4.4", detail="CN=8.8.4.4")
        tls = row("pr-b", "zeek_ssl", ts=101, action="ssl", network_uid="CID", file_links=["CERT"], **flow)
        conn = row("pr-c", "zeek_conn", ts=101, action="conn", network_uid="CID", **flow)
        endpoint = row("pr-d", "ecar", ts=102, action="flow", **flow)
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(item) for item in (cert, tls, conn, endpoint)])
            signals = strong_signals(engine, [], lambda: None)
        self.assertEqual({alert.row.log_id for alert in signals}, {"pr-a","pr-b","pr-c","pr-d"})
        self.assertTrue(all(alert.tactics == ("TA0011",) for alert in signals))

    def test_top_three_multi_tactic_and_strict_validation(self):
        rows = [row(f"pr-{i}", "ecar", ts=100, action="create") for i in range(4)]
        ids = {item.log_id for item in rows}
        scores = {item.log_id: index for index, item in enumerate(rows)}
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(item) for item in rows])
            result = build_prediction(engine, [EvidenceNode(
                ["pr-0","pr-1","pr-2","pr-3","pr-3","pr-fake"], ["TA0112","TA0002"], "high")], scores, ids)
        self.assertEqual(result["ta_physical_ids"]["TA0112"], ["pr-3","pr-2","pr-1"])
        for invalid in (
            {**result, "extra": []}, {"ta_physical_ids":{"TA0002":["pr-0","pr-0"]},"physical_id_set":["pr-0"]},
            {"ta_physical_ids":{"TA0112":["pr-1"]},"physical_id_set":["pr-0"]},
            {"ta_physical_ids":{"TA0002":"pr-0"},"physical_id_set":["pr-0"]},
        ):
            with self.assertRaises(ValueError):
                validate_prediction(invalid, ids)
        validate_prediction(empty_prediction(), set())
        content = json.dumps({"nodes":[{"verdict":"malicious","confidence":"high",
                                       "tactic_ids":["TA0112","invalid"],"supporting_log_ids":["pr-0","pr-fake"]}]})
        self.assertEqual(read_nodes(content, ids), [])


class BudgetTests(TestCase):
    def test_model_priority_and_effort(self):
        names = ["deepseek-v4-pro","glm-5.3","glm-5.3-flash","hy4-flash","deepseek-v4.1-flash","hy4"]
        models = parse_models(json.dumps(names))
        fast = [("deepseek-v4.1-flash", "low"), ("glm-5.3-flash", "low"), ("hy4-flash", "low"),
                ("hy4", "low"), ("glm-5.3", "low")]
        strong = [("glm-5.3", "low"), ("hy4", "low"), ("deepseek-v4.1-flash", "low"),
                  ("glm-5.3-flash", "low"), ("hy4-flash", "low")]
        gateway = Gateway("http://localhost", "test", models)
        self.assertEqual([(model.name, model.effort) for model in gateway.routes["fast"]], fast)
        self.assertEqual([(model.name, model.effort) for model in gateway.routes["strong"]], strong)
        self.assertEqual([(model.input_rate, model.output_rate) for model in models],
                         [(2, 8), (.8, 2.8), (.5, 2), (6, 18), (8, 28)])
        self.assertEqual(parse_models("glm-5.3")[0].effort, "low")
        for route in gateway.routes.values():
            self.assertTrue(all(model.effort in model.supported_efforts for model in route))
            self.assertTrue(all(model.effort != "none" for model in route if model.name.startswith("glm-")))
        self.assertNotIn("none", models[1].supported_efforts)
        self.assertEqual(models[0].supported_efforts, ALL_EFFORTS)

    def test_contest_budget_defaults_and_ceiling(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertAlmostEqual(contest_budget(3), 2.70)
            self.assertAlmostEqual(contest_budget(21), 18.90)
        with patch.dict(os.environ, {"AGENT_BUDGET_CNY": "999"}):
            self.assertEqual(contest_budget(21), 20)

    def test_dynamic_pool_and_exhaustion(self):
        now = [0.]
        pool = BudgetPool(clock=lambda: now[0])
        first = pool.allocate(21)
        self.assertAlmostEqual(first.cap, 1.5 * 3/21)
        self.assertAlmostEqual(first.deadline, 3300/21)
        self.assertAlmostEqual(pool.allocate(21, concurrency=2).deadline, 2 * 3300/21)
        pool.spent = 2.5
        now[0] = 3200
        second = pool.allocate(10)
        self.assertAlmostEqual(second.cap, .075)
        self.assertAlmostEqual(second.remaining_time(), 10)
        self.assertFalse(second.admits(.076))
        self.assertEqual(pool.allocate(1, concurrency=4).deadline, pool.deadline)
        now[0] = 3300
        self.assertFalse(second.admits(0))

    def test_429_502_retry_switch_and_usage(self):
        requests, waits = [], []
        statuses = iter((429, 429, 502, 429, 200))
        def sender(body, timeout):
            requests.append(body)
            status = next(statuses)
            if status != 200:
                request = httpx.Request("POST", "https://example.test")
                raise httpx.HTTPStatusError("gateway failure", request=request,
                                             response=httpx.Response(status, request=request,
                                                 headers={"Retry-After": "7"} if len(requests) == 2 else {}))
            return {"usage":{"prompt_tokens":100,"completion_tokens":60},
                    "choices":[{"message":{"content":"{}"}}]}
        gateway = Gateway("https://example.test/v1", "test", parse_models('["glm-5.3-flash","hy4-flash"]'),
                          send=sender, sleep=waits.append, jitter=lambda low, high: 1)
        budget = BudgetPool().allocate(21)
        self.assertEqual(gateway.complete([], [], budget)[0], 1)
        self.assertEqual(waits, [2, 7, 10])
        self.assertEqual([request["model"] for request in requests], ["glm-5.3-flash"] * 4 + ["hy4-flash"])
        self.assertTrue(all("thinking" not in request and request["reasoning_effort"] == "low" for request in requests))
        self.assertEqual((budget.counters.calls, budget.counters.failed_requests, budget.counters.prompt,
                          budget.counters.completion), (5, 4, 100, 60))
        self.assertGreater(budget.counters.estimated_prompt, 0)
        self.assertIsNone(gateway.complete([], [], BudgetPool(cap=0).allocate(1)))

    def test_larger_verifier_budget_applies_to_both_attempts_only(self):
        limits = []
        def send(body, timeout):
            limits.append(body["max_tokens"])
            return {"choices":[{"message":{"content":"{}"}}],
                    "usage":{"prompt_tokens":20,"completion_tokens":2}}
        with patch.dict(os.environ, {"AGENT_VERIFIER_OUTPUT_TOKENS":"14000"}):
            gateway = Gateway("http://localhost", "test", parse_models("hy4-flash"), send=send)
        budget = BudgetPool().allocate(1)
        for stage in ("triage","explorer","verifier","verifier","audit"):
            gateway.complete([], [], budget, stage=stage, single_attempt=True,
                             tier="fast" if stage=="explorer" else "strong")
        self.assertEqual(limits, [8192, 8192, 14000, 14000, 14000])

    def test_verifier_length_retries_with_lower_effort_and_full_output_limit(self):
        for model, effort in (("deepseek-v4.1-flash", "none"), ("glm-5.3", "low")):
            with self.subTest(model=model):
                requests = []

                def send(body, timeout):
                    requests.append((body["max_tokens"], body["reasoning_effort"], timeout))
                    reason = "length" if len(requests) == 1 else "stop"
                    return {"choices": [{"finish_reason": reason, "message": {"content": "{}"}}]}

                gateway = Gateway("https://example.test", "test", parse_models(model),
                                  send=send, sleep=lambda _: None)
                budget = BudgetPool().allocate(1)
                self.assertEqual(gateway.complete([], [], budget, tier="strong", stage="verifier"),
                                 (0, {"content": "{}"}))
                self.assertEqual(requests, [(8192, "low", 90), (12288, effort, 90)])
                self.assertEqual(budget.stages["verifier"].truncated, 1)
                self.assertEqual(budget.counters.failed_requests, 1)

    def test_truncated_verifier_retry_gets_its_own_window_within_scene_deadline(self):
        now = [0]
        calls = []
        budget = BudgetPool(seconds=205, clock=lambda: now[0]).allocate(1)
        budget.request_deadline = 90
        full = [{"role": "user", "content": "full packet"}]
        reduced = [{"role": "user", "content": "short packet"}]

        def send(body, seconds):
            calls.append((body['max_tokens'], seconds, body['messages']))
            if len(calls) == 1:
                now[0] += 85
                return {'choices': [{'finish_reason': 'length'}],
                        'usage': {'prompt_tokens': 200, 'completion_tokens': 8192}}
            return {'choices': [{'message': {'content': '{}'}}],
                    'usage': {'prompt_tokens': 200, 'completion_tokens': 200}}

        gateway = Gateway('https://example.test', 'test', parse_models('glm-5.3'), send=send, sleep=lambda _: None)
        self.assertEqual(gateway.complete(full, [], budget, tier='strong', stage='verifier',
                                          truncation_retry_seconds=120, truncation_retry_messages=reduced),
                         (0, {'content': '{}'}))
        self.assertEqual(calls, [(8192, 90, full), (12288, 112, reduced)])

    def test_gateway_reserves_in_flight_cost_across_scenes(self):
        entered, release = Event(), Event()

        def send(_body, _timeout):
            entered.set()
            self.assertTrue(release.wait(5))
            return {"usage": {"prompt_tokens": 100, "completion_tokens": 100},
                    "choices": [{"message": {"content": "{}"}}]}

        gateway = Gateway("https://example.test", "test", parse_models("deepseek-v4.1-flash"), send=send)
        reserve = gateway.reserve_cost(gateway.models[0], [], tier="fast", output_tokens=8192, json_mode=False)
        pool = BudgetPool(cap=reserve * 1.5)
        first, second = pool.allocate(1), pool.allocate(1)
        with ThreadPoolExecutor(max_workers=1) as worker:
            pending = worker.submit(gateway.complete, [], [], first)
            try:
                self.assertTrue(entered.wait(5))
                self.assertIsNone(gateway.complete([], [], second))
            finally:
                release.set()
            self.assertIsNotNone(pending.result())
        self.assertIsNotNone(gateway.complete([], [], second))
        self.assertAlmostEqual(pool.spent, .002)
        self.assertAlmostEqual(pool.in_flight, 0)

    def test_resource_copy_drops_persistence_only_without_persistence_evidence(self):
        resource = row("resource", "ecar", action="file_write", target=r"C:\data\locale\values.pri")
        operation = row("operation", "ecar", action="create",
                        command=r'transfer "C:\temporary\values.pri" "C:\data\locale\values.pri"')
        termination = row("stop", "ecar", action="terminate")
        node = EvidenceNode(["resource"], ["TA0002", "TA0003", "TA0005"], "high")
        self.assertEqual(supported_tactics(node, [resource, operation, termination], set()), {"TA0002", "TA0005"})
        self.assertEqual(supported_tactics(node, [operation], set()), {"TA0002", "TA0005"})
        for target in (r"C:\programs\Startup\values.mui", "/etc/systemd/system/values.json",
                       "/home/user/.ssh/values.ini"):
            self.assertIn("TA0003", supported_tactics(node, [replace(resource, target=target)], set()))
        self.assertIn("TA0003", supported_tactics(node, [
            resource, row("service", "security", action="service"),
        ], set()))
        self.assertIn("TA0003", supported_tactics(node, [
            replace(operation, command=operation.command + " and register scheduled-task"),
        ], set()))
        startup = replace(operation, image="/opt/service", command="/opt/service")
        self.assertNotIn("TA0003", supported_tactics(node, [startup, termination], set()))

    def test_cross_host_observations_require_endpoint_and_session_links(self):
        flow = row("flow", "ecar", ts=100, action="flow", src_ip="10.0.0.1", dst_ip="10.0.0.2")
        entry = replace(row("entry", "security", ts=104, action="login", src_ip="10.0.0.1",
                            dst_ip="10.0.0.2", user="LAB\\user", logon_id="42"), canonical_host="remote")
        child = replace(entry, log_id="child", action="create", ts=105, src_ip="", dst_ip="")
        unrelated = replace(child, log_id="unrelated", logon_id="43")
        isolated = replace(entry, log_id="isolated", canonical_host="other", src_ip="10.0.0.3")
        seen = {r.log_id: r for r in (flow, entry, child, unrelated, isolated)}
        self.assertEqual(incident_record_ids([flow], seen), {"flow", "entry", "child"})
        self.assertEqual(incident_record_ids([], seen), set(seen))

    def test_function_call_then_confirm_known_id(self):
        anchor = row("pr-a", "ecar", ts=100, action="create", pid="10")
        responses = iter((
            {"tool_calls":[{"id":"test-1","type":"function",
                            "function":{"name":"inspect_logs","arguments":'{"ids":["pr-a"],"include_raw":false}'}}]},
            {"content":json.dumps({"nodes":[{"confidence":"high", "rationale":"Observed launch",
                        "tactic_ids":["TA0002"],"supporting_log_ids":["pr-a"]}]})},
        ))
        def sender(body, timeout):
            if body["messages"][-1]["role"] == "tool":
                self.assertIn("pr-a", body["messages"][-1]["content"])
            return {"choices":[{"message":next(responses)}]}
        gateway = Gateway("https://example.test", "test", parse_models("hy4-flash"), send=sender)
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(anchor)])
            agent = APTHunterAgent(engine, gateway, BudgetPool().allocate(21))
            candidates, seen = agent.investigate([Alert(anchor, 8, ("TA0002",), ("test signal",))])
            self.assertEqual([item.node for item in candidates], [EvidenceNode(["pr-a"], ["TA0002"], "high")])
            self.assertEqual(set(seen), {"pr-a"})

    def test_local_http_gateway_and_runner_end_to_end(self):
        expected = "pr-one"
        requests = []

        def node(log_id, confidence="high", **extra):
            return {"confidence": confidence, "tactic_ids": ["TA0002"], "supporting_log_ids": [log_id],
                    "rationale": "Process linked to the investigated launch", **extra}

        class Stub(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                requests.append((self.path, payload))
                turn = len(requests)
                if turn == 1:
                    message = {"content": json.dumps({"leads": [
                        {"lead_id": "launch", "anchor_ids": [expected], "focus": "Trace the launch chain"}
                    ]})}
                elif turn == 2:
                    mode = "process_tree"
                    message = {"tool_calls":[{"id":mode,"type":"function","function":{
                        "name":"inspect_logs", "arguments":json.dumps({
                            "anchor":expected, "mode":mode, "window_seconds":120})}}]}
                elif turn == 3:
                    message = {"content": json.dumps({"nodes": [node(expected), node("pr-child", "medium"),
                                                                 node("pr-other"), node("pr-later", "medium")]})}
                elif "You are Skeptic" in payload["messages"][0]["content"]:
                    message = {"content": '{"challenges":[]}'}
                elif "You are Verifier" in payload["messages"][0]["content"]:
                    packet = json.loads(payload["messages"][1]["content"])
                    chosen = [item["cid"] for item in packet["candidate_nodes"]
                              if packet["records"][item["supporting_log_ids"][0]].get("image")
                              != "/opt/example-tool"]
                    message = {"content": json.dumps({"keep": chosen, "drop_ids": {}, "add": []})}
                else:
                    message = {"content": "{}"}
                response = json.dumps({"choices":[{"message":message}],
                                       "usage":{"prompt_tokens":300,"completion_tokens":50}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(response)))
                self.end_headers()
                self.wfile.write(response)

        with tempfile.TemporaryDirectory() as temp, ThreadingHTTPServer(("127.0.0.1", 0), Stub) as server:
            root = Path(temp)
            directory = root / "data" / "sample"
            path = directory / "data" / "endpoint" / "ecar.json"
            path.parent.mkdir(parents=True)
            records = [(expected, 0, 10, 0, "/tmp/example-binary"),
                       ("pr-child", 2, 11, 10, "/bin/bash"),
                       ("pr-other", 4, 12, 0, "/opt/example-tool"),
                       ("pr-later", 6, 13, 11, "/opt/example-worker")]
            path.write_text("".join(json.dumps({"hostname":"endpoint",
                            "timestamp_ms":1700000000000 + offset * 1000,
                            "object":"PROCESS","action":"CREATE","pid":pid, "ppid":ppid,
                            "properties":{"image_path":image}}) + "\n"
                            for _, offset, pid, ppid, image in records), encoding="utf-8")
            mirror = path.parent / "sysmon.xml"
            mirror.write_text(
                '<Event><System><EventID>1</EventID><TimeCreated SystemTime="2023-11-14T22:13:22Z"/>'
                '<Computer>endpoint</Computer></System><EventData><Data Name="ProcessId">11</Data>'
                '<Data Name="Image">/bin/bash</Data></EventData></Event>', encoding="utf-8")
            index = {record[0]:{"filepath":"data/endpoint/ecar.json","linenumber":line}
                     for line, record in enumerate(records, 1)}
            index["pr-mirror"] = {"filepath":"data/endpoint/sysmon.xml","linenumber":1}
            security = path.parent / "security.xml"
            security.write_text('<Event><System><EventID>1102</EventID>'
                                '<TimeCreated SystemTime="2023-11-14T22:13:30Z"/>'
                                '<Computer>endpoint</Computer></System></Event>', encoding="utf-8")
            index["pr-clear"] = {"filepath": "data/endpoint/security.xml", "linenumber": 1}
            (directory / "Label_Index.json").write_text(json.dumps(index), encoding="utf-8")
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                def confirmed(_engine, alerts, _check):
                    return [alert for alert in alerts if alert.row.log_id == "pr-clear"]

                with patch("submission_agent.runner.strong_signals", side_effect=confirmed), \
                     patch.dict(os.environ, {"DATA_PATH":str(root / "data"), "ANSWER_PATH":str(root / "answer"),
                                             "OPENAI_BASE_URL":f"http://127.0.0.1:{server.server_port}/v1",
                                             "OPENAI_API_KEY":"test-only", "OPENAI_MODEL":'["deepseek-v4.1-flash","glm-5.3"]',
                                             "AGENT_TIME_SECONDS":"120", "AGENT_BUDGET_CNY":"3", "AGENT_VERIFIER_VOTES":"2",
                                             "AGENT_VERIFIER_OUTPUT_TOKENS":"8192"}):
                    stderr = StringIO()
                    with redirect_stderr(stderr):
                        self.assertEqual(main(), 0)
            finally:
                server.shutdown()
                thread.join()
            result = json.loads((root / "answer/sample/predict.json").read_text(encoding="utf-8"))
        validate_prediction(result, set(index))
        # Successful verification adds findings while independently confirmed evidence survives.
        self.assertEqual(set(result["physical_id_set"]), set(index) - {"pr-other"})
        self.assertEqual(set(result["ta_physical_ids"]), {"TA0002", "TA0005"})
        self.assertEqual(result["ta_physical_ids"]["TA0005"], ["pr-clear"])
        self.assertEqual(len(result["ta_physical_ids"]["TA0002"]), 3)
        decisions = [body for _, body in requests if "You are Verifier" in body["messages"][0]["content"]]
        tactics = [body for _, body in requests if "Label the observed behavior" in body["messages"][0]["content"]]
        self.assertNotIn("tools", requests[0][1])
        first = json.loads(requests[1][1]["messages"][1]["content"])
        self.assertTrue({"pr-child", "pr-other", "pr-later"} <= {record["log_id"] for record in first["context"]})
        self.assertEqual({tool["function"]["name"] for tool in requests[1][1]["tools"]},
                         {"inspect_logs", "search_logs", "trace_lateral", "expand_subgraph", "query_sql"})
        self.assertTrue(any(message["role"] == "tool" and "pr-child" in message["content"]
                            for message in requests[2][1]["messages"]))
        self.assertIn("tools", requests[2][1])
        packet = json.loads(decisions[0]["messages"][1]["content"])
        self.assertEqual({node["confidence"] for node in packet["candidate_nodes"]}, {"high", "medium"})
        self.assertEqual(len(packet['confirmed_anchors']), 1)
        self.assertNotIn('pr-', render(packet))
        self.assertEqual(len(packet["records"]), len(index) - 1)
        self.assertNotIn("tools", decisions[0])
        self.assertEqual(decisions[0]["response_format"], {"type": "json_object"})
        self.assertEqual([body["model"] for body in decisions], ["glm-5.3", "deepseek-v4.1-flash"])
        self.assertIn(f"calls={len(requests)} failed_calls=0", stderr.getvalue())
        for route, body in requests:
            self.assertEqual(route, "/v1/chat/completions")
            self.assertEqual(body["reasoning_effort"], "low")
            self.assertNotIn("thinking", body)
        self.assertEqual([body["max_tokens"] for body in decisions + tactics], [12288, 12288, 8192])

    def test_runner_processes_scenarios_concurrently_before_marking_done(self):
        gate = Barrier(2, timeout=5)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            data, answers = root / "data", root / "answers"
            for name in ("first", "second"):
                (data / name).mkdir(parents=True)
                (data / name / "Label_Index.json").write_text("[]", encoding="utf-8")

            def analyze(_index, _data, _gateway, _budget, _checkpoint):
                gate.wait()
                self.assertFalse((answers / "done.txt").exists())
                return empty_prediction(), 0

            with patch.dict(os.environ, {"DATA_PATH": str(data), "ANSWER_PATH": str(answers)}, clear=True), \
                    patch("submission_agent.runner.analyze", side_effect=analyze), redirect_stderr(StringIO()):
                self.assertEqual(main(), 0)
            self.assertTrue((answers / "done.txt").exists())
            self.assertEqual(len(list(answers.glob("*/predict.json"))), 2)

    def test_runner_writes_only_contract_files_when_scenario_fails(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            data = root / "data"
            for name in ("bad", "quiet"):
                folder = data / name
                (folder / "data").mkdir(parents=True)
                (folder / "Label_Index.json").write_text("[]" if name == "bad" else "{}", encoding="utf-8")
            answer = root / "answer"
            with patch.dict(os.environ, {"DATA_PATH":str(data),"ANSWER_PATH":str(answer),
                                         "OPENAI_MODEL":"[]","AGENT_TIME_SECONDS":"60"}):
                self.assertEqual(main(), 1)
            self.assertEqual({item.relative_to(answer).as_posix() for item in answer.rglob("*") if item.is_file()},
                             {"bad/predict.json","quiet/predict.json","done.txt"})
            self.assertEqual((answer / "done.txt").read_bytes(), b"")
            for name in ("bad", "quiet"):
                self.assertEqual(json.loads((answer / name / "predict.json").read_text()), empty_prediction())

    def test_runner_retains_checkpoint_after_failure_and_caps_contest_budget(self):
        from submission_agent import runner as runner_mod
        fallback = {"ta_physical_ids": {"TA0002": ["pr-real"]}, "physical_id_set": ["pr-real"]}

        def fail_late(index, data_dir, gateway, budget, checkpoint):
            self.assertEqual(budget.pool.cap, 20.0)
            checkpoint(fallback)
            self.assertEqual(json.loads((answer / 'sample' / 'predict.json').read_text()), fallback)
            self.assertFalse((answer / 'done.txt').exists())
            raise TimeoutError('Model investigation exceeded the deadline')

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            scenario = root / 'data' / 'sample'
            scenario.mkdir(parents=True)
            (scenario / 'Label_Index.json').write_text('{}', encoding='utf-8')
            answer = root / 'answer'
            with patch.dict(os.environ, {'DATA_PATH': str(root / 'data'), 'ANSWER_PATH': str(answer),
                                         'OPENAI_MODEL': '[]', 'AGENT_BUDGET_CNY': '999'}), \
                    patch.object(runner_mod, 'analyze', side_effect=fail_late):
                self.assertEqual(main(), 1)
            self.assertEqual(json.loads((answer / 'sample' / 'predict.json').read_text()), fallback)
            self.assertTrue((answer / 'done.txt').is_file())

    def test_model_exception_preserves_rules_and_publishes_before_investigation(self):
        from submission_agent import runner as runner_mod
        anchor = row('pr-real', 'ecar', ts=100, action='create', pid='11')
        fallback = {'ta_physical_ids': {'TA0002': ['pr-real']}, 'physical_id_set': ['pr-real']}
        checkpoints = []
        events = []

        def investigate(alerts, strong, *, retained, preceding_login_ids):
            events.append(("investigate", list(checkpoints)))
            raise ValueError('Malformed upstream response')

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'data').mkdir()
            index = root / 'Label_Index.json'
            index.write_text(json.dumps({'pr-real': {'filepath': 'data/a/ecar.json', 'linenumber': 1}}))
            alert = Alert(anchor, 11, ('TA0002',), ('confirmed',))
            with patch.object(runner_mod, 'LogEngine'), \
                    patch.object(runner_mod, 'detect', return_value=[alert]), \
                    patch.object(runner_mod, 'strong_signals', return_value=[alert]), \
                    patch.object(runner_mod, 'build_prediction', return_value=fallback), \
                    patch.object(runner_mod, 'APTHunterAgent') as agent:
                agent.return_value.excluded_ids = set()
                agent.return_value.run.side_effect = investigate
                result, count = runner_mod.analyze(index, root / 'data',
                    Gateway('https://example.test', 'k', parse_models('hy4-flash')),
                    BudgetPool().allocate(1), checkpoints.append)
            agent.return_value.run.assert_called_once()
            self.assertEqual(events, [("investigate", [fallback])])
            self.assertEqual(checkpoints, [fallback])
            self.assertEqual((result, count), (fallback, 1))

    def test_done_requires_readable_predictions_from_this_run(self):
        from submission_agent import runner
        for failure in ("unwritable", "stale", "truncated"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                scene = root / "data" / "scene"
                scene.mkdir(parents=True)
                (scene / "Label_Index.json").write_text("{}")
                answers = root / "answers"
                target = answers / "scene" / "predict.json"
                target.parent.mkdir(parents=True)
                (answers / "done.txt").touch()
                if failure == "stale":
                    target.write_text(json.dumps(empty_prediction()))

                def fail_write(path, _prediction):
                    if failure == "truncated":
                        path.write_text("{")
                        return
                    raise OSError("write failed")

                with (patch.dict(os.environ, {"DATA_PATH": str(scene.parent), "ANSWER_PATH": str(answers),
                                              "OPENAI_MODEL": "[]"}),
                      patch.object(runner, "write_prediction", side_effect=fail_write)):
                    self.assertEqual(main(), 1)
                self.assertFalse((answers / "done.txt").exists())

    def test_rule_checkpoint_precedes_graph_and_offline_skips_it(self):
        from submission_agent import runner
        anchor = row("pr-real", "ecar", action="create", ts=1)
        alert = Alert(anchor, 11, ("TA0002",), ())
        expected = {"physical_id_set": ["pr-real"], "ta_physical_ids": {"TA0002": ["pr-real"]}}
        for online in (False, True):
            checkpoints = []
            at_graph = []

            def fail_graph(*_):
                at_graph.append(list(checkpoints))
                raise TimeoutError("test graph deadline")

            with (patch.object(runner, "grouped_index", return_value={"file": {1: "pr-real"}}),
                  patch.object(runner, "LogEngine"),
                  patch.object(runner, "detect", return_value=[alert]),
                  patch.object(runner, "strong_signals", return_value=[alert]),
                  patch.object(runner, "build_prediction", return_value=expected),
                  patch.object(runner, "ProvenanceGraph", side_effect=fail_graph) as graph):
                gateway = Gateway("http://localhost", "test", parse_models("hy4") if online else [])
                result, count = runner.analyze(None, None, gateway, BudgetPool().allocate(1), checkpoints.append)
            self.assertEqual((result, count), (expected, 1))
            self.assertEqual(checkpoints, [expected])
            self.assertEqual(graph.call_count, int(online))
            self.assertEqual(at_graph, [[expected]] if online else [])

    def test_empty_tools_omitted_and_json_mode_fallback(self):
        requests = []
        calls = [0]

        def sender(body, timeout):
            requests.append(dict(body))
            calls[0] += 1
            if calls[0] == 1:
                req = httpx.Request("POST", "https://example.test")
                raise httpx.HTTPStatusError("no json_object", request=req, response=httpx.Response(400, request=req))
            return {"usage": {"prompt_tokens": 50, "completion_tokens": 20},
                    "choices": [{"message": {"content": '{"nodes":[]}'}}]}

        gateway = Gateway("https://example.test/v1", "test", parse_models("hy4-flash"), send=sender)
        budget = BudgetPool().allocate(1)
        result = gateway.complete([{"role": "user", "content": "hi"}], [], budget, json_mode=True)
        self.assertIsNotNone(result)
        self.assertEqual(len(requests), 2)
        self.assertNotIn("tools", requests[0])
        self.assertEqual(requests[0]["response_format"], {"type": "json_object"})
        self.assertNotIn("response_format", requests[1])
        self.assertNotIn("tools", requests[1])

    def test_parallel_tool_calls_and_prose_wrapped_json(self):
        anchor = row("pr-a", "ecar", ts=100, action="create", pid="10")
        many_calls = [
            {"id": f"c-{i}", "type": "function",
             "function": {"name": "inspect_logs", "arguments": json.dumps({"ids": ["pr-a"]})}}
            for i in range(5)
        ]
        responses = iter((
            {"tool_calls": many_calls},
            {"content": 'Analysis complete.\n```json\n{"nodes":[{"confidence":"high","rationale":"Observed launch","tactic_ids":["TA0002"],"supporting_log_ids":["pr-a"]}]}\n```\nDone.'},
        ))

        def sender(body, timeout):
            if len(body["messages"]) > 2:
                tool_msgs = [m for m in body["messages"] if m["role"] == "tool"]
                self.assertEqual(len(tool_msgs), 5)
                self.assertIn("Too many parallel calls", tool_msgs[4]["content"])
            return {"choices": [{"message": next(responses)}]}

        gateway = Gateway("https://example.test", "test", parse_models("hy4-flash"), send=sender)
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(anchor)])
            agent = APTHunterAgent(engine, gateway, BudgetPool().allocate(21))
            candidates, _ = agent.investigate([Alert(anchor, 8, ("TA0002",), ("test",))])
            self.assertEqual([item.node for item in candidates], [EvidenceNode(["pr-a"], ["TA0002"], "high")])
        self.assertEqual(
            read_nodes('Here is the result: {"nodes":[{"verdict":"malicious","confidence":"high","tactic_ids":["TA0005"],"supporting_log_ids":["pr-a"]}]} thanks', {"pr-a"}),
            [EvidenceNode(["pr-a"], ["TA0005"], "high")],
        )
        self.assertEqual(
            read_nodes('{"nodes":[{"verdict":"malicious","confidence":"medium","tactic_ids":["TA0005"],"supporting_log_ids":["pr-a"]}]}', {"pr-a"}),
            [],
        )

    def test_session_timeline_and_process_tree(self):
        login = row("pr-1", "ecar", ts=1000, action="login", session_id="S1", pid="100")
        later = row("pr-2", "ecar", ts=3700, action="command", session_id="S1", pid="200", ppid="100",
                    object_id="OBJ-2", actor_id="OBJ-1")
        child = row("pr-3", "ecar", ts=3710, action="create", session_id="S1", pid="300", ppid="200",
                    object_id="OBJ-3", actor_id="OBJ-2")
        grandchild = row("pr-4", "ecar", ts=3720, action="file_write", session_id="S1", pid="300",
                         object_id="OBJ-4", actor_id="OBJ-3")
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(x) for x in (login, later, child, grandchild)])
            timeline_ids = [r.log_id for r in engine.session_timeline(login, window=7200, limit=20)]
            self.assertEqual(timeline_ids, ["pr-2", "pr-3", "pr-4"])
            tree_ids = [r.log_id for r in engine.process_tree(later, window=1800, limit=20)]
            self.assertEqual(tree_ids, ["pr-3", "pr-4"])

    def test_custom_model_requires_opt_in(self):
        self.assertEqual(parse_models('["deepseek-flash"]'), [])
        with patch.dict(os.environ, {"ALLOW_CUSTOM_MODEL": "1"}):
            models = parse_models('["deepseek-flash"]')
            self.assertEqual([m.name for m in models], ["deepseek-flash"])
            self.assertEqual(models[0].effort, "low")
            gateway = Gateway("http://localhost", "test", models)
            self.assertEqual(gateway.routes["strong"], gateway.routes["fast"])

    def test_ecar_syslog_login_corroboration_and_ambiguity(self):
        a = row("pr-e", "ecar", ts=100, action="login", user="sarah.oconnell")
        b = row("pr-s1", "syslog", ts=102, action="login", user="sarah.oconnell")
        c = row("pr-s2", "syslog", ts=103, action="login", user="sarah.oconnell")
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(a), ROW_VALUES(b)])
            self.assertEqual([x.log_id for x in expand(engine, a)], ["pr-s1"])
            engine._insert([ROW_VALUES(c)])
            self.assertEqual(expand(engine, a), [])

    def test_host_activity_filters_frequent_background(self):
        anchor = row("pr-0", "ecar", ts=1000, action="file_write", target="C:\\Windows\\ADFS\\x.dll")
        rare = row("pr-rare", "ecar", ts=3700, action="create", image="/usr/bin/curl", command="curl http://bad/a")
        near = row("pr-near", "ecar", ts=1002, action="create", pid="5", image="/bin/near")
        mirror = row("pr-mirror", "sysmon", ts=1002.5, action="create", pid="5", image="/BIN/NEAR")
        noisy = [row(f"noise-{action}", "ecar", ts=1001, action=action)
                 for action in ("module", "registry", "access_process", "file_write")]
        noisy += [row(f"repeat-{i}", "ecar", ts=ts, action="create", image="cron.exe",
                      command="cron.exe -run") for i, ts in enumerate((1001, 9000, 9050, 9100))]
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(x) for x in (anchor, rare, near, mirror, *noisy)])
            ids = [r.log_id for r in engine.host_activity(anchor, window=7200, limit=20)]
            self.assertEqual(ids, ["pr-near", "pr-rare"])
            self.assertEqual([r.log_id for r in engine.host_activity(anchor, limit=1)], ["pr-near"])
            self.assertEqual(engine.host_activity(row("sensor", "zeek_ssl", ts=1000)), [])

    def test_rare_sessions_group_and_expose_daemon_host_evidence(self):
        daemon = row("daemon", "ecar", ts=1000, action="create", pid="10", ppid="1", image="/opt/daemon")
        flow = row("flow", "ecar", ts=1001, action="flow", pid="10", image=daemon.image)
        identity = {"logon_id": "40", "user": "alex"}
        login = row("login", "security", ts=991, action="login", **identity)
        first = row("first", "ecar", ts=1001.9, action="create", pid="11", session_id="50",
                    image="/opt/client", command="client status", **identity)
        mirror = row("mirror", "sysmon", ts=1002.5, action="create", pid="11",
                     image="/OPT/CLIENT", command="client status", **identity)
        last = row("last", "ecar", ts=1010, action="command", command="client config", **identity)
        sibling = row("sibling", "ecar", ts=1002, action="create", pid="12", ppid="1", image="/opt/sibling")
        invalid = row("invalid", "ecar", ts=1003, action="command", logon_id="999", command="service status")
        noise = [row(f"repeat-{i}", "ecar", ts=ts, action="command", command="status poll", **identity)
                 for i, ts in enumerate((1001, 9000, 9050, 9100))]
        records = [daemon, flow, login, first, mirror, last, sibling, invalid, *noise]
        captured = []

        def capture(messages, *_args, **_kwargs):
            data = json.loads(messages[1]["content"])
            captured.append(data)
            evidence = {"rationale": "Configuration was queried", "confidence": "high", "tactic_ids": ["TA0102"],
                        "supporting_log_ids": ["last"]}
            return 0, {"content": json.dumps({"nodes": [evidence]})}

        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(record) for record in records])
            sessions = engine.host_rare_sessions(daemon, per_session=2)
            self.assertEqual(len(sessions), 1)
            session = sessions[0]
            self.assertEqual((session["session_key"], session["user"], session["event_count"]), ("session:50", "alex", 4))
            self.assertEqual((session["start_ts"], session["end_ts"]), (991, 1010))
            self.assertEqual([r.log_id for r in session["rows"]], ["login", "first"])
            self.assertFalse(engine.host_rare_sessions(row("sensor", "zeek_ssl", ts=1000)))
            agent = APTHunterAgent(engine, Gateway("", "", []), BudgetPool().allocate(1))
            agent.gateway.complete = capture
            with patch.object(engine, "process_tree") as tree:
                nodes, _ = agent.investigate([Alert(daemon, 10, (), ()), Alert(flow, 11, (), ())])
                tree.assert_not_called()
            self.assertEqual([item.node for item in nodes], [EvidenceNode(["last"], ["TA0102"], "high")])
            initial = captured[0]
            self.assertEqual([r["log_id"] for r in initial["rare_sessions"][0]["rows"]], ["login", "first", "last"])
            self.assertLessEqual(len(initial["context"]) + len(initial["rare_sessions"][0]["rows"]),
                                 INITIAL_CONTEXT_ROWS)
            seen = {"daemon": daemon}
            tool = agent._inspect({"anchor": daemon.log_id, "mode": "rare_sessions"}, seen)
            self.assertEqual([r["log_id"] for r in tool["rare_sessions"][0]["rows"]], ["login", "first", "last"])
            self.assertEqual(tool["rare_sessions"][0]["session_key"], initial["rare_sessions"][0]["session_key"])
            self.assertEqual(set(seen), {"daemon", "login", "first", "last"})
            seen = {"daemon": daemon}
            limited = agent._inspect({"anchor": daemon.log_id, "mode": "rare_sessions"}, seen, max_chars=120)
            self.assertLessEqual(len(render(limited)), 120)
            self.assertEqual(set(seen), {"daemon"})

    def test_process_tree_deduplicates_before_limiting_and_reaches_five_hops(self):
        anchor = row("root", "ecar", ts=100, action="create", pid="1")
        chain = [row(f"child-{i}", "ecar", ts=100 + 2*i, action="create", pid=str(i+1),
                     ppid=str(i), image=f"/tmp/step-{i}") for i in range(1, 6)]
        mirrors = [row(f"mirror-{i}", "sysmon", ts=record.ts + .2, action="create",
                       pid=record.pid, ppid=record.ppid, image=record.image.upper())
                   for i, record in enumerate(chain)]
        staged = row("write", "ecar", ts=107, action="file_write", pid="4",
                     target="/tmp/step-5")
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(record) for record in [anchor, *chain, *mirrors, staged]])
            self.assertEqual({record.log_id for record in engine.process_tree(anchor, limit=6)},
                             {record.log_id for record in [*chain, staged]})

    def test_benign_hidden_log_archive_is_not_high_score(self):
        from submission_agent.detection import evaluate
        routine = row(
            "pr-r", "ecar", ts=100, action="create",
            image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            command='powershell.exe -WindowStyle Hidden -Command "Compress-Archive -Path C:\\Temp\\Logs\\*.log -DestinationPath C:\\Temp\\archive.zip"',
        )
        alert = evaluate(routine, count=1, target_count=1)
        self.assertLess(alert.score, 4)

    def test_failed_triage_includes_high_scoring_other_host(self):
        strong_row = row("pr-strong", "ecar", ts=100, action="create", pid="11")
        weak_row = row("pr-weak", "ecar", ts=500, action="create", pid="22")
        weak_row.canonical_host = "other.lab"
        strong = Alert(strong_row, 11, ("TA0002",), ("strong",))
        weak = Alert(weak_row, 8, ("TA0002",), ("weak",))
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(record) for record in (strong_row, weak_row)])
            gateway = Gateway("http://localhost", "test", parse_models("hy4-flash"))
            agent = APTHunterAgent(engine, gateway, BudgetPool().allocate(1))
            with patch.object(gateway, "complete", return_value=None), \
                    patch.object(agent, "investigate", return_value=([], {})) as explore:
                self.assertEqual(agent.run([weak, strong], [strong]), [])
            self.assertEqual([[a.row.log_id for a in call.args[0]] for call in explore.call_args_list],
                             [["pr-strong"], ["pr-weak"]])

    def test_triage_can_end_benign_scene_without_exploring(self):
        alert = Alert(row("pr-job", "syslog", ts=100, action="scheduled_command"), 5, (), ("rare task",))
        budget = BudgetPool().allocate(1)
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(alert.row)])
            response = {"choices": [{"message": {"content": '{"leads":[]}'}}]}
            with patch.object(Gateway, "_send", return_value=response) as send:
                gateway = Gateway("http://localhost", "test", parse_models("hy4-flash"))
                self.assertEqual(APTHunterAgent(engine, gateway, budget).run([alert], []), [])
            self.assertEqual(set(budget.stages), {"triage"})
            self.assertEqual(send.call_count, 1)

    def test_parallel_leads_keep_triage_order_and_verifier_window(self):
        now = [0.0]
        budget = BudgetPool(seconds=150, clock=lambda: now[0]).allocate(1)
        alerts = [Alert(replace(row(f"pr-{i}", "ecar", ts=100 + i, action="create"),
                                canonical_host=f"host-{i}"), 8, (), ("alert",)) for i in range(2)]
        gateway = Gateway("http://localhost", "test", parse_models("hy4-flash"))

        def complete(_messages, _tools, _budget, *_args, **options):
            if options["stage"] == "triage":
                return 0, {"content": json.dumps({"leads": [
                    {"lead_id": str(i), "anchor_ids": [alert.row.log_id], "focus": "launch"}
                    for i, alert in enumerate(alerts)
                ]})}
            if options["stage"] in {"gap", "skeptic"}:
                return 0, {"content": '{"nodes":[],"challenges":[]}'}
            self.assertEqual(options["tier"], "verdict")
            self.assertEqual(budget.remaining_time(True), 75 if options["stage"] == "audit" else 95)
            packet = json.loads(_messages[-1]["content"])
            self.assertEqual([node["lead_id"] for node in packet["candidate_nodes"]], ["0", "1"])
            return 0, {"content": '{"keep":[],"add":[]}'}

        ready = Barrier(2, timeout=5)

        def investigate(anchors, *_):
            self.assertGreater(budget.remaining_time(True, protect=True), 1)
            anchor = anchors[0].row
            with agent._request_window(20 + anchor.ts - 100):
                ready.wait()
                self.assertEqual(budget.request_deadline, 20 + anchor.ts - 100)
            return [Candidate(EvidenceNode([anchor.log_id], ["TA0002"], "high"), "Observed event")], {
                anchor.log_id: anchor,
            }

        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(alert.row) for alert in alerts])
            agent = APTHunterAgent(engine, gateway, budget)
            with patch.object(gateway, "complete", side_effect=complete) as requests, \
                    patch.object(agent, "investigate", side_effect=investigate) as explored:
                self.assertEqual(agent.run(alerts, []), [])
            self.assertEqual(explored.call_count, 2)
            self.assertEqual([call.kwargs["stage"] for call in requests.call_args_list],
                             ["triage", "gap", "skeptic", "verifier", "audit"])
            self.assertIsNone(budget.request_deadline)

    def test_explorer_finalizes_with_less_than_twenty_protected_seconds(self):
        budget = BudgetPool(seconds=115, clock=lambda: 0).allocate(1)
        anchor = Alert(row("anchor", "ecar", ts=100, action="create"), 8, (), ("alert",))
        gateway = Gateway("http://localhost", "test", parse_models("hy4-flash"))
        agent = APTHunterAgent(None, gateway, budget)
        with patch.object(agent, "_initial_context", return_value=([], [])), \
                patch.object(gateway, "complete", return_value=(0, {"content": '{"nodes":[]}'})) as complete:
            nodes, _ = agent.investigate([anchor])
        self.assertEqual(nodes, [])
        complete.assert_called_once()
        self.assertEqual(complete.call_args.args[1], [])
        self.assertTrue(complete.call_args.kwargs["json_mode"])

    def test_summary_search_and_trace_across_hosts(self):
        anchor = row("origin", "ecar", ts=100, action="flow", user="LAB\\Alex",
                     src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port="445")
        nearby = replace(row("peer-login", "security", ts=106, action="login", user="Alex@LAB",
                             src_ip="10.0.0.1", dst_ip="10.0.0.2"), canonical_host="peer.lab")
        cmd = replace(row("peer-command", "ecar", ts=109, action="create", pid="7", user="alex",
                          image="/opt/worker", command="worker ReadConfig"), canonical_host="peer.lab")
        mirror = replace(cmd, log_id="peer-mirror", source_type="sysmon", ts=107, image="/OPT/WORKER")
        task = replace(nearby, log_id="peer-task", action="task", ts=110, src_ip="", dst_ip="", user="")
        outside = replace(cmd, log_id="late", ts=8000)
        same_host = replace(cmd, log_id="origin-command", canonical_host=anchor.canonical_host)
        external = row("external", "zeek_conn", ts=104, action="conn", src_ip="10.0.0.1",
                       dst_ip="1.1.1.1", dst_port="443")
        cert = row("certificate", "zeek_x509", ts=105, action="x509", target="CN=Peer", detail="CN=Peer")
        alerts = [Alert(anchor, 11, ("TA0011",), ("signal",)), Alert(cmd, 8, ("TA0002",), ("anomaly",))]
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(r) for r in
                            [anchor, nearby, cmd, mirror, task, outside, same_host, external, cert]])
            summary = engine.scene_summary(alerts, {"origin"})
            self.assertEqual({item["host"]: item["total"] for item in summary["hosts"]},
                             {"node.lab": 4, "peer.lab": 5})
            self.assertTrue(summary["host_alert_clusters"]["node.lab"][0]["strong"])
            self.assertFalse(summary["host_alert_clusters"]["peer.lab"][0]["strong"])
            self.assertEqual({item["log_id"] for item in summary["external_targets"]}, {"external", "certificate"})
            self.assertEqual(summary["remote_access"][0]["log_id"], "peer-login")
            self.assertEqual([r.log_id for r in engine.search_logs(keyword="READconfig", user="LAB\\Alex",
                                                                 host="PEER.LAB", end_ts=200)],
                             ["peer-command"])
            self.assertEqual([r.log_id for r in engine.search_logs(ip="10.0.0.2")], ["origin", "peer-login"])
            self.assertEqual([r.log_id for r in engine.trace_lateral(anchor)],
                             ["external", "peer-login", "peer-command", "peer-task"])
            self.assertEqual([r.log_id for r in engine.trace_lateral(anchor, limit=2)],
                             ["external", "peer-login"])
            self.assertEqual([r.log_id for r in engine.trace_lateral(same_host)],
                             ["peer-login", "peer-command"])
            self.assertEqual(engine.trace_lateral(replace(same_host, user="NT AUTHORITY\\SYSTEM")), [])
            self.assertEqual(
                [r.log_id for r in engine.trace_lateral(replace(same_host, user="", target=r"\\peer.lab\reports"))],
                ["peer-login", "peer-command", "peer-task"],
            )

    def test_failed_verifier_keeps_offline_evidence(self):
        anchor = row("anchor", "ecar", ts=100, action="create", pid="10", image="/opt/target")
        medium = row("medium", "ecar", ts=102, action="create", pid="11", ppid="10", image="/opt/child")
        strong = [Alert(anchor, 10, ("TA0002",), ("confirmed",))]
        for failure in ("timeout", "cost"):
            with self.subTest(failure=failure), LogEngine(Path(".")) as engine:
                engine._insert([ROW_VALUES(r) for r in (anchor, medium)])
                budget = BudgetPool().allocate(1)
                calls = []

                def send(body, timeout):
                    calls.append((body["model"], timeout))
                    if len(calls) == 1:
                        document = {"leads": [{"lead_id": "1", "anchor_ids": ["anchor"], "focus": "launch"}]}
                    elif len(calls) == 2:
                        self.assertFalse(budget.admits(budget.cap, protect=True))
                        self.assertGreaterEqual(budget.model_deadline - budget.request_deadline, 30)
                        document = {"nodes": [
                            {"supporting_log_ids": [log_id], "tactic_ids": ["TA0002"], "confidence": confidence,
                             "rationale": "Observed process creation"}
                            for log_id, confidence in (("anchor", "high"), ("medium", "medium"))
                        ]}
                        if failure == "cost":
                            budget.spent = budget.cap
                    elif "You are the Gap Hunter" in body["messages"][0]["content"]:
                        document = {"nodes": []}
                    elif "You are Skeptic" in body["messages"][0]["content"]:
                        document = {"challenges": []}
                    else:
                        self.assertEqual(body["model"], "glm-5.3")
                        self.assertGreater(timeout, 0)
                        self.assertLessEqual(timeout, 95)
                        raise TimeoutError("simulated network timeout")
                    return {"choices": [{"message": {"content": json.dumps(document)}}]}

                models = parse_models('["deepseek-v4.1-flash","glm-5.3"]')
                gateway = Gateway("http://localhost", "test", models, send=send, sleep=lambda _: None)
                if failure == "timeout":
                    gateway.routes["verdict"] = gateway.routes["verdict"][:1]
                agent = APTHunterAgent(engine, gateway, budget)
                nodes = agent.run(strong, strong)
                self.assertEqual(nodes, [])
                prediction = build_prediction(engine, [*nodes, EvidenceNode(["anchor"], ["TA0002"], "high")],
                                              {}, {"anchor", "medium"})
                self.assertEqual(prediction["physical_id_set"], ["anchor"])
                self.assertEqual(budget.stage_errors,
                                 {"verifier": 1} if failure == "cost" else {"verifier": 1, "audit": 1})
                self.assertEqual(budget.stages["verifier"].calls, 0 if failure == "cost" else 4)
                self.assertEqual(budget.stages["verifier"].timeouts, 0 if failure == "cost" else 4)

    def test_failed_verifier_without_strong_signals_requires_direct_causal_evidence(self):
        from submission_agent.provenance import ProvenanceGraph
        anchors = [Alert(row("pr-low", "ecar", ts=100, action="create", pid="1"), 7, (), ()),
                   Alert(row("pr-high", "ecar", ts=500, action="create", pid="2", image="/tmp/tool"), 11, (), ())]
        written = replace(row("pr-write", "ecar", ts=499, action="file_write"), target="/tmp/tool")
        engine = LogEngine(Path("."))
        with engine:
            engine._insert([ROW_VALUES(event) for event in [written, *(alert.row for alert in anchors)]])
            budget = BudgetPool().allocate(1)
            gateway = Gateway("http://localhost", "test", parse_models("hy4-flash"))
            agent = APTHunterAgent(engine, gateway, budget, graph=ProvenanceGraph(engine, anchors))
            from submission_agent.agent import Candidate, Lead
            leads = [Lead(str(i), [alert], "focus") for i, alert in enumerate(anchors)]
            def investigate(cluster, *_):
                log = cluster[0].row
                evidence = [log, written] if log.log_id == "pr-high" else [log]
                return [Candidate(EvidenceNode([r.log_id for r in evidence], ["TA0002"], "high"),
                                  "Direct evidence")], {r.log_id: r for r in evidence}
            with patch.dict(os.environ, {"DISABLE_LEGACY_SIGNALS": "1"}), \
                    patch.object(agent, "_triage", return_value=leads), \
                    patch.object(agent, "investigate", side_effect=investigate), \
                    patch.object(gateway, "complete", return_value=None):
                self.assertEqual([node.supporting_log_ids for node in agent.run(anchors, [])], [["pr-high", "pr-write"]])

    def test_short_verdict_roundtrip_and_unknown_ids(self):
        packet = {"candidate_nodes": [{"cid": "c1", "supporting_log_ids": ["pr-one", "pr-noise"],
                                       "tactic_ids": ["TA0002"]}],
                  "records": {"pr-one": {"action": "create"}}}
        wire, aliases = short_packet(packet, dict.fromkeys(["pr-one", "pr-noise", "pr-entry"]))
        verdict = {"keep": ["c1"], "drop_ids": {"c1": ["n2"]}, "add": [["n3"]]}
        self.assertNotIn("pr-", render(wire))
        self.assertEqual(read_short_verdict(render(verdict), wire, aliases, {"pr-entry": ("TA0001",)}),
                         [EvidenceNode(["pr-one"], ["TA0002"], "high"),
                          EvidenceNode(["pr-entry"], ["TA0001"], "high")])
        dirty = {"keep": ["invalid", {}, "c1", "n2", "c1"],
                 "drop_ids": {"c1": ["n2", "n3", []], "invalid": ["n1"]},
                 "add": [None, {"supporting_log_ids": ["n3", 36, "pr-unknown"]},
                         ["n36"], ["pr-entry"]], "notes": "extra"}
        self.assertEqual([n.supporting_log_ids for n in read_short_verdict(render(dirty), wire, aliases, {})],
                         [["pr-one"], ["pr-entry"], ["pr-noise"]])
        self.assertEqual([n.supporting_log_ids for n in read_short_verdict(
            render({"keep": 17, "add": ["n3", False, "pr-one", "n99"]}), wire, aliases, {})],
            [["pr-entry", "pr-one"]])
        self.assertEqual(read_short_verdict('{"add":[["n9"]]}', wire, aliases, {}), [])
        for invalid in ("invalid", "[]", '{"notes":"extra"}', '{"keep":17,"add":{}}'):
            self.assertIsNone(read_short_verdict(invalid, wire, aliases, {}))

    def test_full_and_reduced_verifier_packets_alias_all_visible_evidence(self):
        packet = {
            "confirmed_anchors": [{"log_id": "pr-anchor"}],
            "candidate_nodes": [{"cid": "c1", "supporting_log_ids": ["pr-candidate"]}],
            "storylines": [{"nodes": [{"log_id": "pr-story", "mirror_ids": ["pr-mirror"]}],
                            "edges": []}],
            "rare_sessions": [{"rows": ["pr-entry"], "bootstrap_ids": ["pr-entry"],
                               "row_meta": {"pr-entry": [1, 1]}}],
            "records": {"pr-anchor": {}, "pr-candidate": {}, "pr-entry": {}},
        }
        shown = dict.fromkeys(["pr-anchor", "pr-candidate", "pr-story", "pr-mirror", "pr-entry"])
        padding_id = "pr-padding"
        # Force the reducer to drop a large record after keeping all four evidence buckets.
        packet["rare_sessions"].append({"rows": [padding_id]})
        packet["records"][padding_id] = {"command": "x" * 3000}
        shown[padding_id] = None
        reduced, visible = shrink_verifier(packet, shown)
        self.assertEqual(set(visible), shown.keys() - {padding_id})
        for body, ids in ((packet, shown), (reduced, visible)):
            wire, aliases = short_packet(body, ids)
            self.assertNotIn("pr-", render(wire))
            self.assertEqual(set(aliases.values()), set(ids))

    def test_compaction_retains_recent_results_and_citable_ids(self):
        messages = [{"role": "system", "content": "system"}, {"role": "user", "content": "initial"}]
        for i in range(4):
            messages += [{"role": "assistant", "content": "", "reasoning_content": "trace" * 850,
                          "tool_calls": [{"id": str(i)}]},
                         {"role": "tool", "tool_call_id": str(i),
                          "content": render({"rare_sessions": [{"rows": [
                              {"log_id": f"pr-{i}", "command": "data" * 1250}]}]})}]
        self.assertGreater(message_bytes(messages), 24000)
        bounds = compact_history(messages)
        self.assertLessEqual(message_bytes(bounds), 24000)
        self.assertEqual(bounds[1], messages[1])
        self.assertEqual(bounds[-1], messages[-1])
        self.assertEqual(json.loads(bounds[3]["content"]), {"compacted_ids": ["pr-0"]})
    def test_novel_executables_outrank_development_sessions(self):
        anchor = row("anchor", "ecar", action="create", ts=5000, image="/opt/service", ppid="1")
        identity = {"session_id": "short", "user": "user"}
        interesting = [row("entry", "ecar", action="login", ts=4980, **identity)]
        interesting += [row(f"new-{i}", "ecar", action="create", image=f"/opt/utility-{i}",
                            command=f"/opt/utility-{i} --inspect", ts=4988+i, **identity) for i in range(9)]
        interesting.append(row("routine-tail", "ecar", action="command", image="/usr/bin/vim",
                               command="vim report", ts=5002, **identity))
        development = [
            row(f"dev-{i}-{j}", "ecar", action="create", image=f"/usr/bin/{binary}",
                command=f"{binary} work-{i}-{j}", ts=5000 + i + j, session_id=f"dev-{i}", user="developer")
            for i in range(22) for j, binary in enumerate(("cargo", "emacs", "vim", "npm"))
        ]
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(log) for log in [anchor, *interesting, *development]])
            session = engine.host_rare_sessions(anchor, max_sessions=1)[0]
            self.assertEqual(session["session_key"], "session:short")
            self.assertEqual(session["novel_image_count"], 9)
            self.assertTrue(session["has_login"])
            self.assertEqual([log.log_id for log in session["rows"]], ["entry", *(f"new-{i}" for i in range(9))])
            self.assertEqual(session["row_meta"]["new-8"],
                             {"image_sessions": 1, "image_total": 1, "cmd_freq": 1, "is_novel_image": True})

    def test_systemd_session_open_has_independent_unique_mirror(self):
        original = row("entry", "ecar", action="login", ts=1735732800, session_id="43", user="alice")
        opened = row("opened", "syslog")
        syslog(opened, "Jan  1 12:00:04 node systemd-logind[21]: New session 43 of user alice.",
               original.ts)
        self.assertEqual((opened.action, opened.session_id, opened.user, opened.pid),
                         ("session_open", "43", "alice", "21"))
        logged = replace(opened, log_id="logged", action="login")
        unrelated = replace(opened, log_id="other-session", session_id="44")
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(log) for log in (original, opened, logged, unrelated)])
            self.assertEqual({log.log_id for log in expand(engine, original)}, {"opened", "logged"})
            engine._insert([ROW_VALUES(replace(opened, log_id="ambiguous"))])
            self.assertEqual([log.log_id for log in expand(engine, original)], ["logged"])

    def test_standard_cron_dispatch_is_distinguished_from_persistence_modification(self):
        dispatch = row("timer", "syslog", action="scheduled_command", command="run-parts --report /etc/cron.daily")
        self.assertNotIn("TA0003", evaluate(dispatch, 1, 1).tactics)
        for command in ("chmod +x /etc/cron.d/job", "run-parts /etc/cron.daily > /etc/cron.d/job",
                        "run-parts /etc/cron.daily; systemctl enable sample.service"):
            self.assertIn("TA0003", evaluate(replace(dispatch, command=command), 1, 1).tactics)

class ProvenanceTests(TestCase):
    def test_process_write_exec_and_pid_reuse(self):
        from submission_agent.provenance import ProvenanceGraph
        events = [
            replace(row('pr-p', 'ecar', ts=1, action='create', pid='1'), image='/bin/parent'),
            replace(row('pr-w', 'ecar', ts=2, action='file_write', pid='1'), image='/bin/parent', target='/opt/new'),
            replace(row('pr-c', 'ecar', ts=3, action='create', pid='2'), ppid='1', parent='/bin/parent', image='/opt/new'),
            replace(row('pr-t', 'ecar', ts=4, action='terminate', pid='1'), image='/bin/parent'),
            replace(row('pr-r', 'ecar', ts=5, action='create', pid='3'), ppid='1', parent='/bin/parent', image='/bin/other'),
        ]
        with LogEngine(Path('.')) as engine:
            engine._insert([ROW_VALUES(e) for e in events])
            graph = ProvenanceGraph(engine, [])
            edges = {edge for links in graph.edges.values() for edge in links}
            self.assertIn(('pr-p', 'pr-c', 'process'), edges)
            self.assertIn(('pr-w', 'pr-c', 'write_exec'), edges)
            self.assertIn(('pr-p', 'pr-t', 'termination'), edges)
            self.assertNotIn(('pr-p', 'pr-r', 'process'), edges)
            self.assertTrue(graph.storylines())

    def test_legacy_ablation_does_not_query_engine(self):
        with patch.dict(os.environ, {'DISABLE_LEGACY_SIGNALS': '1'}):
            self.assertEqual(strong_signals(None, [], lambda: None), [])

    def test_explicit_sudo_target_and_command(self):
        event = row('pr-s', 'syslog')
        syslog(event, 'May 30 12:00:00 host sudo[3]: alice : TTY=pts/0 ; USER=root ; COMMAND=/bin/id -u', 1717070400)
        self.assertEqual(event.user, 'alice')
        self.assertEqual(event.command, '/bin/id -u')
        self.assertIn('target_user=root', event.detail)

    def test_cross_host_flow_login_and_session(self):
        from submission_agent.provenance import ProvenanceGraph
        events = [
            replace(row('pr-map', 'ecar', ts=1, action='flow'), canonical_host='b', src_ip='10.0.0.2', dst_ip='10.0.0.3'),
            replace(row('pr-flow', 'ecar', ts=2, action='flow'), canonical_host='a', src_ip='10.0.0.1', dst_ip='10.0.0.2'),
            *[replace(row(f'pr-background-{i}', 'ecar', ts=i + 3, action='flow'),
                      canonical_host='a', src_ip='10.0.0.1', dst_ip=f'10.1.1.{i}') for i in range(1, 6)],
            replace(row('pr-login', 'security', ts=59, action='login'), canonical_host='b', src_ip='10.0.0.1', logon_id='55', user='alice'),
            replace(row('pr-exec', 'security', ts=60, action='create'), canonical_host='b', logon_id='55', user='alice', image='/opt/program'),
            replace(row('pr-bash-1', 'bash', ts=600, action='command'), canonical_host='b', user='alice'),
            replace(row('pr-bash-2', 'bash', ts=950, action='command'), canonical_host='b', user='alice'),
        ]
        with LogEngine(Path('.')) as engine:
            engine._insert([ROW_VALUES(e) for e in events])
            graph = ProvenanceGraph(engine, [])
            edges = {edge for links in graph.edges.values() for edge in links}
            self.assertIn(('pr-flow', 'pr-login', 'lateral'), edges)
            self.assertIn(('pr-login', 'pr-exec', 'session'), edges)
            self.assertIn(('pr-login', 'pr-bash-1', 'session_user_window'), edges)
            self.assertIn(('pr-bash-1', 'pr-bash-2', 'session_command'), edges)
            ids, _ = graph.expand(['pr-flow'], hops=2)
            self.assertIn('pr-exec', ids)

    def test_high_storyline_triggers_independent_audit(self):
        from submission_agent.agent import Lead
        from submission_agent.provenance import ProvenanceGraph, StorylineSubgraph
        anchor = replace(row('pr-audit', 'ecar', ts=1, action='create'), image='/opt/program')
        alert = Alert(anchor, 8, ('TA0002',), ('test',))
        gateway = Gateway('https://example.test', 'test', parse_models('["glm-5.3","hy4"]'))
        with LogEngine(Path('.')) as engine:
            engine._insert([ROW_VALUES(anchor)])
            graph = ProvenanceGraph(engine, [alert])
            story = StorylineSubgraph([anchor.log_id], [], 15, ('TA0002',))
            agent = APTHunterAgent(engine, gateway, BudgetPool().allocate(1), graph=graph, storylines=[story])
            calls = []
            def complete(*args, **kwargs):
                calls.append(kwargs)
                content = {'keep': [], 'add': []} if kwargs['stage'] == 'verifier' else (
                    {'keep': [], 'add': [['n1']]} if kwargs['stage'] == 'audit' else {})
                return 0, {'content': json.dumps(content)}
            with patch.dict(os.environ, {'AGENT_VERIFIER_VOTES': 'auto'}), \
                 patch.object(agent, '_triage', return_value=[Lead('one', [alert], 'review')]), \
                 patch.object(agent, 'investigate', return_value=([], {})), \
                 patch.object(agent, '_verification_packet', return_value=({'candidate_nodes': [], 'records': {}, 'storylines': [graph.describe(story)]}, {'pr-audit': anchor})), \
                 patch.object(gateway, 'complete', side_effect=complete):
                result = agent.run([alert], [])
            self.assertEqual(result[0].supporting_log_ids, ['pr-audit'])
            self.assertEqual([item['stage'] for item in calls], ['skeptic', 'skeptic', 'verifier', 'audit', 'tactics'])
            self.assertEqual(calls[3]['model_hint'], 1)

    def test_extended_event_parsing(self):
        from submission_agent.records import windows, ecar, zeek
        for event_id, action in {'2':'timestomp','15':'file_stream','17':'pipe','18':'pipe','23':'file_delete'}.items():
            event = row('pr-x', 'sysmon')
            windows(event, {'System.EventID': event_id, 'PipeName': r'\pipe\sample'})
            self.assertEqual(event.action, action)
        for event_id, action in {'4648':'explicit_login','4662':'ad_access','4720':'account_change','4769':'kerberos'}.items():
            event = row('pr-x', 'security')
            windows(event, {'System.EventID': event_id, 'TicketEncryptionType':'0x17'})
            self.assertEqual(event.action, action)
            self.assertIn('TicketEncryptionType=0x17', event.detail)
        for obj, action, expected in [('REGISTRY','ADD','registry'),('THREAD','REMOTE_CREATE','inject'),
                                      ('TASK','CREATE','task'),('SERVICE','CHANGE','service')]:
            event = row('pr-x', 'ecar')
            ecar(event, {'object':obj, 'action':action})
            self.assertEqual(event.action, expected)
        event = row('pr-z', 'zeek_conn')
        zeek(event, {'orig_bytes':1234567,'resp_bytes':1,'status_code':200})
        self.assertIn('orig_bytes=1234567', event.detail)
        self.assertIn('status_code=200', event.detail)

class GateOneRegressionTests(TestCase):
    def test_key_value_login_and_certificate(self):
        for detail in ('3', '10', 'LogonType=3 AuthenticationPackage=abc', 'LogonType=10'):
            event = replace(row('pr-test', 'security', action='login'), src_ip='192.0.2.3', detail=detail)
            self.assertIn('TA0008', evaluate(event, 1, 1).tactics)
        cert = replace(row('pr-cert','zeek_x509', action='x509'), target='CN=8.8.8.8',
                       detail='CN=8.8.8.8 orig_bytes=0', raw_msg='{}')
        self.assertGreaterEqual(evaluate(cert,1,1).score,8)
        self.assertIn('TA0011',evaluate(cert,1,1).tactics)

    def test_gateway_verifier_reserve_is_bounded(self):
        gateway=Gateway('https://example.test','test',parse_models('glm-5.3'))
        budget=BudgetPool(cap=1).allocate(1)
        gateway.reserve_verifier(budget)
        self.assertAlmostEqual(budget.verifier_reserve, min(budget.cap*.35, (10000*8+4096*28)/1000000))

    def test_twenty_one_scene_budget_admits_verifier_and_audit_after_exploration(self):
        calls = []

        def send(body, _seconds):
            calls.append(body['max_tokens'])
            return {'choices': [{'message': {'content': '{}'}}],
                    'usage': {'prompt_tokens': 800, 'completion_tokens': 400}}

        pool = BudgetPool(cap=contest_budget(21))
        gateway = Gateway('https://example.test', 'test', parse_models('glm-5.3'), send=send)
        messages = [{'role': 'user', 'content': 'x' * 24000}]
        for remaining in range(21, 0, -1):
            budget = pool.allocate(remaining, 2)
            budget.spent = min(0.72, budget.cap - 0.25)
            pool.spent += budget.spent
            gateway.reserve_verifier(budget)
            for stage in ('verifier', 'audit'):
                self.assertIsNotNone(gateway.complete(messages, [], budget, tier='strong', stage=stage))
            self.assertEqual(pool.in_flight, 0)
        self.assertEqual(calls, [8192] * 42)
        self.assertLess(pool.spent, pool.cap)

    def test_verifier_packet_prioritizes_candidates_and_keeps_strong_rows(self):
        from submission_agent.agent import VERIFIER_PACKET_BYTES, shrink_verifier
        anchor = row('anchor', 'ecar', ts=1, action='create', command='recorded command')
        other = replace(row('other', 'ecar', ts=2, action='create'), canonical_host='independent')
        noise = [row(f'record-{n}', 'ecar', ts=n + 3, action='create', command='x' * 300)
                 for n in range(90)]
        seen = {r.log_id: r for r in [anchor, other, *noise]}

        def candidate(r, confidence):
            return Candidate(EvidenceNode([r.log_id], ['TA0002'], confidence), 'Observed action')

        agent = APTHunterAgent(None, None, BudgetPool(seconds=35).allocate(1))
        packet, shown = agent._verification_packet(
            [Alert(anchor, 10, ('TA0002',), ('confirmed',))],
            [[('lead', candidate(r, 'medium')) for r in noise] + [('lead', candidate(anchor, 'high'))],
             [('other', candidate(other, 'high'))]], seen)
        self.assertEqual(packet['records']['anchor']['command'], 'recorded command')
        self.assertEqual([node['supporting_log_ids'] for node in packet['candidate_nodes'][:2]],
                         [['anchor'], ['other']])
        self.assertLessEqual(len(render(packet).encode()), VERIFIER_PACKET_BYTES)
        reduced, visible = shrink_verifier(packet, shown)
        self.assertTrue({'anchor', 'other'} <= reduced['records'].keys() <= visible.keys())
        self.assertLessEqual(len(render(reduced).encode()), int(.6 * len(render(packet).encode())))

    def test_empty_triage_explores_strong_graph_and_closes_verdict(self):
        from submission_agent.provenance import ProvenanceGraph
        written = replace(row('written', 'ecar', ts=1, action='file_write'), target='/tmp/tool')
        launched = row('launched', 'ecar', ts=2, action='create', image='/tmp/tool')
        node = EvidenceNode(['launched'], ['TA0002'], 'high')
        stages = []
        responses = {'triage': {'leads': []}, 'gap': {'nodes': []}, 'skeptic': {'challenges': []},
                     'verifier': {'keep': ['c1']}, 'tactics': {}}

        def complete(*_args, stage, **options):
            stages.append(stage)
            if stage == 'verifier':
                self.assertEqual(options['model_limit'], 1)
            return 0, {'content': render(responses[stage])}

        gateway = Gateway('https://example.test', 'test', parse_models('hy4'))
        with LogEngine(Path('.')) as engine:
            engine._insert([ROW_VALUES(r) for r in (written, launched)])
            graph = ProvenanceGraph(engine, [])
            agent = APTHunterAgent(engine, gateway, BudgetPool().allocate(1), graph=graph, storylines=graph.storylines())
            with patch.object(gateway, 'complete', side_effect=complete), patch.object(
                    agent, 'investigate', return_value=([Candidate(node, 'Evidence')], {'launched': launched})) as explore:
                self.assertEqual({i for item in agent.run([], []) for i in item.supporting_log_ids},
                                 {'launched', 'written'})
            explore.assert_called_once()
        self.assertEqual(stages, ['triage', 'gap', 'skeptic', 'verifier', 'tactics'])

    def test_systemd_routine_and_windows_system_clear_log(self):
        from submission_agent.records import windows
        for message in ('Starting Widget Service...', 'Started Widget Service.', 'Created slice User Slice.'):
            event = row('routine', 'syslog')
            syslog(event, f'May 30 12:00:00 host systemd[1]: {message}', 1717070400)
            self.assertNotEqual(event.action, 'service')
            self.assertEqual(evaluate(event, 1, 1).score, 0)
        event = row('clear', 'security')
        windows(event, {'System.EventID': '104', 'System.Channel': 'System',
                        'System.Provider': 'Microsoft-Windows-Eventlog'})
        self.assertEqual(event.action, 'clear_log')

    def test_graph_covers_additional_actions_and_isolated_high_alert(self):
        from submission_agent.provenance import ProvenanceGraph
        actions = ['wmi', 'timestomp', 'ad_access', 'kerberos', 'account_change', 'file_delete',
                   'scheduled_command', 'file_stream', 'priv_login', 'clear_log']
        rows = [row(action, 'security', ts=i * 2000, action=action) for i, action in enumerate(actions, 1)]
        with LogEngine(Path('.')) as engine:
            engine._insert([ROW_VALUES(r) for r in rows])
            graph = ProvenanceGraph(engine, [Alert(rows[-1], 10, ('TA0005',), ('log clear',))])
            self.assertEqual(set(graph.rows), set(actions))
            self.assertEqual(graph.storylines()[0].ids, ['clear_log'])

    def test_verifier_requires_links_for_ordinary_traffic_and_independent_hosts(self):
        from submission_agent.provenance import ProvenanceGraph
        write = replace(row('written', 'ecar', ts=1, action='file_write'), target='/tmp/tool')
        start = row('launched', 'ecar', ts=2, action='create', image='/tmp/tool', pid='12')
        linked = replace(row('linked', 'ecar', ts=3, action='flow', pid='12'), dst_ip='192.0.2.9')
        network = replace(linked, log_id='unrelated', pid='13')
        remote = replace(row('other', 'syslog', ts=3, action='command'), canonical_host='peer')
        independent_write = replace(write, log_id='other-write', canonical_host='peer')
        independent_start = replace(start, log_id='other-start', canonical_host='peer')
        events = [write, start, linked, network, remote, independent_write, independent_start]
        with LogEngine(Path('.')) as engine:
            engine._insert([ROW_VALUES(r) for r in events])
            from submission_agent.closure import resolve
            graph = ProvenanceGraph(engine, [])
            verdict = [EvidenceNode([r.log_id], ['TA0002'], 'high') for r in events[:-2]]
            result = resolve(graph, verdict, set())
            self.assertEqual({i for node in result for i in node.supporting_log_ids},
                             {'written', 'launched', 'linked'})
            second = EvidenceNode(['other-write', 'other-start'], ['TA0002'], 'high')
            self.assertIn(second.supporting_log_ids, [node.supporting_log_ids for node in resolve(graph, [*verdict, second], set())])

    def test_initial_access_allows_internal_remote_logon_and_web_worker_child(self):
        login = replace(row('entry', 'security', action='login'), src_ip='10.9.8.7', detail='LogonType=10')
        child = replace(row('child', 'ecar', action='create', image='/tmp/tool'), parent='/usr/sbin/apache2')
        for evidence in (login, child):
            node = EvidenceNode([evidence.log_id], ['TA0001'], 'high')
            self.assertEqual(supported_tactics(node, [evidence], frozenset()), {'TA0001'})
        local = replace(login, detail='LogonType=2')
        self.assertEqual(supported_tactics(EvidenceNode(['entry'], ['TA0001'], 'high'), [local], frozenset()), set())

    def test_script_written_then_interpreter_executes(self):
        from submission_agent.provenance import ProvenanceGraph
        events=[replace(row('pr-w','ecar',ts=1,action='file_write',pid='3'), target='/tmp/example.sh',image='/bin/echo'),
                replace(row('pr-e','ecar',ts=2,action='create',pid='4'), image='/bin/bash',command='/bin/bash /tmp/example.sh')]
        with LogEngine(Path('.')) as engine:
            engine._insert([ROW_VALUES(event) for event in events])
            graph=ProvenanceGraph(engine,[])
            self.assertIn(('pr-w','pr-e','write_exec'),graph._edge_set)

    def test_frequent_login_does_not_create_lateral_edges(self):
        from submission_agent.provenance import ProvenanceGraph
        events=[replace(row('pr-map','ecar',ts=1,action='flow'),canonical_host='b',src_ip='192.0.2.2',dst_ip='192.0.2.3'),
                replace(row('pr-flow','ecar',ts=2,action='flow'),canonical_host='a',src_ip='192.0.2.1',dst_ip='192.0.2.2')]
        events.extend(replace(row('pr-l'+str(i),'security',ts=3+i,action='login'),canonical_host='b',src_ip='192.0.2.1',user='operator') for i in range(6))
        with LogEngine(Path('.')) as engine:
            engine._insert([ROW_VALUES(event) for event in events])
            graph=ProvenanceGraph(engine,[])
            self.assertFalse(any(e[2]=='lateral' for e in graph._edge_set))

    def test_scan_state_with_zeek_detail_fields(self):
        from submission_agent.detection import aggregate_network_signals
        events=[replace(row('pr-scan-'+str(i),'zeek_conn',ts=1,action='conn'),src_ip='192.0.2.1',dst_ip='192.0.2.2',dst_port=str(1000+i),detail='S0 orig_bytes=0 resp_bytes=0') for i in range(12)]
        with LogEngine(Path('.')) as engine:
            engine._insert([ROW_VALUES(event) for event in events])
            self.assertTrue(any('burst of rejected' in a.reasons[0] for a in aggregate_network_signals(engine,lambda:None)))

    def test_gateway_limits_in_flight_requests(self):
        import threading, time
        active=[0,0]; lock=threading.Lock()
        def send(body, timeout):
            with lock:
                active[0]+=1; active[1]=max(active)
            time.sleep(.03)
            with lock: active[0]-=1
            return {'choices':[{'message':{'content':'{}'}}], 'usage':{'prompt_tokens':1,'completion_tokens':1}}
        with patch.dict(os.environ,{'AGENT_MAX_INFLIGHT':'2'}):
            gateway=Gateway('https://example.test','test',parse_models('hy4-flash'),send=send)
            pool=BudgetPool(cap=20)
            with ThreadPoolExecutor(max_workers=6) as workers:
                results=list(workers.map(lambda _: gateway.complete([],[],pool.allocate(1)),range(6)))
        self.assertTrue(all(results)); self.assertLessEqual(active[1],2)

    def test_rarity_uses_normalized_creation_and_live_source_local_pid(self):
        from submission_agent.provenance import ProvenanceGraph
        events = [row('a','ecar',ts=1,action='create',pid='3',image='"C:/Bin/App"',session_id='1'),
                  row('b','security',ts=1,action='create',pid='3',image=r'c:\BIN\APP',session_id='2'),
                  row('c','ecar',ts=2,action='module',pid='3',image=r'C:\Bin\App'),
                  row('d','ecar',ts=3,action='terminate',pid='3',image='c:/bin/app'),
                  row('e','ecar',ts=4,action='module',pid='3',image='c:/bin/app'),
                  row('f','syslog',ts=2,action='login',pid='3',image='app')]
        with LogEngine(Path('.')) as engine:
            engine._insert(list(map(ROW_VALUES,events)))
            graph=ProvenanceGraph(engine,[])
            self.assertEqual(graph.rarity['c'],(.5,2,1,2))
            self.assertEqual([graph.rarity[i][0] for i in ('e','f')],[0,0])

    def test_mirror_display_and_selected_anchor_expansion(self):
        from submission_agent.provenance import ProvenanceGraph,StorylineSubgraph
        events=[row(i,src,ts=1,action='create',pid='3',image='/opt/tool')
                for i,src in [('a','ecar'),('b','sysmon'),('c','security')]]
        with LogEngine(Path('.')) as engine:
            engine._insert(list(map(ROW_VALUES,events)))
            graph=ProvenanceGraph(engine,[])
            story=StorylineSubgraph(['a','b','c'],[],1,())
            nodes=graph.describe(story)['nodes']
            self.assertEqual(len(nodes),1)
            self.assertEqual({nodes[0]['log_id'],*nodes[0]['mirror_ids']},{'a','b','c'})
            gateway=Gateway('http://localhost','test',parse_models('hy4'))
            agent=APTHunterAgent(engine,gateway,BudgetPool().allocate(1),graph=graph,storylines=[story])
            reply={'leads':[{'lead_id':'one','anchor_ids':[nodes[0]['log_id']],'focus':'Inspect creation'}]}
            with patch.object(gateway,'complete',return_value=(0,{'content':render(reply)})):
                leads=agent._triage([],[],set())
            self.assertEqual({a.row.log_id for a in leads[0].anchors},{'a','b','c'})

    def test_category_reservation_under_utf8_pressure(self):
        from types import SimpleNamespace
        stories=[SimpleNamespace(category=c) for c in ['overall','overall','network','novel_session']]
        def describe(s):
            return {'category':s.category,'edges':[], 'nodes':[{'log_id':str(i),'target':'\u754c'*400} for i in range(12)]}
        agent=APTHunterAgent(None,None,None,graph=SimpleNamespace(describe=describe),storylines=stories)
        views=agent._story_views(16000)
        self.assertEqual({v['category'] for v in views if v['nodes']},{'overall','network','novel_session'})
        self.assertLessEqual(len(render(views).encode()),16000)

    def test_disconnected_process_chains_merge_only_in_same_session_and_host(self):
        from submission_agent.provenance import ProvenanceGraph
        events=[]
        for n,(host,session) in enumerate([('p','1'),('p','1'),('q','1'),('p','2')]):
            for kind,offset in [('create',0),('module',1)]:
                events.append(replace(row(f'{n}-{kind}','ecar',ts=n*10+offset,action=kind,
                                          session_id=session,pid=str(n+1),image=f'/opt/{n}'),canonical_host=host))
        with LogEngine(Path('.')) as engine:
            engine._insert(list(map(ROW_VALUES,events)))
            groups=[set(s.ids) for s in ProvenanceGraph(engine,[]).storylines()]
            self.assertIn({'0-create','0-module','1-create','1-module'},groups)
            self.assertIn({'2-create','2-module'},groups)
            self.assertIn({'3-create','3-module'},groups)

    def test_command_file_ref_connects_quoted_paths_and_subsequent_load(self):
        from submission_agent.provenance import ProvenanceGraph
        dest='C:/work dir/result.dll'
        events=[row('cmd','security',ts=1,action='create',pid='1',image='cmd.exe',
                    command='cmd /c copy "C:/data/src.dll" "C:/work dir/result.dll"'),
                row('write','sysmon',ts=2,action='file_write',pid='1',target=dest),
                row('load','sysmon',ts=3,action='module',pid='2',target=dest)]
        with LogEngine(Path('.')) as engine:
            engine._insert(list(map(ROW_VALUES,events)))
            edges=ProvenanceGraph(engine,[])._edge_set
            self.assertIn(('cmd','write','command_file_ref'),edges)
            self.assertIn(('write','load','cross_pid_write_load'),edges)

    def test_verifier_parse_failure_retries_compact_body_on_alternate_route(self):
        from submission_agent.agent import Lead
        evidence=row('anchor','ecar',ts=10,action='create',pid='1',image='/opt/app')
        alert=Alert(evidence,5,(),())
        gateway=Gateway('http://localhost','test',parse_models('["glm-5.3","hy4"]'))
        agent=APTHunterAgent(None,gateway,BudgetPool().allocate(1))
        packet={'records':{},'candidate_nodes':[],'confirmed_anchors':[],
                'rare_sessions':[{'rows':['anchor'],'detail':'long context '*100} for _ in range(4)]}
        calls=[]
        def complete(messages,*args,**kwargs):
            if kwargs['stage'] == 'skeptic':
                return 0, {'content': '{"challenges":[]}'}
            calls.append((len(messages[1]['content'].encode()),kwargs['model_hint']))
            return 0,{'content':'bad' if len(calls)==1 else '{"add":[]}'}
        with patch.dict(os.environ, {'AGENT_VERIFIER_VOTES': 'auto'}), \
             patch.object(agent,'_triage',return_value=[Lead('test',[alert],'inspect')]), \
             patch.object(agent,'investigate',return_value=([],{})), \
             patch.object(agent,'_verification_packet',return_value=(packet,{'anchor':evidence})), \
             patch.object(gateway,'complete',side_effect=complete):
            self.assertEqual(agent.run([alert],[]),[])
        self.assertTrue(agent.verifier_succeeded)
        self.assertEqual([hint for _,hint in calls],[0,1])
        self.assertLessEqual(calls[1][0],.6*calls[0][0])

    def test_single_route_verifier_timeout_retries_compact_body(self):
        from submission_agent.agent import Lead
        evidence = row('anchor', 'ecar', ts=10, action='create', image='/opt/app')
        alert = Alert(evidence, 5, (), ())
        now = [0.0]
        lengths = []

        def send(body, seconds):
            lengths.append(len(body['messages'][1]['content'].encode()))
            if len(lengths) == 1:
                now[0] += seconds
                raise TimeoutError()
            return {'choices': [{'message': {'content': '{"add":[]}'}}],
                    'usage': {'prompt_tokens': 10, 'completion_tokens': 2}}

        gateway = Gateway('http://localhost', 'test', parse_models('hy4'), send=send, sleep=lambda _: None)
        agent = APTHunterAgent(None, gateway, BudgetPool(clock=lambda: now[0]).allocate(1))
        packet = {'records': {}, 'candidate_nodes': [], 'confirmed_anchors': [],
                  'rare_sessions': [{'rows': ['anchor'], 'detail': 'long context ' * 100} for _ in range(4)]}
        with patch.object(agent, '_triage', return_value=[Lead('test', [alert], 'inspect')]), \
             patch.object(agent, 'investigate', return_value=([], {})), \
             patch.object(agent, '_verification_packet', return_value=(packet, {'anchor': evidence})):
            self.assertEqual(agent.run([alert], []), [])
        self.assertTrue(agent.verifier_succeeded)
        self.assertEqual(len(lengths), 2)
        self.assertLessEqual(lengths[1], .6 * lengths[0])

    def test_synthetic_prototypes_use_loopback_and_preserve_id_boundaries(self):
        from submission_agent.provenance import ProvenanceGraph
        cases = {
            'web': [
                replace(row('pr-http','web',ts=0,action='http'),src_ip='192.0.2.9',target='/upload.php',detail='POST 200'),
                replace(row('pr-web','ecar',ts=1,action='create',pid='1'),image='/usr/sbin/nginx'),
                replace(row('pr-write','ecar',ts=2,action='file_write',pid='1'),image='/usr/sbin/nginx',target='/tmp/app.sh'),
                replace(row('pr-shell','ecar',ts=3,action='create',pid='2'),ppid='1',parent='/usr/sbin/nginx',image='/bin/bash',command='/bin/bash /tmp/app.sh'),
                replace(row('pr-persist','ecar',ts=4,action='file_write',pid='2'),image='/bin/bash',target='/home/operator/.ssh/authorized_keys'),
                replace(row('pr-flow','ecar',ts=5,action='flow',pid='2'),image='/bin/bash',src_ip='192.0.2.1',dst_ip='8.8.8.8',dst_port='443'),
            ],
            'remote': [
                replace(row('pr-document','ecar',ts=1,action='create',pid='1'),image='C:/Program Files/office.exe'),
                replace(row('pr-script','ecar',ts=2,action='create',pid='2'),ppid='1',parent='C:/Program Files/office.exe',image='C:/Windows/System32/powershell.exe',command='powershell -enc AAAA'),
                replace(row('pr-credential','ecar',ts=3,action='access_process',pid='2'),image='C:/Windows/System32/powershell.exe',target='C:/Windows/System32/lsass.exe',detail='0x30'),
                replace(row('pr-link','ecar',ts=4,action='flow',pid='2'),image='C:/Windows/System32/powershell.exe',src_ip='192.0.2.1',dst_ip='192.0.2.2',dst_port='445'),
                replace(row('pr-peer-flow','ecar',ts=3,action='flow'),canonical_host='peer',src_ip='192.0.2.2',dst_ip='192.0.2.3'),
                replace(row('pr-login','security',ts=5,action='explicit_login'),canonical_host='peer',src_ip='192.0.2.1',user='operator'),
                replace(row('pr-share','security',ts=6,action='share'),canonical_host='peer',src_ip='192.0.2.1',target='ADMIN$'),
                replace(row('pr-pipe','sysmon',ts=7,action='pipe'),canonical_host='peer',src_ip='192.0.2.1',target='pipe'),
                replace(row('pr-service','ecar',ts=8,action='service'),canonical_host='peer',src_ip='192.0.2.1',target='service'),
                replace(row('pr-egress','zeek_conn',ts=9,action='conn'),canonical_host='peer',src_ip='192.0.2.2',dst_ip='8.8.8.8',detail='SF orig_bytes=5000000 resp_bytes=100'),
            ],
            'benign': [replace(row('pr-routine','ecar',ts=1,action='create',pid='1'),image='/usr/bin/date')],
        }
        cases['benign'].extend(replace(row(f'pr-normal-{i}','security',ts=2+i,action='login'),
                                       canonical_host='peer',src_ip='192.0.2.1',user='operator',detail='LogonType=3')
                               for i in range(60))
        for name, events in cases.items():
            with self.subTest(name=name), LogEngine(Path('.')) as engine:
                engine._insert([ROW_VALUES(event) for event in events])
                alerts=[evaluate(event,1,1) for event in events if evaluate(event,1,1).score>=4]
                graph=ProvenanceGraph(engine,alerts)
                stories=graph.storylines()
                if name != 'benign':
                    self.assertTrue(stories)
                expected = {'web':{'pr-write':'TA0002','pr-shell':'TA0002','pr-persist':'TA0003'},
                            'remote':{'pr-script':'TA0002','pr-credential':'TA0006','pr-login':'TA0008'},
                            'benign':{}}[name]
                class Stub(BaseHTTPRequestHandler):
                    def log_message(self, *_): pass
                    def do_POST(self):
                        payload=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                        prompt=payload['messages'][0]['content']
                        packet=json.loads(payload['messages'][1]['content'])
                        if 'You are Triage' in prompt:
                            shown = {n['log_id'] for v in packet.get('candidate_storylines',[]) for n in v['nodes']}
                            shown.update(n['log_id'] for c in packet['candidate_clusters'] for n in c)
                            selected = sorted(shown & expected.keys())
                            answer={'leads':[{'lead_id':'one','anchor_ids':selected,'focus':'Investigate linked events'}] if selected else []}
                        elif 'You are the Gap Hunter' in prompt or 'You are the Second-Chance Hunter' in prompt:
                            answer = {'nodes': []}
                        elif 'You are Skeptic' in prompt:
                            answer = {'challenges': []}
                        elif 'You are Explorer' in prompt:
                            shown=[item['event']['log_id'] for item in packet['anchors']]
                            answer={'nodes':[{'supporting_log_ids':[i],'tactic_ids':[expected[i]],'confidence':'high','rationale':'Observed test evidence'} for i in shown if i in expected]}
                        elif 'You are Verifier' in prompt:
                            answer={'keep':[n['cid'] for n in packet['candidate_nodes']], 'add':[]}
                        else:
                            answer={}
                        body=json.dumps({'choices':[{'message':{'content':json.dumps(answer)}}], 'usage':{'prompt_tokens':30,'completion_tokens':10}}).encode()
                        self.send_response(200); self.end_headers(); self.wfile.write(body)
                with ThreadingHTTPServer(('127.0.0.1',0),Stub) as server:
                    thread=Thread(target=server.serve_forever,daemon=True); thread.start()
                    try:
                        gateway=Gateway(f'http://127.0.0.1:{server.server_port}/v1','test',parse_models('hy4-flash'))
                        agent=APTHunterAgent(engine,gateway,BudgetPool(cap=3).allocate(1),graph=graph,storylines=stories)
                        nodes=agent.run(alerts,[])
                    finally:
                        server.shutdown(); thread.join()
                self.assertTrue(set(expected.items()) <= {(i,t) for n in nodes for i in n.supporting_log_ids for t in n.tactic_ids})
                if name == 'remote':
                    self.assertTrue({i for n in nodes for i in n.supporting_log_ids} <=
                                    {*expected, 'pr-share', 'pr-service'})
                if name=='benign':
                    self.assertEqual(nodes,[])
