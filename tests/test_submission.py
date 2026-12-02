from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from contextlib import redirect_stderr
from io import StringIO
import json
import os
from pathlib import Path
import re
import tempfile
from threading import Thread
from unittest import TestCase
from unittest.mock import patch

import httpx

from submission_agent.agent import APTHunterAgent, read_nodes, render
from submission_agent.corroboration import expand, same_action, unique_termination
from submission_agent.detection import Alert
from submission_agent.gateway import ALL_EFFORTS, BudgetPool, Gateway, contest_budget, parse_models
from submission_agent.log_engine import LogEngine, ROW_VALUES
from submission_agent.orchestrator import cluster_alerts
from submission_agent.prediction import EvidenceNode, build_prediction, empty_prediction, validate_prediction
from submission_agent.records import HostAliases, LogRecord, file_records, grouped_index, parse, source_type
from submission_agent.runner import main
from submission_agent.signals import PRECEDING_LOGIN, strong_signals

TRAIN = Path(__file__).resolve().parents[1] / "data" / "train"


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
        stop = row("stop", "ecar", ts=44000, action="terminate", pid="42", image=start.image)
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
                result = build_prediction(engine, [EvidenceNode(list(log_ids), ["TA0001", "TA0002", "TA0011"],
                                                                 "high")], {}, ids, c2_signal_ids=trusted)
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
                ["pr-0","pr-1","pr-2","pr-3","pr-3","pr-fake"], ["TA0002","TA0112"], "high")], scores, ids)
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
        self.assertEqual(read_nodes(content, ids), [EvidenceNode(["pr-0"], ["TA0112"], "high")])


class BudgetTests(TestCase):
    def test_model_priority_and_effort(self):
        names = ["deepseek-v4-pro","glm-5.3","glm-5.3-flash","hy4-flash","deepseek-v4.1-flash","hy4"]
        models = parse_models(json.dumps(names))
        self.assertEqual([item.name for item in models],
                         ["deepseek-v4.1-flash","hy4-flash","glm-5.3-flash","hy4","glm-5.3"])
        with patch.dict(os.environ, {"ALLOW_CUSTOM_MODEL": "0"}):
            self.assertEqual(parse_models('["deepseek-v4-pro"]'), [])
        self.assertEqual(parse_models("glm-5.3")[0].effort, "low")
        self.assertEqual(parse_models('"deepseek-v4.1-flash"')[0].effort, "none")
        self.assertTrue(all(model.effort in model.supported_efforts for model in models))
        self.assertNotIn("none", models[2].supported_efforts)
        self.assertEqual(models[0].supported_efforts, ALL_EFFORTS)

    def test_dynamic_pool_and_exhaustion(self):
        now = [0.]
        pool = BudgetPool(clock=lambda: now[0])
        first = pool.allocate(21)
        self.assertAlmostEqual(first.cap, 3/21)
        self.assertAlmostEqual(first.deadline, 3300/21)
        pool.spent = 2.5
        now[0] = 3200
        second = pool.allocate(10)
        self.assertAlmostEqual(second.cap, .05)
        self.assertAlmostEqual(second.remaining_time(), 10)
        self.assertFalse(second.admits(.051))
        now[0] = 3300
        self.assertFalse(second.admits(0))

    def test_track_budget_defaults_caps_and_invalid_values(self):
        for track, limit in (("A", 3.0), ("B", 20.0)):
            for raw, expected in ((None, limit), ("999", limit), ("1.5", 1.5),
                                  ("0", 0), ("nan", limit), ("-1", limit), ("bad", limit)):
                with self.subTest(track=track, raw=raw), patch.dict(os.environ, {}, clear=True):
                    os.environ["AGENT_TRACK"] = track
                    if raw is not None:
                        os.environ["AGENT_BUDGET_CNY"] = raw
                    self.assertEqual(contest_budget(), expected)
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(contest_budget(), 3.0)
        with patch.dict(os.environ, {"AGENT_TRACK": "unknown"}):
            with self.assertRaises(ValueError):
                contest_budget()

    def test_b_runner_uses_twenty_cny_pool(self):
        from submission_agent import runner as runner_mod
        caps = []

        def analyze(index, data_dir, gateway, budget, checkpoint):
            caps.append(budget.pool.cap)
            return empty_prediction(), 0

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            scenario = root / "data" / "sample"
            scenario.mkdir(parents=True)
            (scenario / "Label_Index.json").write_text('{}', encoding='utf-8')
            with patch.dict(os.environ, {"DATA_PATH": str(root / "data"),
                                         "ANSWER_PATH": str(root / "answers"), "OPENAI_MODEL": "[]",
                                         "AGENT_TRACK": "B", "AGENT_BUDGET_CNY": "999"}), \
                    patch.object(runner_mod, "analyze", side_effect=analyze):
                self.assertEqual(main(), 0)
            self.assertTrue((root / "answers" / "done.txt").is_file())
        self.assertEqual(caps, [20.0])

    def test_429_502_retry_switch_and_usage(self):
        requests, waits = [], []
        statuses = iter((429, 502, 200))
        def sender(body, timeout):
            requests.append(body)
            status = next(statuses)
            if status != 200:
                request = httpx.Request("POST", "https://example.test")
                raise httpx.HTTPStatusError("gateway failure", request=request,
                                             response=httpx.Response(status, request=request))
            return {"usage":{"prompt_tokens":100,"completion_tokens":60},
                    "choices":[{"message":{"content":"{}"}}]}
        gateway = Gateway("https://example.test/v1", "test", parse_models('["glm-5.3-flash","hy4-flash"]'),
                          send=sender, sleep=waits.append)
        budget = BudgetPool().allocate(21)
        self.assertEqual(gateway.complete([], [], budget)[0], 1)
        self.assertEqual(waits, [.5])
        self.assertEqual([request["model"] for request in requests], ["hy4-flash","hy4-flash","glm-5.3-flash"])
        self.assertTrue(all("thinking" not in request and request["reasoning_effort"] == "low" for request in requests))
        self.assertEqual((budget.counters.calls, budget.counters.failed_requests, budget.counters.prompt,
                          budget.counters.completion), (3, 2, 100, 60))
        self.assertGreater(budget.counters.estimated_prompt, 0)
        self.assertIsNone(gateway.complete([], [], BudgetPool(cap=0).allocate(1)))

    def test_function_call_then_confirm_known_id(self):
        anchor = row("pr-a", "ecar", ts=100, action="create", pid="10")
        responses = iter((
            {"tool_calls":[{"id":"test-1","type":"function",
                            "function":{"name":"inspect_logs","arguments":'{"ids":["pr-a"],"include_raw":false}'}}]},
            {"content":json.dumps({"nodes":[{"verdict":"malicious","confidence":"high",
                        "tactic_ids":["TA0002"],"supporting_log_ids":["pr-a","pr-forged"]}]})},
        ))
        def sender(body, timeout):
            if body["messages"][-1]["role"] == "tool":
                self.assertIn("pr-a", body["messages"][-1]["content"])
            return {"choices":[{"message":next(responses)}]}
        gateway = Gateway("https://example.test", "test", parse_models("hy4-flash"), send=sender)
        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(anchor)])
            agent = APTHunterAgent(engine, gateway, BudgetPool().allocate(21))
            self.assertEqual(agent.investigate([Alert(anchor, 8, ("TA0002",), ("test signal",))]),
                             [EvidenceNode(["pr-a"], ["TA0002"], "high")])

    def test_local_http_gateway_and_runner_end_to_end(self):
        expected = "pr-one"
        requests = []

        class Stub(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                requests.append((self.path, payload))
                if len(requests) <= 2:
                    mode = "process_tree" if len(requests) == 1 else "host_activity"
                    message = {"tool_calls":[{"id":mode,"type":"function","function":{
                        "name":"inspect_logs", "arguments":json.dumps({
                            "anchor":expected, "mode":mode, "window_seconds":120})}}]}
                else:
                    nodes = [{"verdict":"malicious", "confidence":"high",
                              "tactic_ids":["TA0002","TA0112","TA0002"],
                              "supporting_log_ids":[log_id, log_id, "pr-invented"]}
                             for log_id in (expected, "pr-child", "pr-other", "pr-later")]
                    message = {"content":json.dumps({"nodes":nodes})}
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
                            "properties":{"image_path":image,
                                          "parent_image_path":dict((r[2], r[4]) for r in records).get(ppid, ''),
                                          "command_line":"wevtutil cl Security" if log_id == expected else ''}}) + "\n"
                             for log_id, offset, pid, ppid, image in records), encoding="utf-8")
            mirror = path.parent / "sysmon.xml"
            mirror.write_text(
                '<Event><System><EventID>1</EventID><TimeCreated SystemTime="2023-11-14T22:13:22Z"/>'
                '<Computer>endpoint</Computer></System><EventData><Data Name="ProcessId">11</Data>'
                '<Data Name="Image">/bin/bash</Data></EventData></Event>', encoding="utf-8")
            index = {record[0]:{"filepath":"data/endpoint/ecar.json","linenumber":line}
                     for line, record in enumerate(records, 1)}
            index["pr-mirror"] = {"filepath":"data/endpoint/sysmon.xml","linenumber":1}
            (directory / "Label_Index.json").write_text(json.dumps(index), encoding="utf-8")
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with patch.dict(os.environ, {"DATA_PATH":str(root / "data"), "ANSWER_PATH":str(root / "answer"),
                                             "OPENAI_BASE_URL":f"http://127.0.0.1:{server.server_port}/v1",
                                             "OPENAI_API_KEY":"test-only", "OPENAI_MODEL":'["glm-5.3-flash"]',
                                             "AGENT_TIME_SECONDS":"60", "AGENT_BUDGET_CNY":"3"}):
                    stderr = StringIO()
                    with redirect_stderr(stderr):
                        self.assertEqual(main(), 0)
            finally:
                server.shutdown()
                thread.join()
            result = json.loads((root / "answer/sample/predict.json").read_text(encoding="utf-8"))
        validate_prediction(result, set(index))
        self.assertEqual(set(result["physical_id_set"]), set(index) - {'pr-other'})
        self.assertEqual(set(result["ta_physical_ids"]), {"TA0002", "TA0112"})
        self.assertTrue(all(1 <= len(ids) == len(set(ids)) <= 3 for ids in result["ta_physical_ids"].values()))
        self.assertEqual(len(requests), 3)
        first = json.loads(requests[0][1]["messages"][1]["content"])
        self.assertTrue({"pr-child", "pr-other", "pr-later"} <= {record["log_id"] for record in first["context"]})
        self.assertIn("pr-child", requests[1][1]["messages"][-1]["content"])
        self.assertIn("pr-other", requests[2][1]["messages"][-1]["content"])
        self.assertIn("calls=3 failed_calls=0 prompt_tokens=900 completion_tokens=150", stderr.getvalue())
        self.assertIn("cost_cny=0.001140", stderr.getvalue())
        for route, body in requests:
            self.assertEqual(route, "/v1/chat/completions")
            self.assertEqual(body["reasoning_effort"], "low")
            self.assertNotIn("thinking", body)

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
            self.assertLessEqual(budget.pool.cap, 3.0)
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
                                         'OPENAI_MODEL': '[]', 'AGENT_BUDGET_CNY': '999', 'AGENT_TRACK': 'A'}), \
                    patch.object(runner_mod, 'analyze', side_effect=fail_late):
                self.assertEqual(main(), 1)
            self.assertEqual(json.loads((answer / 'sample' / 'predict.json').read_text()), fallback)
            self.assertTrue((answer / 'done.txt').is_file())

    def test_model_exception_preserves_rules_and_publishes_before_investigation(self):
        from submission_agent import runner as runner_mod
        anchor = row('pr-real', 'ecar', ts=100, action='create', pid='11')
        fallback = {'ta_physical_ids': {'TA0002': ['pr-real']}, 'physical_id_set': ['pr-real']}
        checkpoints = []

        def investigate(cluster):
            self.assertEqual(checkpoints, [fallback])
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
                agent.return_value.investigate.side_effect = investigate
                result, count = runner_mod.analyze(index, root / 'data',
                    Gateway('https://example.test', 'k', parse_models('hy4-flash')),
                    BudgetPool().allocate(1), checkpoints.append)
            self.assertEqual((result, count), (fallback, 1))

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
            {"content": 'Analysis complete.\n```json\n{"nodes":[{"verdict":"malicious","confidence":"high","tactic_ids":["TA0002"],"supporting_log_ids":["pr-a"]}]}\n```\nDone.'},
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
            self.assertEqual(agent.investigate([Alert(anchor, 8, ("TA0002",), ("test",))]),
                             [EvidenceNode(["pr-a"], ["TA0002"], "high")])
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
            evidence = {"verdict": "malicious", "confidence": "high", "tactic_ids": ["TA0102"],
                        "supporting_log_ids": ["last"]}
            return 0, {"content": json.dumps({"nodes": [evidence]})}

        with LogEngine(Path(".")) as engine:
            engine._insert([ROW_VALUES(record) for record in records])
            sessions = engine.host_rare_sessions(daemon, per_session=2)
            self.assertEqual(len(sessions), 1)
            session = sessions[0]
            self.assertEqual((session["session_key"], session["user"], session["event_count"]), ("session:50", "alex", 3))
            self.assertEqual((session["start_ts"], session["end_ts"]), (991, 1010))
            self.assertEqual([r.log_id for r in session["rows"]], ["login", "first"])
            self.assertFalse(engine.host_rare_sessions(row("sensor", "zeek_ssl", ts=1000)))
            agent = APTHunterAgent(engine, Gateway("", "", []), BudgetPool().allocate(1))
            agent.gateway.complete = capture
            with patch.object(engine, "process_tree") as tree:
                nodes = agent.investigate([Alert(daemon, 10, (), ()), Alert(flow, 11, (), ())])
                tree.assert_not_called()
            self.assertEqual(nodes, [EvidenceNode(["last"], ["TA0102"], "high")])
            initial = captured[0]
            self.assertEqual([r["log_id"] for r in initial["rare_sessions"][0]["rows"]], ["login", "first", "last"])
            self.assertLessEqual(len(initial["context"]) + len(initial["rare_sessions"][0]["rows"]), 24)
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

    def test_runner_investigates_independent_plausible_clusters_after_strong_cluster(self):
        from submission_agent import runner as runner_mod
        strong_row = row("pr-strong", "ecar", ts=100, action="create", pid="11")
        weak_row = row("pr-weak", "ecar", ts=500, action="create", pid="22")
        weak_row.canonical_host = "other.lab"
        seen_clusters = []

        class StubAgent:
            def __init__(self, engine, gateway, budget):
                pass
            def investigate(self, cluster):
                seen_clusters.append([a.row.log_id for a in cluster])
                return []

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "data").mkdir()
            (root / "Label_Index.json").write_text(json.dumps({
                "pr-strong": {"filepath": "data/a/ecar.json", "linenumber": 1},
                "pr-weak": {"filepath": "data/b/ecar.json", "linenumber": 1},
            }), encoding="utf-8")
            with patch.object(runner_mod, "LogEngine") as mock_engine, \
                 patch.object(runner_mod, "detect", return_value=[Alert(weak_row, 8, ("TA0002",), ("weak",)), Alert(strong_row, 10, ("TA0002",), ("strong",))]), \
                 patch.object(runner_mod, "strong_signals", return_value=[Alert(strong_row, 11, ("TA0002",), ("strong",))]), \
                 patch.object(runner_mod, "APTHunterAgent", StubAgent):
                mock_engine.return_value.__enter__.return_value.by_ids.return_value = []
                gw = Gateway("https://example.test", "k", parse_models("hy4-flash"))
                runner_mod.analyze(root / "Label_Index.json", root / "data", gw, BudgetPool().allocate(1))
        self.assertEqual(seen_clusters, [["pr-strong"], ["pr-weak"]])
