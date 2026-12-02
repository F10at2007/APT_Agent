import json
from pathlib import Path
from unittest import TestCase
from unittest.mock import MagicMock

from submission_agent.agent import APTHunterAgent
from submission_agent.attack_taxonomy import TACTIC_NAMES
from submission_agent.evidence import bootstrap_modules, interactive_support, planted_resources
from submission_agent.detection import evaluate
from submission_agent.gateway import BudgetPool, Gateway, parse_models
from submission_agent.log_engine import LogEngine, ROW_VALUES
from submission_agent.records import HostAliases, LogRecord, parse


def record(log_id, ts, *, source='ecar', **fields):
    return LogRecord(log_id, 'node/ecar.json', 1, source, host='node', canonical_host='node', ts=ts, **fields)


class ToolContractTests(TestCase):
    def test_observed_host_session_and_filter_pivots_resolve(self):
        anchor = record('known', 100, action='create', pid='10', session_id='77', image='/bin/bash')
        child = record('child', 101, action='create', pid='11', session_id='77', image='/opt/worker')
        engine = MagicMock()
        engine.session_timeline.return_value = [child]
        engine.host_activity.return_value = [child]
        engine.related.return_value = [child]
        agent = APTHunterAgent(engine, Gateway('', '', []), BudgetPool().allocate(1))
        for arguments in ({'anchor': 'session:77', 'mode': 'session'},
                          {'mode': 'session', 'filters': {'canonical_host': 'node', 'session_id': '77'}},
                          {'anchor': 'node', 'mode': 'host_activity'},
                          {'filters': {'pid': '100'}}):
            seen = {anchor.log_id: anchor}
            result = agent._inspect(arguments, seen)
            self.assertEqual([item['log_id'] for item in result], ['child'])
            self.assertIn('child', seen)
        self.assertEqual(engine.related.call_args.args[0], anchor)

    def test_unknown_or_conflicting_host_never_queries_other_host(self):
        anchor = record('known', 100, action='create', pid='10')
        engine = MagicMock()
        agent = APTHunterAgent(engine, Gateway('', '', []), BudgetPool().allocate(1))
        for arguments in ({'anchor': 'unobserved', 'mode': 'host_activity'},
                          {'anchor': 'known', 'filters': {'canonical_host': 'unobserved'}},
                          {'filters': {'canonical_host': 'unobserved'}}):
            self.assertIn('error', agent._inspect(arguments, {'known': anchor}))
        engine.related.assert_not_called()
        engine.host_activity.assert_not_called()

    def test_new_enterprise_tactic_is_named(self):
        self.assertEqual(TACTIC_NAMES['TA0112'], 'Defense Impairment')
        alert = evaluate(record('clear', 100, action='clear_log'), 1, 1)
        self.assertEqual(alert.tactics, ('TA0112',))

    def test_logind_session_identity_is_parsed(self):
        value = parse('s', Path('node/syslog.log'), 1, 'syslog',
                      '<86>1 2024-05-30T12:00:00Z node systemd-logind 42 - - New session 77 of user alex.smith.',
                      HostAliases(['node']), 1717000000)
        self.assertEqual((value.action, value.session_id, value.user), ('session_open', '77', 'alex.smith'))

    def test_truncated_reply_retries_with_larger_output_not_identical_request(self):
        requests = []
        def send(body, timeout):
            requests.append(dict(body))
            return {'usage': {'prompt_tokens': 100, 'completion_tokens': 20},
                    'choices': [{'finish_reason': 'length' if len(requests) == 1 else 'stop',
                                 'message': {'content': '' if len(requests) == 1 else '{"nodes":[]}'}}]}
        gateway = Gateway('https://example.test', 'test', parse_models('deepseek-v4.1-flash'), send=send)
        budget = BudgetPool().allocate(1)
        self.assertIsNotNone(gateway.complete([], [], budget, json_mode=True))
        self.assertEqual([request['max_tokens'] for request in requests], [3000, 6000])
        self.assertEqual(budget.counters.truncated_responses, 1)
        self.assertEqual(budget.counters.calls, 2)


class CausalSupportTests(TestCase):
    def test_bootstrap_bridges_only_verified_creation_mirrors(self):
        start = record('start', 100, source='sysmon', action='create', pid='20',
                       image='C:/Temp/loader.exe', command='loader.exe /x')
        mirror = record('mirror', 100.2, action='create', pid='20', image=start.image, command=start.command)
        common = record('common', 101, action='module', pid='20', image=start.image, target='C:/Windows/runtime.dll')
        payload = record('payload', 202, source='sysmon', action='module', pid='20', image=start.image, target='C:/Temp/payload.dll')
        with LogEngine(Path('.')) as engine:
            engine._insert([ROW_VALUES(row) for row in (start, mirror, common, payload)])
            self.assertEqual({row.log_id for row in bootstrap_modules(engine, payload)}, {'common'})
            engine.db.execute("UPDATE logs SET command = 'unrelated.exe' WHERE log_id = 'mirror'")
            self.assertEqual(bootstrap_modules(engine, payload), [])

    def test_bootstrap_keeps_bounded_delayed_runtime_load_and_rejects_high_volume(self):
        start = record('start', 100, action='create', pid='20', image='/tmp/loader')
        payload = record('payload', 120, action='module', pid='20', image=start.image, target='/tmp/payload.so')
        runtime = record('runtime', 145, action='module', pid='20', image=start.image, target='/lib/runtime.so')
        late = record('late', 190, action='module', pid='20', image=start.image, target='/lib/later.so')
        with LogEngine(Path('.')) as engine:
            engine._insert([ROW_VALUES(row) for row in (start, payload, runtime, late)])
            self.assertEqual({row.log_id for row in bootstrap_modules(engine, payload)}, {'payload', 'runtime'})
            engine._insert([ROW_VALUES(record(f'noise-{i}', 130 + i, action='module', pid='20',
                                              image=start.image, target=f'/lib/{i}.so')) for i in range(7)])
            self.assertEqual(bootstrap_modules(engine, payload), [])

    def test_bootstrap_stops_at_pid_reuse(self):
        start = record('start', 100, action='create', pid='20', image='/tmp/loader')
        common = record('common', 101, action='module', pid='20', image=start.image, target='/lib/common.so')
        payload = record('payload', 102, action='module', pid='20', image=start.image, target='/tmp/payload.so')
        reuse = record('reuse', 103, action='create', pid='20', image=start.image)
        unrelated = record('unrelated', 104, action='module', pid='20', image=start.image, target='/lib/next.so')
        with LogEngine(Path('.')) as engine:
            engine._insert([ROW_VALUES(row) for row in (start, common, payload, reuse, unrelated)])
            self.assertEqual({row.log_id for row in bootstrap_modules(engine, payload)}, {'common', 'payload'})

    def test_planted_resource_requires_exact_file_writer_job_and_live_reader(self):
        writer = record('writer', 100, action='create', pid='10', ppid='8', image='C:/Windows/cmd.exe',
                        parent='C:/Windows/services.exe', user='SYSTEM')
        creator = record('creator', 110, action='create', pid='11', ppid='8', image=writer.image,
                         parent=writer.parent, user='SYSTEM')
        write = record('write', 111, action='file_write', pid='11', image=writer.image,
                       target='C:/Windows/Resources/opaque.dat')
        compromised = record('compromised', 120, action='create', pid='20', image='C:/Windows/service.exe')
        read = record('read', 122, action='read', pid='20', image=compromised.image, target=write.target)
        with LogEngine(Path('.')) as engine:
            engine._insert([ROW_VALUES(row) for row in (writer, creator, write, compromised, read)])
            self.assertEqual([[row.log_id for row in group] for group in planted_resources(engine, writer, compromised)],
                             [['creator', 'write', 'read']])
            engine.db.execute("UPDATE logs SET ppid = '99' WHERE log_id = 'creator'")
            self.assertEqual(planted_resources(engine, writer, compromised), [])
            engine.db.execute("UPDATE logs SET ppid = '8' WHERE log_id = 'creator'")
            engine._insert([ROW_VALUES(record('reuse', 121, action='create', pid='20', image=compromised.image))])
            self.assertEqual(planted_resources(engine, writer, compromised), [])

    def test_interactive_ancestry_requires_matching_session_and_unique_login(self):
        identity = dict(session_id='77', logon_id='L', user='alex')
        login = record('login', 99, action='login', **identity)
        pam = record('pam', 99.2, source='syslog', action='login', user='alex')
        session = record('session', 99.4, source='syslog', action='session_open', session_id='77', user='alex')
        systemd = record('user-systemd', 100, action='create', pid='10', ppid='1',
                         image='/usr/lib/systemd/systemd', command='systemd --user', **identity)
        entry = record('entry', 101, action='create', pid='11', ppid='10', image='/bin/login', parent=systemd.image, **identity)
        shell = record('shell', 102, action='create', pid='12', ppid='11', image='/bin/bash', parent=entry.image, **identity)
        child = record('child', 103, action='create', pid='13', ppid='12', image='/opt/client', parent=shell.image, **identity)
        foreign = record('foreign', 99.3, source='syslog', action='session_open', session_id='other', user='alex')
        with LogEngine(Path('.')) as engine:
            engine._insert([ROW_VALUES(row) for row in (login, pam, session, systemd, entry, shell, child, foreign)])
            ids = {row.log_id for row in interactive_support(engine, [child])}
            self.assertEqual(ids, {'child', 'shell', 'entry', 'user-systemd', 'login', 'pam', 'session'})
            engine.db.execute("UPDATE logs SET session_id = 'other' WHERE log_id = 'shell'")
            self.assertEqual(interactive_support(engine, [child]), [])
