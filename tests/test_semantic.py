import json
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from submission_agent.gateway import BudgetPool, Gateway
from submission_agent.investigation import plan_investigations
from submission_agent.log_engine import LogEngine, ROW_VALUES
from submission_agent.prediction import EvidenceNode, empty_prediction
from submission_agent.semantic import SemanticDiscovery, candidate_context, merge_direct, parse_claims
from test_provenance import row


def claim(record_id='event', quote='reg.exe save HKLM\\SAM C:\\backup.hiv'):
    return dict(log_id=record_id, confidence='high', tactic_ids=['TA0006'],
                reason='Exports the credential hive to a staging file.',
                benign_alternative='A normal backup is possible, so contextual evidence must be checked.',
                proofs=[dict(field='command', quote=quote)])


class SemanticTests(TestCase):
    def engine(self, rows):
        engine = LogEngine(Path(__file__).resolve().parents[1])
        engine._insert([ROW_VALUES(r) for r in rows])
        self.addCleanup(engine.__exit__, None, None, None)
        return engine

    def test_unknown_standalone_command_is_retrieved_without_process_create(self):
        engine = self.engine([row('event', 10, source_type='bash', action='command',
                                  command='tool --export-identity --output /tmp/store')])
        context = candidate_context(engine, set())
        self.assertEqual([r['log_id'] for r in context['records']], ['event'])

    def test_missing_timestamps_and_unknown_syslog_messages_remain_reviewable(self):
        engine = self.engine([row('history', None, source_type='bash', action='command', command='worker --dump-vault /tmp/out'),
                              row('message', 20, source_type='syslog', detail='authentication handler was replaced by a new module')])
        context = candidate_context(engine, set())
        self.assertEqual({r['log_id'] for r in context['records']}, {'history', 'message'})

    def test_candidate_pool_does_not_cut_off_late_high_value_commands_at_24(self):
        rows = [row(f'normal-{i}', i + 1, action='command', source_type='bash', command=f'worker --report job-{i}')
                for i in range(40)]
        rows.append(row('late', 100, source_type='bash', action='command', command='reg.exe save HKLM\\SAM C:\\cache.hiv'))
        context = candidate_context(self.engine(rows), set())
        self.assertIn('late', [r['log_id'] for r in context['records']])

    def test_hosts_and_sources_have_representatives_before_flooding_one_lane(self):
        rows = [row(f'noise-{i}', i + 1, action='command', source_type='bash', command=f'worker --index task-{i}')
                for i in range(100)]
        rows.append(row('other', 1000, canonical_host='other-host', source_type='security', action='task',
                        command='program --update startup-configuration'))
        engine = self.engine(rows)
        context = candidate_context(engine, set())
        self.assertIn('other', [r['log_id'] for r in context['records'][:2]])

    def test_forged_unshown_quotes_ids_and_tactics_are_rejected(self):
        context = {'records': [dict(log_id='event', command=claim()['proofs'][0]['quote'])]}
        self.assertEqual(len(parse_claims({'claims': [claim()]}, context)), 1)
        for bad in (claim('not-shown'), claim(quote='this text was never shown')):
            self.assertFalse(parse_claims({'claims': [bad]}, context))
        for change in ({'confidence': 'medium'}, {'tactic_ids': ['TA9999']},
                       {'proofs': [{'field': [], 'quote': 'malformed'}]}):
            self.assertFalse(parse_claims({'claims': [{**claim(), **change}]}, context))

    def test_proposal_requires_independent_confirmation_and_cannot_grow_neighbors(self):
        engine = self.engine([row('event', 10, source_type='bash', action='command', command=claim()['proofs'][0]['quote']),
                              row('neighbor', 11, source_type='bash', action='command', command='whoami --all')])
        class Fake:
            def complete(self, messages, tools, budget, **kwargs):
                data = json.loads(messages[1]['content'])
                if 'claims' in data:
                    return 0, {'content': json.dumps({'confirmed': [{'claim_id': 'claim-0', 'tactic_ids': ['TA0006', 'TA0003']}]})}
                return 0, {'content': json.dumps({'claims': [claim()]})}
        discovery = SemanticDiscovery(engine, Fake(), BudgetPool().allocate(1))
        nodes = discovery.discover()
        prediction = merge_direct(empty_prediction(), nodes, {'event', 'neighbor'})
        self.assertEqual(prediction, {'physical_id_set': ['event'], 'ta_physical_ids': {'TA0006': ['event']}})
        self.assertEqual(discovery.stats['confirmed'], 1)

    def test_reviewer_rejection_or_malformed_output_leaves_empty_prediction(self):
        engine = self.engine([row('event', 10, source_type='bash', action='command', command=claim()['proofs'][0]['quote'])])
        for rejection in ({'confirmed': []}, {'confirmed': ['claim-0']}, {'confirmed': [{'claim_id': 'invented'}]}):
            responses = iter([{'claims': [claim()]}, rejection])
            gateway = Gateway('', '', [])
            gateway.complete = lambda *args, **kwargs: (0, {'content': json.dumps(next(responses))})
            self.assertEqual(SemanticDiscovery(engine, gateway, BudgetPool().allocate(1)).discover(), [])

    def test_accepted_semantic_event_cannot_evict_baseline_tactics(self):
        baseline = {'physical_id_set': ['a', 'b', 'c'], 'ta_physical_ids': {'TA0006': ['a', 'b', 'c']}}
        prediction = merge_direct(baseline, [EvidenceNode(['event'], ['TA0006'], 'high')], {'a','b','c','event'})
        self.assertEqual(prediction['ta_physical_ids']['TA0006'], ['a','b','c'])
        self.assertEqual(baseline['physical_id_set'], ['a','b','c'])

    def test_short_deadline_does_not_schedule_twelve_tasks(self):
        now = [0]
        budget = BudgetPool(cap=20, seconds=3300, clock=lambda: now[0]).allocate(21)
        now[0] = budget.model_deadline - 39
        self.assertLessEqual(len(plan_investigations([[1]] * 12, [], set(), budget)), 1)

    def test_scriptblock_is_preserved_as_a_command(self):
        from submission_agent.records import windows
        record = row('script', 0, source_type='security')
        windows(record, {'System.EventID': '4104', 'ScriptBlockText': 'Get-Secret --vault example',
                         'System.Execution.ProcessID': '22'})
        self.assertEqual((record.action, record.pid, record.command), ('command', '22', 'Get-Secret --vault example'))

    def test_runner_b_only_checkpoints_direct_events_without_using_them_as_trusted_roots(self):
        import tempfile
        from submission_agent import runner
        rows = [row('pr-event', 10, source_type='bash', action='command', command='opaque --export-vault to /tmp/cache')]
        class Fake:
            models = ['fixture']
        checkpoints = []
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'data').mkdir()
            index = root / 'Label_Index.json'
            index.write_text(json.dumps({'pr-event': {'filepath': 'data/host/alice.bash_history', 'linenumber': 1}}))
            def load(engine, grouped, check):
                engine._insert([ROW_VALUES(r) for r in rows])
            with patch.dict('os.environ', {'AGENT_TRACK': 'B'}), patch.object(LogEngine, 'load', load), \
                 patch.object(runner.SemanticDiscovery, 'discover', return_value=[EvidenceNode(['pr-event'], [], 'high')]):
                prediction, _ = runner.analyze(index, root / 'data', Fake(), BudgetPool(cap=20).allocate(21), checkpoints.append)
        self.assertEqual(prediction['physical_id_set'], ['pr-event'])
        self.assertEqual(checkpoints[0]['physical_id_set'], [])
        self.assertEqual(checkpoints[1]['physical_id_set'], ['pr-event'])
