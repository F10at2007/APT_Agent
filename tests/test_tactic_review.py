import json
from pathlib import Path
from unittest import TestCase
from unittest.mock import MagicMock

from submission_agent.detection import evaluate
from submission_agent.gateway import BudgetPool
from submission_agent.log_engine import LogEngine, ROW_VALUES
from submission_agent.records import LogRecord
from submission_agent.tactic_review import TacticReviewer, parse_claims, review_context


def row(log_id, ts, **fields):
    return LogRecord(log_id, 'host/ecar.json', 1, 'ecar', canonical_host='host', ts=ts, **fields)


class TacticReviewTests(TestCase):
    def fixture(self):
        root = row('root', 100, action='create', pid='10', image='C:/Service/agent.exe')
        setup = row('setup', 110, action='create', pid='11', ppid='10', parent=root.image,
                    image='C:/Service/maintenance.exe', command='maintenance.exe configure auth filter.dll')
        effect = row('auth-write', 111, action='registry', pid='11', image=setup.image,
                     target='HKLM/System/CurrentControlSet/Control/Lsa/Authentication Packages', detail='filter.dll')
        baseline = {'ta_physical_ids': {'TA0002': ['root']}, 'physical_id_set': ['root']}
        prediction = {'ta_physical_ids': {'TA0002': ['root', 'setup']}, 'physical_id_set': ['root', 'setup']}
        return [root, setup, effect], baseline, prediction

    def claim(self, tactic='TA0003', **overrides):
        return {**{'tactic_id': tactic, 'anchor_id': 'setup', 'confidence': 'high',
                   'reason': 'The instance registers a replacement authentication handler in system configuration.',
                   'proofs': [{'log_id': 'auth-write', 'field': 'target', 'quote': 'Authentication Packages'}]},
                **overrides}

    def run_review(self, records, baseline, prediction, responses):
        gateway = MagicMock()
        gateway.complete.side_effect = [(0, {'content': json.dumps(response)}) for response in responses]
        with LogEngine(Path('.')) as engine:
            engine._insert([ROW_VALUES(record) for record in records])
            result = TacticReviewer(engine, gateway, BudgetPool().allocate(1)).review(
                prediction, baseline, {r.log_id for r in records})
        return result, gateway

    def test_new_semantics_pass_without_legacy_keyword_match_and_without_new_physical_ids(self):
        records, baseline, prediction = self.fixture()
        self.assertNotIn('TA0003', evaluate(records[2], 1, 1).tactics)
        self.assertNotIn('TA0006', evaluate(records[2], 1, 1).tactics)
        result, gateway = self.run_review(records, baseline, prediction, [
            {'claims': [self.claim(), self.claim('TA0006')]},
            {'confirmed_ids': ['claim-0', 'claim-1']}])
        self.assertEqual(result['ta_physical_ids']['TA0003'], ['setup'])
        self.assertEqual(result['ta_physical_ids']['TA0006'], ['setup'])
        self.assertEqual(result['ta_physical_ids']['TA0002'], prediction['ta_physical_ids']['TA0002'])
        self.assertEqual(result['physical_id_set'], prediction['physical_id_set'])
        self.assertNotIn('auth-write', result['physical_id_set'])
        self.assertEqual(gateway.complete.call_count, 2)
        self.assertNotIn('TA0003', prediction['ta_physical_ids'])

    def test_second_assessment_can_reject_first_classification(self):
        records, baseline, prediction = self.fixture()
        result, gateway = self.run_review(records, baseline, prediction, [
            {'claims': [self.claim()]}, {'confirmed_ids': []}])
        self.assertIs(result, prediction)
        self.assertEqual(gateway.complete.call_count, 2)

    def test_reviewed_anchor_outranks_model_candidates_but_never_displaces_rule_anchor(self):
        records, baseline, prediction = self.fixture()
        for i in range(3):
            records.append(row(f'old-{i}', 101 + i, action='module', pid='10', image=records[0].image))
            prediction['physical_id_set'].append(f'old-{i}')
        baseline['physical_id_set'].append('old-0')
        baseline['ta_physical_ids']['TA0003'] = ['old-0']
        prediction['ta_physical_ids']['TA0003'] = ['old-0', 'old-1', 'old-2']
        result, _ = self.run_review(records, baseline, prediction, [
            {'claims': [self.claim()]}, {'confirmed_ids': ['claim-0']}])
        self.assertEqual(result['ta_physical_ids']['TA0003'], ['old-0', 'setup', 'old-1'])

    def test_malformed_or_unavailable_response_retains_checkpoint(self):
        records, baseline, prediction = self.fixture()
        for response in ({}, {'claims': 'bad'}, {'claims': [self.claim(confidence='medium')]}):
            result, gateway = self.run_review(records, baseline, prediction, [response])
            self.assertIs(result, prediction)
            self.assertEqual(gateway.complete.call_count, 1)

    def test_bare_launches_and_read_only_query_do_not_invent_advanced_tactics(self):
        records, baseline, prediction = self.fixture()
        records = records[:2]
        for command in ('/opt/opaque', 'show configuration', 'maintenance.exe'):
            records[1].command = command
            result, gateway = self.run_review(records, baseline, prediction, [])
            self.assertIs(result, prediction)
            gateway.complete.assert_not_called()

    def test_unknown_anchor_context_only_anchor_and_invented_quote_are_rejected(self):
        records, baseline, prediction = self.fixture()
        with LogEngine(Path('.')) as engine:
            engine._insert([ROW_VALUES(record) for record in records])
            context = review_context(engine, prediction, baseline, lambda: None)
        for claim in (self.claim(anchor_id='unknown'), self.claim(anchor_id='auth-write'),
                      self.claim(tactic_id='TA9999'),
                      self.claim(proofs=[{'log_id': 'auth-write', 'field': 'target', 'quote': 'imaginary boot hook'}]),
                      self.claim(proofs=[{'log_id': 'auth-write', 'field': 'action', 'quote': 'registry'}])):
            self.assertEqual(parse_claims({'claims': [claim]}, context), [])

    def test_same_pid_same_image_after_reuse_has_separate_instance_and_cannot_supply_proof(self):
        records, baseline, prediction = self.fixture()
        reused = row('reused', 200, action='create', pid='11', image=records[1].image,
                     command=records[1].command)
        later = row('later-write', 201, action='registry', pid='11', image=reused.image,
                    target=records[2].target, detail='other.dll')
        records.extend([row('stop', 120, action='terminate', pid='11', image=reused.image), reused, later])
        prediction['physical_id_set'].append('reused')
        with LogEngine(Path('.')) as engine:
            engine._insert([ROW_VALUES(record) for record in records])
            context = review_context(engine, prediction, baseline, lambda: None)
        mapped = {record['log_id']: record for record in context['records']}
        self.assertEqual(mapped['auth-write']['instance_id'], 'setup')
        self.assertEqual(mapped['later-write']['instance_id'], 'reused')
        claim = self.claim(proofs=[{'log_id': 'later-write', 'field': 'target', 'quote': 'Authentication Packages'}])
        self.assertEqual(parse_claims({'claims': [claim]}, context), [])

    def test_evidence_from_another_host_or_source_is_not_collected_by_pid(self):
        records, baseline, prediction = self.fixture()
        records[2].canonical_host = 'other'
        with LogEngine(Path('.')) as engine:
            engine._insert([ROW_VALUES(record) for record in records])
            context = review_context(engine, prediction, baseline, lambda: None)
        self.assertNotIn('auth-write', {record['log_id'] for record in context['records']})

    def test_forged_verifier_ids_cannot_add_unproposed_tactics(self):
        records, baseline, prediction = self.fixture()
        result, _ = self.run_review(records, baseline, prediction, [
            {'claims': [self.claim()]}, {'confirmed_ids': ['claim-999', {'tactic_id': 'TA0006'}]}])
        self.assertIs(result, prediction)

    def test_deadline_exhaustion_never_starts_optional_model_calls(self):
        engine, gateway, budget = MagicMock(), MagicMock(), MagicMock()
        budget.remaining_time.return_value = 0
        _, baseline, prediction = self.fixture()
        self.assertIs(TacticReviewer(engine, gateway, budget).review(prediction, baseline, set()), prediction)
        gateway.complete.assert_not_called()
        engine.by_ids.assert_not_called()
