from pathlib import Path
from unittest import TestCase

from submission_agent.log_engine import LogEngine, ROW_VALUES
from submission_agent.merging import merge_prediction
from submission_agent.prediction import EvidenceNode
from submission_agent.records import LogRecord


def row(log_id, ts, **fields):
    return LogRecord(log_id, 'host/ecar.json', 1, fields.pop('source_type', 'ecar'),
                     canonical_host=fields.pop('canonical_host', 'host'), ts=ts, **fields)


def node(*ids, tactics=('TA0002',)):
    return EvidenceNode(list(ids), list(tactics), 'high')


def baseline(*ids, tactics=None):
    return {'physical_id_set': list(ids), 'ta_physical_ids': tactics or {}}


class MergeTests(TestCase):
    def merge(self, records, nodes, checkpoint, scores=None):
        with LogEngine(Path('.')) as engine:
            engine._insert([ROW_VALUES(record) for record in records])
            return merge_prediction(engine, nodes, checkpoint, scores or {}, {r.log_id for r in records})

    def test_same_host_and_model_confidence_do_not_establish_process_relation(self):
        root = row('root', 100, action='create', pid='10', image='/opt/service')
        admin = row('admin', 110, action='create', pid='20', image='C:/Windows/powershell.exe',
                    command='powershell Invoke-Command -ComputerName server { Get-Service }')
        stop = row('stop', 111, action='terminate', pid='20', image=admin.image)
        other = row('other', 110, canonical_host='other', action='create', pid='10', image=root.image)
        result = self.merge([root, admin, stop, other], [node('root', 'admin', 'other')], baseline('root'))
        self.assertEqual(result['physical_id_set'], ['root'])

    def test_new_pid_instance_and_conflicting_session_do_not_inherit_compromise(self):
        root = row('root', 100, action='create', pid='10', image='/opt/service', session_id='7')
        stop = row('stop', 101, action='terminate', pid='10', image=root.image)
        reused = row('reuse', 105, action='create', pid='10', image=root.image)
        effect = row('effect', 110, action='file_write', pid='10', image=root.image, target='/tmp/a.ps1')
        child = row('child', 100.5, action='create', pid='11', ppid='10', image='/opt/child',
                    parent=root.image, session_id='8')
        result = self.merge([root, stop, reused, effect, child], [node('effect', 'child')], baseline('root'))
        self.assertEqual(result['physical_id_set'], ['root'])

    def test_independent_strong_roots_and_live_descendants_remain_eligible(self):
        first = row('first', 100, action='create', pid='10', image='/opt/one')
        second = row('second', 100, canonical_host='other', action='create', pid='20', image='/opt/two')
        child = row('child', 110, canonical_host='other', action='create', pid='21', ppid='20',
                    image='/opt/child', parent=second.image)
        result = self.merge([first, second, child], [node('child')], baseline('first', 'second'))
        self.assertEqual(set(result['physical_id_set']), {'first', 'second', 'child'})

    def test_tactic_is_checked_per_record_before_expansion(self):
        start = row('start', 100, action='create', pid='10', image='/tmp/loader')
        module = row('module', 101, action='module', pid='10', image=start.image, target='/tmp/plugin.so')
        stop = row('stop', 102, action='terminate', pid='10', image=start.image)
        result = self.merge([start, module, stop], [node('start', 'module', tactics=('TA0002', 'TA0005', 'TA0006'))],
                            baseline('start'))
        self.assertEqual(set(result['physical_id_set']), {'start', 'module', 'stop'})
        self.assertEqual(result['ta_physical_ids']['TA0005'], ['module'])
        self.assertNotIn('TA0006', result['ta_physical_ids'])
        self.assertIn('start', result['ta_physical_ids']['TA0002'])

    def test_rule_tactic_evidence_cannot_be_evicted_by_high_scoring_model_records(self):
        start = row('start', 100, action='create', pid='10', image='/opt/service')
        proof = row('proof', 101, action='module', pid='10', image=start.image, target='/tmp/plugin.so')
        extra = [row(f'new-{i}', 102 + i, action='module', pid='10', image=start.image,
                     target=f'/tmp/extension-{i}.so') for i in range(4)]
        checkpoint = baseline('start', 'proof', tactics={'TA0005': ['proof']})
        result = self.merge([start, proof, *extra], [node(*(r.log_id for r in extra), tactics=('TA0005',))],
                            checkpoint, {r.log_id: 100 for r in extra})
        self.assertEqual(result['ta_physical_ids']['TA0005'][0], 'proof')
        self.assertEqual(checkpoint, baseline('start', 'proof', tactics={'TA0005': ['proof']}))

    def test_no_trusted_roots_means_model_self_assertion_cannot_create_a_chain(self):
        record = row('proposal', 100, action='create', pid='10', image='/tmp/novel')
        self.assertEqual(self.merge([record], [node('proposal')], baseline()), baseline())

    def test_common_tool_in_proven_process_tree_is_not_rejected_by_name(self):
        root = row('root', 100, action='create', pid='10', image='/opt/compromised')
        child = row('child', 101, action='create', pid='11', ppid='10',
                    image='/bin/ls', parent=root.image)
        result = self.merge([root, child], [node('child')], baseline('root'))
        self.assertEqual(set(result['physical_id_set']), {'root', 'child'})

    def interactive_records(self):
        identity = dict(session_id='77', logon_id='L', user='alex')
        root = row('daemon', 200, action='create', pid='90', image='/opt/service')
        login = row('login', 99, action='login', **identity)
        pam = row('pam', 99.2, source_type='syslog', action='login', user='alex')
        entry = row('entry', 100, action='create', pid='10', ppid='1', image='/bin/login', **identity)
        shell = row('shell', 101, action='create', pid='11', ppid='10', image='/bin/bash', parent=entry.image, **identity)
        first = row('first', 150, action='create', pid='12', ppid='11', image='/opt/private/client', parent=shell.image, **identity)
        second = row('second', 160, action='create', pid='13', ppid='11', image='/opt/private/reader', parent=shell.image, **identity)
        routine = row('routine', 170, action='create', pid='14', ppid='11', image='/bin/ls', parent=shell.image, **identity)
        return [root, login, pam, entry, shell, first, second, routine]

    def test_new_interactive_tree_requires_multiple_rare_operations_and_corroborated_login(self):
        records = self.interactive_records()
        checkpoint = baseline('daemon')
        self.assertEqual(self.merge(records, [node('first')], checkpoint), checkpoint)
        result = self.merge(records, [node('first', 'second', 'routine')], checkpoint)
        self.assertEqual(set(result['physical_id_set']), {'daemon', 'login', 'pam', 'entry', 'shell', 'first', 'second'})
        without_pam = [record for record in records if record.log_id != 'pam']
        self.assertEqual(self.merge(without_pam, [node('first', 'second')], checkpoint), checkpoint)

    def test_conflicting_login_and_remote_endpoint_do_not_open_interactive_tree(self):
        records = self.interactive_records()
        next(record for record in records if record.log_id == 'login').session_id = 'other'
        checkpoint = baseline('daemon')
        self.assertEqual(self.merge(records, [node('first', 'second')], checkpoint), checkpoint)
        records = self.interactive_records()
        records[0].canonical_host = 'other'
        self.assertEqual(self.merge(records, [node('first', 'second')], checkpoint), checkpoint)
