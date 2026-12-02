from pathlib import Path
from unittest import TestCase

from submission_agent.log_engine import LogEngine, ROW_VALUES
from submission_agent.merging import merge_prediction
from submission_agent.prediction import EvidenceNode
from submission_agent.records import LogRecord
from submission_agent.session_gaps import between_confirmed_executions, config_query


def row(log_id, ts, **fields):
    return LogRecord(log_id, 'host/ecar.json', 1, fields.pop('source_type', 'ecar'),
                     canonical_host=fields.pop('canonical_host', 'host'), ts=ts,
                     user=fields.pop('user', 'alex'), session_id=fields.pop('session_id', '77'),
                     logon_id=fields.pop('logon_id', 'L'), **fields)


class SessionGapTests(TestCase):
    def fixture(self):
        shell = row('shell', 100, action='create', pid='10', image='/bin/bash')
        first = row('first', 150, action='create', pid='11', ppid='10', image='/opt/opaque',
                    parent=shell.image, command='/opt/opaque')
        first_stop = row('first-stop', 155, action='terminate', pid='11', image=first.image)
        query = row('query', 170, action='create', pid='12', ppid='10', image='/usr/bin/display',
                    parent=shell.image, command='/usr/bin/display settings')
        query_stop = row('query-stop', 175, action='terminate', pid='12', image=query.image)
        repeat = row('repeat', 200, action='create', pid='13', ppid='10', image=first.image,
                     parent=shell.image, command=first.command)
        repeat_stop = row('repeat-stop', 205, action='terminate', pid='13', image=repeat.image)
        return [shell, first, first_stop, query, query_stop, repeat, repeat_stop]

    def gaps(self, records):
        with LogEngine(Path('.')) as engine:
            engine._insert([ROW_VALUES(record) for record in records])
            seeds = [record for record in records if record.log_id in {'first', 'repeat'}]
            return {record.log_id for record in between_confirmed_executions(engine, seeds)}

    def test_one_closed_query_between_two_confirmed_instances_is_recovered(self):
        self.assertEqual(self.gaps(self.fixture()), {'query', 'query-stop'})

    def test_extra_child_or_repeated_routine_query_makes_gap_ineligible(self):
        records = self.fixture()
        records.append(row('other-child', 180, action='create', pid='14', ppid='10',
                           parent='/bin/bash', image='/opt/other'))
        self.assertEqual(self.gaps(records), set())
        records = self.fixture()
        for i in range(3):
            records.append(row(f'routine-{i}', 300 + i, action='create', pid=str(20+i),
                               image=records[3].image, command=records[3].command, parent='/bin/bash'))
        self.assertEqual(self.gaps(records), set())

    def test_user_session_host_parent_or_command_conflict_rejects_candidate(self):
        for field, value in [('user', 'other'), ('session_id', 'other'), ('logon_id', 'other'),
                             ('canonical_host', 'other'), ('ppid', '999'), ('parent', '/bin/zsh'),
                             ('command', '/usr/bin/display settings; touch /tmp/payload')]:
            records = self.fixture()
            setattr(records[3], field, value)
            self.assertEqual(self.gaps(records), set(), (field, value))

    def test_missing_boundaries_and_long_interval_are_rejected(self):
        for omitted in ('first-stop', 'query-stop', 'repeat-stop', 'repeat'):
            records = [record for record in self.fixture() if record.log_id != omitted]
            self.assertEqual(self.gaps(records), set())
        records = self.fixture()
        records[5].ts = 800
        records[6].ts = 805
        self.assertEqual(self.gaps(records), set())

    def test_repeated_binary_with_different_case_sensitive_arguments_is_not_same_operation(self):
        records = self.fixture()
        records[1].command = '/opt/opaque --mode A'
        records[5].command = '/opt/opaque --mode a'
        self.assertEqual(self.gaps(records), set())

    def test_parent_pid_reuse_does_not_join_two_sessions(self):
        records = self.fixture()
        records.extend([row('shell-stop', 160, action='terminate', pid='10', image='/bin/bash'),
                        row('shell-reuse', 165, action='create', pid='10', image='/bin/bash')])
        self.assertEqual(self.gaps(records), set())

    def test_non_read_only_or_unrecognized_arguments_are_not_query_evidence(self):
        for command in ('display settings --write', 'display settings | sh', 'display $CONFIG',
                        'display settings > /tmp/out', 'set settings', 'display unknown', 'ls settings'):
            record = row('query', 100, action='create', image='/usr/bin/' + command.split()[0], command=command)
            self.assertFalse(config_query(record), command)

    def test_merge_requires_previously_corroborated_attack_session_and_adds_no_tactic(self):
        records = self.fixture()
        records.extend([row('login', 98, action='login'),
                        row('pam', 98.2, source_type='syslog', action='login', session_id='', logon_id=''),
                        row('entry', 99, action='create', pid='9', ppid='1', image='/bin/login'),
                        row('other-tool', 250, action='create', pid='14', ppid='10',
                            image='/opt/another', parent='/bin/bash'),
                        row('daemon', 300, action='create', pid='90', image='/opt/service')])
        records[0].ppid, records[0].parent = '9', '/bin/login'
        baseline = {'physical_id_set': ['daemon'], 'ta_physical_ids': {'TA0011': ['daemon']}}
        nodes = [EvidenceNode(['first', 'repeat', 'other-tool'], ['TA0002'], 'high')]
        with LogEngine(Path('.')) as engine:
            engine._insert([ROW_VALUES(record) for record in records])
            prediction = merge_prediction(engine, nodes, baseline, {}, {record.log_id for record in records})
        self.assertTrue({'query', 'query-stop'} <= set(prediction['physical_id_set']))
        self.assertEqual(set(prediction['ta_physical_ids']), {'TA0011', 'TA0002'})
        without_corroboration = [record for record in records if record.log_id != 'pam']
        with LogEngine(Path('.')) as engine:
            engine._insert([ROW_VALUES(record) for record in without_corroboration])
            rejected = merge_prediction(engine, nodes, baseline, {}, {record.log_id for record in without_corroboration})
        self.assertEqual(rejected, baseline)
