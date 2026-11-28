import unittest
import tempfile
from unittest.mock import Mock
import json

from src.corroboration import corroborate_report, query_plan
from src.schema import AttackChainReport, LogRecord
from support import completion, node, record, report_data, settings, write_logs
from src.agent import APTHunterAgent
from src.log_engine import LogEngine


class CorroborationTests(unittest.TestCase):
    def setUp(self):
        self.creation = record('creation', '2025-01-01T00:00:00Z', channel='Microsoft-Windows-Sysmon/Operational',
            event_id='1', image=r'C:\Windows\ExampleSvc.exe', process_name='ExampleSvc.exe',
            process_guid='G1', pid='42', parent_process='services.exe', command_line=r'C:\Windows\ExampleSvc.exe -run')
        self.install = record('install', '2025-01-01T00:00:01Z', channel='System', event_id='7045',
            service_name='ExampleSvc', command_line=r'%SystemRoot%\ExampleSvc.exe -run')

    def run_pair(self, candidates, verdict='malicious'):
        report = AttackChainReport.model_validate(report_data([node(self.creation)]) | {'verdict': verdict})
        records = {r['log_id']: LogRecord.model_validate(r) for r in [self.creation, *candidates]}
        return report, records, corroborate_report(report, records)

    def test_direct_service_and_cross_channel_corrob_preserves_all_original_fields(self):
        duplicate = self.creation | {'log_id': 'security', 'channel': 'Security', 'event_id': '4688',
                                     'pid': '0x2a', 'process_guid': None}
        before, _, (after, additions) = self.run_pair([self.install, duplicate])
        self.assertEqual(set(after.timeline[0].supporting_log_ids), {'creation','install','security'})
        self.assertEqual(before.model_dump(exclude={'timeline'}), after.model_dump(exclude={'timeline'}))
        self.assertEqual(before.timeline[0].model_dump(exclude={'supporting_log_ids'}),
                         after.timeline[0].model_dump(exclude={'supporting_log_ids'}))
        self.assertEqual(len(additions), 2)

    def test_nearby_unrelated_records_are_rejected(self):
        controls = [
            self.install | {'host': 'other-host'},
            self.install | {'timestamp': '2025-01-01T00:00:06Z'},
            self.install | {'command_line': r'C:\Other\ExampleSvc.exe -run'},
            self.install | {'command_line': r'%SystemRoot%\ExampleSvc.exe -different'},
            self.install | {'channel': 'Security'},
            self.install | {'service_name': None},
        ]
        for candidate in controls:
            with self.subTest(candidate=candidate):
                before, _, (after, changes) = self.run_pair([candidate])
                self.assertEqual(before, after)
                self.assertEqual(changes, [])

    def test_ambiguous_service_names_or_reused_pids_do_not_expand(self):
        before, _, (after, _) = self.run_pair([self.install, self.install | {'log_id':'other', 'service_name':'OtherSvc'}])
        self.assertEqual(before, after)
        duplicate = self.creation | {'log_id':'security', 'channel':'Security', 'event_id':'4688', 'process_guid':None}
        another = self.creation | {'log_id':'reused', 'process_guid':'G2'}
        before, _, (after, _) = self.run_pair([duplicate, another])
        self.assertEqual(before, after)

    def test_conflicting_accounts_and_case_sensitive_payloads_are_not_merged(self):
        self.creation['user'] = 'DOMAIN\\one'
        duplicate = self.creation | {'log_id':'security', 'channel':'Security', 'event_id':'4688',
                                     'process_guid':None, 'user':'DOMAIN\\other'}
        before, _, (after, _) = self.run_pair([duplicate])
        self.assertEqual(before, after)
        changed = self.install | {'command_line': r'%SystemRoot%\ExampleSvc.exe -RUN'}
        before, _, (after, _) = self.run_pair([changed])
        self.assertEqual(before, after)

    def test_benign_report_does_not_trigger_queries_or_additions(self):
        report = AttackChainReport.model_validate(report_data([]) | {'verdict':'benign'})
        evidence = {r['log_id']: LogRecord.model_validate(r) for r in (self.creation,self.install)}
        self.assertEqual(query_plan(report, evidence), [])
        self.assertEqual(corroborate_report(report, evidence), (report, []))

    def test_agent_fetches_missing_corrob_and_preserves_returned_only_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            with LogEngine(write_logs(directory, [self.creation,self.install])) as engine:
                agent = APTHunterAgent(engine, settings(directory, corroborate_evidence=True))
                client = Mock()
                client.chat.completions.create.return_value = completion(json.dumps(report_data([node(self.creation)])))
                evidence = {'creation': LogRecord.model_validate(self.creation)}
                messages = [{'role':'system','content':'policy'}, {'role':'user','content':'alert'}]
                report = agent._finalize(client, messages, evidence)
                self.assertEqual(set(report.timeline[0].supporting_log_ids), {'creation','install'})
                self.assertIn('install', evidence)
                self.assertEqual(agent.trace['corroboration']['additions'][0]['added_id'], 'install')
                self.assertLessEqual(agent.trace['corroboration']['queries'], 8)

    def test_query_budget_can_disable_or_limit_followups(self):
        duplicate = self.creation | {'log_id':'security', 'channel':'Security', 'event_id':'4688', 'process_guid':None}
        report, evidence, _ = self.run_pair([duplicate, self.install])
        self.assertEqual(query_plan(report, evidence, max_queries=0), [])
        report, evidence, _ = self.run_pair([])
        self.assertEqual(len(query_plan(report,evidence,max_queries=1)), 1)
