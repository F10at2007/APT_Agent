import tempfile
import unittest

from src.corroboration import expand_evidence
from src.log_engine import LogEngine
from src.schema import AttackChainReport,LogRecord
from support import node,record,report_data,write_logs

SYSMON='Microsoft-Windows-Sysmon/Operational'


class ActionLookupTests(unittest.TestCase):
    def setUp(self):
        self.install=record('install','2025-01-01T00:00:00Z',channel='System',event_id='7045',
            service_name='ServiceA',command_line=r'C:\Windows\Worker.exe --payload AaBb')
        self.process=record('execution','2025-01-01T00:00:05Z',channel=SYSMON,event_id='1',
            image=r'C:\Windows\Worker.exe',command_line=r'C:\Windows\Worker.exe --payload AaBb',
            parent_process='services.exe',pid='42',process_guid='INSTANCE')
        self.report=AttackChainReport.model_validate(report_data([node(self.install)]))

    def run_case(self,rows):
        with tempfile.TemporaryDirectory() as directory:
            with LogEngine(write_logs(directory,rows)) as engine:
                original={'install':LogRecord.model_validate(self.install)}
                expanded,details=expand_evidence(self.report,original,engine.get_action_evidence)
                return expanded,details,engine.get_action_evidence(['install'])

    def test_busy_window_does_not_hide_a_counterpart_after_first_page(self):
        noise=[record(f'noise-{i}','2025-01-01T00:00:01Z',channel=SYSMON,event_id='1',
            image=r'C:\Windows\Other.exe',command_line='Other.exe',pid=str(1000+i),process_guid=f'GUID-{i}') for i in range(160)]
        after,details,found=self.run_case([self.install,*noise,self.process])
        self.assertEqual(after.timeline[0].supporting_log_ids,['install','execution'])
        self.assertEqual({r['log_id'] for r in found},{'execution','install'})
        self.assertEqual(details['queries'],1)
        self.assertFalse(details['abstentions'])

    def test_second_hop_conflict_on_boundary_and_host_casing_is_not_hidden(self):
        conflict=self.install | dict(log_id='other-service',host='HOST-A',service_name='ServiceB',timestamp='2025-01-01T00:00:10Z')
        after,_,found=self.run_case([self.install,self.process,conflict])
        self.assertIn('other-service',{r['log_id'] for r in found})
        self.assertEqual(after,self.report)

    def test_two_execution_instances_do_not_get_attributed_to_one_install(self):
        other=self.process | dict(log_id='other-process',pid='99',process_guid='OTHER')
        after,_,_=self.run_case([self.install,self.process,other])
        self.assertEqual(after,self.report)

    def test_incomplete_output_and_backend_budget_abstain(self):
        with tempfile.TemporaryDirectory() as directory:
            with LogEngine(write_logs(directory,[self.install,self.process])) as engine:
                with self.assertRaises(ValueError):
                    engine.get_action_evidence(['install'],limit=1)
                from src.action_lookup import get_action_evidence
                with self.assertRaises(ValueError):
                    get_action_evidence(engine,['install'],max_scan_records=1)
        def failed(**kwargs):
            raise ValueError('Incomplete neighborhood')
        after,details=expand_evidence(self.report,{'install':LogRecord.model_validate(self.install)},failed)
        self.assertEqual(after,self.report)
        self.assertEqual(len(details['abstentions']),1)
