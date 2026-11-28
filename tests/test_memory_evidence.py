import json
import tempfile
import unittest
from unittest.mock import Mock

from src.agent import APTHunterAgent
from src.log_engine import LogEngine
from src.memory_evidence import dump_pid,lsass_proof,target_at_time,unsupported_memory_claims,verify_memory_evidence
from src.schema import AttackChainReport,LogRecord
from support import completion,node,record,report_data,settings,write_logs

SYSMON='Microsoft-Windows-Sysmon/Operational'


class MemoryEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.dump=record('dump','2025-01-01T01:00:00Z',event_id='1',channel=SYSMON,
            process_name='rundll32.exe',process_guid='DUMP',pid='5000',
            command_line=r'rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 768 C:\Temp\lsass.dmp full')
        self.target=record('target','2025-01-01T00:50:00Z',event_id='1',channel=SYSMON,
            image=r'C:\Windows\System32\lsass.exe',process_name='lsass.exe',process_guid='TARGET',pid='0x300')
        self.report=AttackChainReport.model_validate(report_data([node(self.dump,mitre_technique='T1003.001',tactic_id='TA0006')]))

    def evidence(self,*rows):
        return {row['log_id']:LogRecord.model_validate(row) for row in rows}

    def test_filename_and_pid_are_not_lsass_proof(self):
        data=self.evidence(self.dump)
        self.assertEqual(dump_pid(data['dump']),768)
        self.assertEqual(lsass_proof(self.report.timeline[0],data),[])
        self.assertTrue(unsupported_memory_claims(self.report,data))
        echoed=LogRecord.model_validate(self.dump | dict(process_name='cmd.exe',command_line='echo '+self.dump['command_line']))
        self.assertIsNone(dump_pid(echoed))

    def test_reuse_termination_future_host_and_ambiguous_identity(self):
        old=LogRecord.model_validate(self.target)
        app=LogRecord.model_validate(self.target | dict(log_id='app',timestamp='2025-01-01T00:59:00Z',
            image=r'C:\Windows\inetsrv\w3wp.exe',process_guid='APP'))
        found=target_at_time([old,app],'host-a',768,self.dump['timestamp'])
        self.assertEqual(found.log_id,'app')
        self.assertIsNone(target_at_time([old.model_copy(update={'host':'other'})],'host-a',768,self.dump['timestamp']))
        future=old.model_copy(update={'timestamp':'2025-01-01T01:00:01Z'})
        self.assertIsNone(target_at_time([future],'host-a',768,self.dump['timestamp']))
        end=LogRecord.model_validate(self.target | dict(log_id='end',event_id='5',timestamp='2025-01-01T00:55:00Z'))
        self.assertIsNone(target_at_time([old,end],'host-a',768,self.dump['timestamp']))
        conflict=old.model_copy(update={'log_id':'conflict','process_guid':'OTHER'})
        self.assertIsNone(target_at_time([old,conflict],'host-a',768,self.dump['timestamp']))

    def test_same_guid_lsass_access_supports_claim_but_unrelated_access_does_not(self):
        access=record('access','2025-01-01T01:00:01Z',event_id='10',channel=SYSMON,
            process_guid='DUMP',target_image=r'C:\Windows\System32\lsass.exe')
        self.assertEqual(lsass_proof(self.report.timeline[0],self.evidence(self.dump,access)),['access'])
        for change in ({'process_guid':'OTHER'},{'host':'other'},{'timestamp':'2025-01-01T01:00:06Z'}):
            self.assertEqual(lsass_proof(self.report.timeline[0],self.evidence(self.dump,access | change)),[])
        for path in (r'C:\Users\Public\lsass.exe','lsass.exe',r'C:\Temp\Windows\System32\lsass.exe'):
            self.assertEqual(lsass_proof(self.report.timeline[0],self.evidence(self.dump,access | {'target_image':path})),[])

    def test_tool_targets_latest_instance_without_silent_history_truncation(self):
        # More than 100 old creations must not hide the newest PID instance.
        rows=[self.dump,self.target | dict(log_id='new',timestamp='2025-01-01T00:59:59Z',
            image=r'C:\Windows\inetsrv\w3wp.exe',process_guid='NEW')]
        rows.extend(self.target | dict(log_id=f'old{i}',timestamp=f'2025-01-01T00:{i//60:02}:{i%60:02}Z',
            process_guid=f'OLD{i}') for i in range(110))
        with tempfile.TemporaryDirectory() as directory:
            with LogEngine(write_logs(directory,rows)) as engine:
                result=engine.get_memory_target('dump')
                self.assertIn('new',{r['log_id'] for r in result})
                with self.assertRaises(ValueError):
                    engine.get_memory_target('dump',limit=1)

    def test_agent_fetches_target_before_accepting_without_extra_model_call(self):
        with tempfile.TemporaryDirectory() as directory:
            with LogEngine(write_logs(directory,[self.dump,self.target])) as engine:
                agent=APTHunterAgent(engine,settings(directory,strict_memory_evidence=True))
                client=Mock()
                client.chat.completions.create.return_value=completion(self.report.model_dump_json())
                evidence=self.evidence(self.dump)
                after=agent._finalize(client,[{'role':'system','content':'policy'}],evidence)
                self.assertEqual(after,self.report)
                self.assertIn('target',evidence)
                self.assertNotIn('target',after.timeline[0].supporting_log_ids)
                self.assertEqual(client.chat.completions.create.call_count,1)

    def test_changing_technique_does_not_turn_unknown_dump_into_confirmed_attack(self):
        report=AttackChainReport.model_validate(report_data([node(self.dump,mitre_technique='T1218.011',tactic_id='TA0005')]))
        with self.assertRaises(ValueError) as error:
            verify_memory_evidence(report,self.evidence(self.dump))
        self.assertIn('verdict=inconclusive',str(error.exception))
        report.verdict='inconclusive'
        verify_memory_evidence(report,self.evidence(self.dump))

    def test_target_context_does_not_have_to_be_submitted_as_attack_to_resolve_pid(self):
        output=record('file','2025-01-01T01:00:02Z',event_id='11',channel=SYSMON,
                      process_guid='DUMP',target_filename=r'C:\Temp\cache.dmp')
        report=AttackChainReport.model_validate(report_data([node(output,mitre_technique='T1003.001',tactic_id='TA0006')]))
        self.assertEqual(lsass_proof(report.timeline[0],self.evidence(self.dump,self.target,output)),['target'])

    def test_direct_access_can_be_attached_but_context_and_other_callers_cannot(self):
        access=record('access','2025-01-01T01:00:01Z',event_id='10',channel=SYSMON,
            process_guid='DUMP',target_image=r'C:\Windows\System32\lsass.exe')
        unrelated=access | {'log_id':'other','process_guid':'AV'}
        with tempfile.TemporaryDirectory() as directory:
            with LogEngine(write_logs(directory,[self.dump,self.target,access,unrelated])) as engine:
                agent=APTHunterAgent(engine,settings(directory))
                after=agent._attach_memory_proof(self.report,self.evidence(self.dump,self.target,access,unrelated))
                self.assertEqual(after.timeline[0].supporting_log_ids,['dump','access'])
                self.assertEqual(after.timeline[0].model_dump(exclude={'supporting_log_ids'}),
                                 self.report.timeline[0].model_dump(exclude={'supporting_log_ids'}))
