import json
import tempfile
import unittest
from unittest.mock import Mock

from src.agent import APTHunterAgent
from src.log_engine import LogEngine
from src.schema import AttackChainReport, LogRecord
from src.tactic_consistency import repair_tactics
from support import completion,node,record,report_data,settings,write_logs


class TacticConsistencyTests(unittest.TestCase):
    def test_thread_injection_is_not_renamed_to_credential_dump_to_fix_tactic(self):
        creation=record('execution','2025-01-01T00:00:00Z')
        thread=record('thread','2025-01-01T00:00:01Z',event_id='8',
            channel='Microsoft-Windows-Sysmon/Operational',target_image=r'C:\Windows\System32\lsass.exe')
        original=AttackChainReport.model_validate(report_data([node(creation),node(thread,index=2,
            mitre_technique='T1055',tactic_id='TA0006',stage='Credential access')]))
        evidence={row['log_id']:LogRecord.model_validate(row) for row in (creation,thread)}
        after,changes=repair_tactics(original,evidence)
        self.assertEqual(after.timeline[1].mitre_technique,'T1055')
        self.assertIsNone(after.timeline[1].tactic_id)
        self.assertEqual(after.timeline[1].supporting_log_ids,['thread'])
        self.assertIn('不能确认凭据读取',after.timeline[1].description)
        APTHunterAgent._verify_report(after,evidence)
        self.assertEqual(len(changes),1)

    def test_only_verified_conflicts_change_no_behaviour_or_citations(self):
        row=record('anchor')
        before=AttackChainReport.model_validate(report_data([node(row,mitre_technique='T1569.002',tactic_id='TA0008')]))
        after,changes=repair_tactics(before)
        self.assertEqual(after.timeline[0].tactic_id,'TA0002')
        self.assertEqual(before.timeline[0].model_dump(exclude={'tactic_id'}),after.timeline[0].model_dump(exclude={'tactic_id'}))
        self.assertEqual(len(changes),1)
        self.assertEqual(repair_tactics(after),(after,[]))
        before.timeline[0].mitre_technique='T1078'
        self.assertEqual(repair_tactics(before),(before,[]))
        before.timeline[0].mitre_technique='T1569.002'
        before.timeline[0].tactic_id=None
        self.assertEqual(repair_tactics(before),(before,[]))

    def test_metadata_conflict_does_not_require_a_second_model_call(self):
        row=record('anchor',event_id='10',channel='Microsoft-Windows-Sysmon/Operational',
                   target_image=r'C:\Windows\System32\lsass.exe')
        raw=report_data([node(row,mitre_technique='T1003.001',tactic_id='TA0002')])
        with tempfile.TemporaryDirectory() as directory:
            with LogEngine(write_logs(directory,[row])) as engine:
                agent=APTHunterAgent(engine,settings(directory))
                client=Mock()
                client.chat.completions.create.return_value=completion(json.dumps(raw))
                report=agent._finalize(client,[{'role':'system','content':'policy'}],
                                       {'anchor':LogRecord.model_validate(row)})
                self.assertEqual(report.timeline[0].tactic_id,'TA0006')
                self.assertEqual(client.chat.completions.create.call_count,1)
                self.assertEqual(agent.trace['tactic_repairs'][0]['before'],'TA0002')
