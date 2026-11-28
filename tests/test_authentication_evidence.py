import json
import tempfile
import unittest
from unittest.mock import Mock

from src.agent import APTHunterAgent
from src.attack_taxonomy import TacticId
from src.authentication_evidence import unsupported_logons, verify_authentication_evidence
from src.log_engine import LogEngine
from src.schema import AttackChainReport, LogRecord
from support import completion,node,record,report_data,settings,write_logs


class AuthenticationEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.login=record('login',event_id='4624',channel='Security',logon_id='0xabc',user_sid='S-1-5-21-1001')
        self.action=record('action',event_id='4697',channel='Security',logon_id='2748',user_sid='S-1-5-21-1001')
        self.report=AttackChainReport.model_validate(report_data([node(self.login),node(self.action,index=2)]))

    def test_same_account_and_time_do_not_replace_session_identity(self):
        for override in ({'logon_id':'0xabd'},{'user_sid':'S-1-5-21-1002'},
                         {'host':'different'},{'timestamp':'2025-01-01T00:07:01Z'},
                         {'logon_id':None},{'user_sid':'S-1-0-0'}):
            evidence={'login':LogRecord.model_validate(self.login),
                      'action':LogRecord.model_validate(self.action | override)}
            self.assertEqual(unsupported_logons(self.report,evidence),['login'])

    def test_hex_decimal_and_cited_direct_action_allow_session_link(self):
        evidence={row['log_id']:LogRecord.model_validate(row) for row in (self.login,self.action)}
        self.assertEqual(unsupported_logons(self.report,evidence),[])
        report=AttackChainReport.model_validate(report_data([node(self.login)]))
        self.assertEqual(unsupported_logons(report,evidence),['login'])
        for identity in evidence:
            evidence[identity].logon_id='0x3e7'
        self.assertEqual(unsupported_logons(self.report,evidence),['login'])

    def test_agent_revises_unsupported_logon_without_losing_confirmed_action(self):
        self.action['logon_id']='0xabd'
        corrected=report_data([node(self.action)])
        with tempfile.TemporaryDirectory() as directory:
            with LogEngine(write_logs(directory,[self.login,self.action])) as engine:
                agent=APTHunterAgent(engine,settings(directory,strict_auth_evidence=True))
                client=Mock()
                client.chat.completions.create.side_effect=[completion(self.report.model_dump_json()),completion(json.dumps(corrected))]
                evidence={row['log_id']:LogRecord.model_validate(row) for row in (self.login,self.action)}
                after=agent._finalize(client,[{'role':'system','content':'policy'}],evidence)
                self.assertEqual(after.timeline[0].supporting_log_ids,['action'])
                self.assertIn('login',evidence)  # Still available for investigation.
                verify_authentication_evidence(after,evidence)

    def test_feedback_combines_taxonomy_and_authentication_errors(self):
        self.action['logon_id']='0xabd'
        self.report.timeline[1].mitre_technique='T1543.003'
        self.report.timeline[1].tactic_id=TacticId.LATERAL_MOVEMENT
        with tempfile.TemporaryDirectory() as directory:
            with LogEngine(write_logs(directory,[self.login,self.action])) as engine:
                agent=APTHunterAgent(engine,settings(directory,strict_auth_evidence=True))
                evidence={row['log_id']:LogRecord.model_validate(row) for row in (self.login,self.action)}
                with self.assertRaises(ValueError) as caught:
                    agent._verify_final_report(self.report,evidence)
                self.assertIn('T1543.003',str(caught.exception))
                self.assertIn('login',str(caught.exception))
