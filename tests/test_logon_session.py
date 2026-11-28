import json
import tempfile
import unittest

from src.log_engine import LogEngine
from src.tools import LogTools
from support import record, write_logs


class LogonSessionTests(unittest.TestCase):
    def test_host_luid_sid_and_time_all_constrain_session_membership(self):
        sid='S-1-5-21-1-2-3-1001'
        def audit(key, event, luid='0x123', account=sid, host='host-a', time='2025-01-01T00:02:00Z'):
            role='Target' if event == '4624' else 'Subject'
            return record(key,time,host=host,channel='Security',event_id=event,user='shared-name',
                          raw_msg=json.dumps({role+'LogonId':luid,role+'UserSid':account}))
        rows=[audit('login','4624'),audit('service','4697',luid='291'),audit('share','5145'),
              audit('wrong-session','4697',luid='0x124'),audit('wrong-account','4697',account='S-1-5-21-9-9-9-1001'),
              audit('wrong-host','4697',host='host-b'),audit('expired','4697',time='2025-01-01T00:20:00Z')]
        with tempfile.TemporaryDirectory() as directory:
            with LogEngine(write_logs(directory,rows)) as engine:
                tools=LogTools(engine)
                found=tools.execute_tool('get_logon_session',{'log_id':'service','limit':100})
                self.assertEqual({row['log_id'] for row in found},{'login','service','share'})
                self.assertEqual(engine.get_log_by_id('login')[0]['logon_id'],'0x123')
                self.assertEqual([row['log_id'] for row in engine.get_logon_session('login',event_ids=['5145'])],['share'])

    def test_missing_identity_system_sessions_and_invalid_windows_are_rejected(self):
        rows=[record('missing',channel='Security',event_id='4697'),
              record('system',channel='Security',event_id='4624',logon_id='0x3e7',user_sid='S-1-5-18')]
        with tempfile.TemporaryDirectory() as directory:
            with LogEngine(write_logs(directory,rows)) as engine:
                for key in ('missing','system','not-found'):
                    with self.assertRaises(ValueError):
                        engine.get_logon_session(key)
                with self.assertRaises(ValueError):
                    engine.get_logon_session('system',window_minutes=61)

    def test_process_target_context_does_not_inherit_creator_identity(self):
        raw={'TargetLogonId':'0x123','TargetUserSid':'S-1-0-0','TargetUserName':'target-user',
             'SubjectLogonId':'0x3e7','SubjectUserSid':'S-1-5-18','SubjectUserName':'SYSTEM'}
        with tempfile.TemporaryDirectory() as directory:
            with LogEngine(write_logs(directory,[record('process',channel='Security',event_id='4688',raw_msg=json.dumps(raw))])) as engine:
                row=engine.get_log_by_id('process')[0]
                self.assertEqual((row['logon_id'],row['user_sid'],row['logon_role'],row['session_user']),
                                 ('0x123','S-1-0-0','target','target-user'))
                with self.assertRaises(ValueError):
                    engine.get_logon_session('process')
