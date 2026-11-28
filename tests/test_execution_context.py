import base64
import tempfile
import unittest

from src.execution_context import decode_powershell
from src.log_engine import LogEngine
from support import record, write_logs

SYSMON='Microsoft-Windows-Sysmon/Operational'


class ExecutionContextTests(unittest.TestCase):
    def test_prior_baseline_excludes_other_hosts_accounts_parents_and_future(self):
        anchor=record('anchor','2025-01-01T02:00:00Z',event_id='1',channel=SYSMON,
            user='LAB\\ops',process_name='powershell.exe',parent_process='services.exe',
            image=r'C:\Windows\powershell.exe',command_line='powershell.exe -File inventory.ps1')
        previous=anchor | dict(log_id='previous',timestamp='2025-01-01T01:00:00Z')
        rows=[anchor,previous,
            previous | dict(log_id='host',host='other'),
            previous | dict(log_id='account',user='LAB\\intruder'),
            previous | dict(log_id='parent',parent_process='winword.exe'),
            previous | dict(log_id='recent',timestamp='2025-01-01T01:59:00Z'),
            previous | dict(log_id='future',timestamp='2025-01-01T02:01:00Z'),
            previous | dict(log_id='duplicate',event_id='4688',channel='Security'),
            previous | dict(log_id='case',command_line='powershell.exe -File Inventory.ps1')]
        with tempfile.TemporaryDirectory() as directory:
            with LogEngine(write_logs(directory,rows)) as engine:
                result=engine.inspect_execution('anchor',history_minutes=120)
        info=result['observation'][0]
        self.assertEqual(info['matching_identity_records'],2)
        self.assertEqual(info['exact_command_records'],1)
        self.assertEqual([row['log_id'] for row in result['historical_matches']],['previous','case'])

    def test_missing_account_does_not_pool_unidentified_processes(self):
        row=record('anchor',event_id='1',channel=SYSMON,process_name='powershell.exe',
                   parent_process='services.exe',command_line='powershell.exe')
        with tempfile.TemporaryDirectory() as directory:
            with LogEngine(write_logs(directory,[row])) as engine:
                self.assertEqual(engine.inspect_execution('anchor')['observation'][0]['status'],'insufficient_identity')
                with self.assertRaises(ValueError):
                    engine.inspect_execution('anchor',history_minutes=5,exclusion_minutes=5)

    def test_decoding_is_bounded_and_does_not_classify_or_execute(self):
        text='Get-Process | Select-Object Name'
        payload=base64.b64encode(text.encode('utf-16-le')).decode()
        row={'log_id':'anchor','process_name':'powershell.exe','command_line':'powershell.exe -enc '+payload}
        self.assertEqual(decode_powershell(row)[0]['text'],text)
        self.assertNotIn('verdict',decode_powershell(row)[0])
        self.assertEqual(decode_powershell(row | {'command_line':'powershell.exe -enc ABC'})[0]['status'],'unavailable')
        self.assertEqual(decode_powershell(row | {'process_name':'other.exe'}),[])
