import json
from pathlib import Path
import tempfile
import unittest

from src.log_engine import LogEngine
from support import record,write_logs


class SysmonSourceTests(unittest.TestCase):
    def test_existing_data_recovers_source_identity_without_changing_bytes(self):
        raw=dict(SourceImage=r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',
                 SourceProcessGuid='SOURCE',SourceProcessId='2976')
        row=record('thread',event_id='8',channel='Microsoft-Windows-Sysmon/Operational',raw_msg=json.dumps(raw))
        with tempfile.TemporaryDirectory() as directory:
            path=write_logs(directory,[row])
            before=path.read_bytes()
            with LogEngine(path) as engine:
                actual=engine.get_log_by_id('thread')[0]
                self.assertEqual(actual['process_guid'],'SOURCE')
                self.assertEqual(actual['process_name'],'powershell.exe')
                self.assertEqual(actual['pid'],'2976')
                self.assertEqual(engine.data_view_version,2)
            with LogEngine(path,recover_sysmon_source=False) as legacy:
                self.assertIsNone(legacy.get_log_by_id('thread')[0]['process_guid'])
            self.assertEqual(path.read_bytes(),before)

    def test_explicit_normalized_identity_is_not_overwritten_by_raw_fields(self):
        row=record('thread',event_id='8',channel='Microsoft-Windows-Sysmon/Operational',
                   image=r'C:\Original.exe',process_guid='ORIGINAL',pid='42',
                   raw_msg=json.dumps(dict(SourceImage=r'C:\Other.exe',SourceProcessGUID='OTHER',SourceProcessId='99')))
        with tempfile.TemporaryDirectory() as directory:
            with LogEngine(write_logs(directory,[row])) as engine:
                actual=engine.get_log_by_id('thread')[0]
                self.assertEqual(actual['image'],r'C:\Original.exe')
                self.assertEqual(actual['process_guid'],'ORIGINAL')
                self.assertEqual(actual['pid'],'42')
