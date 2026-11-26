import json
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

from import_otrf_sysmon import main
from src.schema import LogRecord


class ImporterTests(unittest.TestCase):
    def test_mixed_archive_and_sysmon_only(self):
        common = {"Hostname": "host-a", "@timestamp": "2025-01-01T00:02:00.1234567Z"}
        accounts = {"Channel": "Security", "SubjectUserName": "analyst", "IpAddress": "10.0.0.2"}
        entries = [
            dict(Channel="Microsoft-Windows-Sysmon/Operational", EventID=10,
                 SourceImage=r"C:\Windows\cmd.exe", SourceProcessGUID="{src}",
                 SourceProcessId=54, TargetImage=r"C:\Windows\target.exe"),
            dict(accounts, EventID=4624, TargetUserName="remote", IpPort=445),
            dict(accounts, EventID=5140, ShareName=r"\\*\IPC$"),
            dict(accounts, EventID=5145, ShareName=r"\\*\IPC$", RelativeTargetName="svcctl"),
            dict(accounts, EventID=4688, NewProcessName=r"C:\Windows\cmd.exe",
                 NewProcessId="0x42", ProcessId="0x12"),
            dict(Channel="System", EventID=7045, ServiceName="Sample", ImagePath=r"C:\sample.exe"),
            dict(Channel="Other", EventID=7045, ServiceName="Ignore"),
        ]
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "mixed.zip"
            with ZipFile(archive, "w") as zipped:
                zipped.writestr("mixed.json", "".join(json.dumps(common | row) + "\n" for row in entries))
            output = Path(directory) / "logs.jsonl"
            self.assertEqual(main([str(archive), "--output", str(output)]), 0)
            rows = {
                row.event_id: row for row in map(LogRecord.model_validate_json, output.read_text().splitlines())
            }
            self.assertEqual(set(rows), {"10", "4624", "5140", "5145", "4688", "7045"})
            self.assertEqual(rows["10"].process_name, "cmd.exe")
            self.assertEqual(rows["10"].process_guid, "{src}")
            self.assertEqual(rows["10"].pid, "54")
            self.assertEqual(rows["10"].target_image, r"C:\Windows\target.exe")
            self.assertEqual(rows["4624"].user, "remote")
            self.assertEqual((rows["4624"].src_ip, rows["4624"].src_port), ("10.0.0.2", "445"))
            self.assertEqual((rows["5140"].user, rows["5140"].share_name), ("analyst", r"\\*\IPC$"))
            self.assertEqual(rows["5145"].relative_target_name, "svcctl")
            self.assertEqual(rows["5145"].target_filename, "svcctl")
            self.assertEqual((rows["4688"].process_name, rows["4688"].pid, rows["4688"].parent_pid), ("cmd.exe", "0x42", "0x12"))
            self.assertEqual((rows["7045"].service_name, rows["7045"].command_line), ("Sample", r"C:\sample.exe"))
            self.assertEqual(main([str(archive), "--output", str(output), "--sysmon-only"]), 0)
            self.assertEqual(len(output.read_text().splitlines()), 1)
