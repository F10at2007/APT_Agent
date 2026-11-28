import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import BytesIO, StringIO
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from import_otrf_sysmon import DATASETS, DOWNLOAD_TIMEOUT, main
from src.schema import LogRecord


class ImporterTests(unittest.TestCase):
    def test_remote_thread_maps_source_identity_not_provider_process_id(self):
        directory=Path(self.enterContext(tempfile.TemporaryDirectory()))
        source=directory/'remote.json'
        output=directory/'normalized.jsonl'
        source.write_text(json.dumps(dict(Hostname='host-a',UtcTime='2025-01-01 00:02:00',
            Channel='Microsoft-Windows-Sysmon/Operational',EventID=8,ProcessId=999,
            SourceProcessId=42,SourceProcessGuid='SOURCE',SourceImage=r'C:\Windows\powershell.exe',
            TargetImage=r'C:\Windows\System32\lsass.exe'))+'\n',encoding='utf-8')
        self.assertEqual(main([str(source),'--output',str(output)]),0)
        row=LogRecord.model_validate_json(output.read_text(encoding='utf-8').strip())
        self.assertEqual((row.process_guid,row.pid,row.process_name),('SOURCE','42','powershell.exe'))

    def test_list_datasets_without_download(self):
        output = StringIO()
        with redirect_stdout(output), patch("import_otrf_sysmon.urlopen") as download:
            self.assertEqual(main(["--list-datasets"]), 0)
        self.assertEqual(dict(line.split("\t") for line in output.getvalue().splitlines()), DATASETS)
        download.assert_not_called()

    def test_named_dataset_download_and_script_block_mapping(self):
        channel = "Microsoft-Windows-PowerShell/Operational"
        script = "Write-Output 'example'\nWrite-Output 'line 2'"
        common = {"Hostname": "host-a", "@timestamp": "2025-01-01T00:02:00Z"}
        entries = [
            dict(common, Channel=channel, EventID=4104, ScriptBlockText=script, CommandLine="other"),
            dict(common, Channel=channel, EventID=4103, ScriptBlockText="ignore"),
            dict(common, Channel="Microsoft-Windows-Sysmon/Operational", EventID=1),
        ]
        buffer = BytesIO()
        with ZipFile(buffer, "w") as zipped:
            zipped.writestr("host.json", "\n".join(map(json.dumps, entries)))

        dataset = "apt29_day1"
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = directory / f"otrf_{dataset}.jsonl"
        with patch("import_otrf_sysmon.LOG_DIR", directory), patch("import_otrf_sysmon.urlopen") as download:
            download.return_value.__enter__.return_value.read.return_value = buffer.getvalue()
            self.assertEqual(main(["--dataset", dataset]), 0)
            download.assert_called_once_with(DATASETS[dataset], timeout=DOWNLOAD_TIMEOUT)
            script_event, sysmon_event = map(LogRecord.model_validate_json, path.read_text().splitlines())
            self.assertEqual((script_event.channel, script_event.event_id, script_event.command_line), (channel, "4104", script))
            self.assertEqual(sysmon_event.event_id, "1")
            self.assertEqual(main(["--dataset", dataset, "--sysmon-only"]), 0)
            self.assertEqual(len(path.read_text().splitlines()), 1)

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

    def test_prefers_utc_timestamp_over_naive_event_time(self):
        entries = [
            {
                "Hostname": "host-a",
                "Channel": "Microsoft-Windows-Sysmon/Operational",
                "EventID": 1,
                "UtcTime": "2020-08-05 07:48:29.192",
                "@timestamp": "2020-08-05T07:48:30.681Z",
                "Image": r"C:\Windows\System32\sc.exe",
            },
            {
                "Hostname": "host-a",
                "Channel": "Security",
                "EventID": 4624,
                "EventTime": "2020-08-05 03:48:50",
                "@timestamp": "2020-08-05T07:48:51.819Z",
                "TargetUserName": "pgustavo",
            },
            {
                "Hostname": "host-a",
                "Channel": "Security",
                "EventID": 4688,
                "EventTime": "2020-08-05 03:48:29",
                "NewProcessName": r"C:\Windows\System32\cmd.exe",
            },
        ]
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "mixed.jsonl"
            source.write_text("".join(json.dumps(row) + "\n" for row in entries), encoding="utf-8")
            output = Path(directory) / "logs.jsonl"
            self.assertEqual(main([str(source), "--output", str(output)]), 0)
            rows = {
                row.event_id: row for row in map(LogRecord.model_validate_json, output.read_text().splitlines())
            }
            self.assertEqual(rows["1"].timestamp, "2020-08-05T07:48:29.192000+00:00")
            self.assertEqual(rows["4624"].timestamp, "2020-08-05T07:48:51.819000+00:00")
            self.assertEqual(rows["4688"].timestamp, "2020-08-05T03:48:29+00:00")
