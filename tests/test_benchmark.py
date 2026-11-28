import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import httpx

from eval.run_benchmark import download_archive, main


class BenchmarkTests(unittest.TestCase):
    def test_stream_download_preserves_cache_on_invalid_zip(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "sample.zip"
            destination.write_bytes(b"previous archive")
            original_client = httpx.Client
            with patch("eval.run_benchmark.httpx.Client", side_effect=lambda **kwargs: original_client(
                transport=httpx.MockTransport(lambda request: httpx.Response(200, content=b"not a zip")))):
                from zipfile import BadZipFile
                with self.assertRaises(BadZipFile):
                    download_archive("https://example.invalid/sample.zip", destination)
            self.assertEqual(destination.read_bytes(), b"previous archive")
            self.assertEqual(list(Path(directory).iterdir()), [destination])

    def test_local_archive_prepare_validates_real_ingestion_and_anchor_without_model(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "eval").mkdir()
            (root / "data/sigma_rules").mkdir(parents=True)
            (root / "data/sigma_rules/test.yml").write_text(
                "title: Test anchor\nlogsource:\n  product: windows\n  category: process_creation\n"
                "detection:\n  selection:\n    EventID: 1\n  condition: selection\n", encoding="utf-8")
            case = {"id": "covenant_sc_query", "log_path": "data/logs/test.jsonl", "report_path": "unused.json",
                    "rule_name": "Test anchor", "anchor_log_id": "otrf:host.json:1", "max_validation_retries": 0}
            (root / "eval/cases.json").write_text(json.dumps([case]), encoding="utf-8")
            archive = root / "input.zip"
            with ZipFile(archive, "w") as target:
                target.writestr("host.json", json.dumps({"Hostname": "host-a", "EventID": 1,
                    "Channel": "Microsoft-Windows-Sysmon/Operational", "UtcTime": "2025-01-01T00:00:00Z"}))
            with patch("eval.run_benchmark.ROOT", root), patch("eval.run_eval.ROOT", root), \
                    patch("eval.run_eval.RULES_PATH", root / "data/sigma_rules"), \
                    patch("eval.run_benchmark.run_case") as model, \
                    patch("eval.run_benchmark.download_archive") as network:
                self.assertEqual(main(["--archive", str(archive)]), 0)
            model.assert_not_called()
            network.assert_not_called()
            summary = json.loads((root / "eval/results/benchmark_covenant_sc_query.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["status"], "prepared")
            self.assertEqual(summary["ingestion"]["records"], 1)
            self.assertEqual(summary["ingestion"]["sigma_alerts"], 1)
            self.assertIsNone(summary["source"]["revision"])
            self.assertEqual(len(summary["source"]["archive_sha256"]), 64)
