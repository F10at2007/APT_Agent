import json
from pathlib import Path
import tempfile
import unittest

from eval.build_challenge import build_case
from eval.evidence_eval import EvidenceLabels
from src.schema import InitialAlert, LogRecord


class ChallengeTests(unittest.TestCase):
    def test_exact_labels_are_separate_reproducible_and_cover_every_record(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for family in ('dump', 'inventory', 'service_exec', 'service_query'):
                first = build_case(root/'one', family, 17, background=10)
                second = build_case(root/'two', family, 17, background=10)
                self.assertEqual(first['input_sha256'], second['input_sha256'])
                records = [LogRecord.model_validate_json(line) for line in Path(first['logs']).read_text().splitlines()]
                labels = EvidenceLabels.model_validate_json(Path(first['labels']).read_text())
                alert = InitialAlert.model_validate_json(Path(first['alert']).read_text())
                ids = {row.log_id for row in records}
                self.assertEqual(ids, set(labels.positive_ids) | set(labels.negative_ids))
                self.assertIn(alert.matched_log_id, ids)
                self.assertEqual(bool(labels.positive_ids), first['expected_verdict'] == 'malicious')
                for row in records:
                    self.assertNotIn('attack', json.loads(row.raw_msg))
                    self.assertNotIn(row.log_id, {'attack', 'benign'})
