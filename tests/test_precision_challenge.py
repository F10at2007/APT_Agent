import json
from pathlib import Path
import tempfile
import unittest

from eval.build_precision_challenge import build_case
from eval.evidence_eval import EvidenceLabels


class PrecisionChallengeTests(unittest.TestCase):
    def test_exact_labels_and_disjoint_benign_twins_survive_mixed_scenarios(self):
        with tempfile.TemporaryDirectory() as directory:
            case=build_case(Path(directory),'mixed_service',71,background=10)
            rows=[json.loads(line) for line in Path(case['logs']).read_text(encoding='utf-8').splitlines()]
            labels=EvidenceLabels.model_validate_json(Path(case['labels']).read_text(encoding='utf-8'))
            self.assertEqual(set(labels.positive_ids)|set(labels.negative_ids),{r['log_id'] for r in rows})
            self.assertEqual(len(labels.positive_ids),4)
            reused=[r for r in rows if r.get('pid')=='5000' and r.get('event_id')=='1']
            self.assertEqual(len(reused),2)
            self.assertNotEqual(reused[0]['process_guid'],reused[1]['process_guid'])
            self.assertEqual(len(set(labels.positive_ids)&{r['log_id'] for r in reused}),1)

    def test_novel_command_matches_its_raw_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            case=build_case(Path(directory),'novel_inventory',71,background=1)
            alert=json.loads(Path(case['alert']).read_text(encoding='utf-8'))
            row=next(json.loads(line) for line in Path(case['logs']).read_text(encoding='utf-8').splitlines()
                     if json.loads(line)['log_id']==alert['matched_log_id'])
            self.assertEqual(row['command_line'],json.loads(row['raw_msg'])['command_line'])

    def test_v2_records_actual_dump_target_rather_than_guessing_pid_768(self):
        with tempfile.TemporaryDirectory() as directory:
            case=build_case(Path(directory),'mixed_service',71,background=1,version=2)
            rows=[json.loads(line) for line in Path(case['logs']).read_text(encoding='utf-8').splitlines()]
            access=next(r for r in rows if r.get('event_id')=='10')
            self.assertTrue(access['target_image'].endswith('lsass.exe'))
            labels=EvidenceLabels.model_validate_json(Path(case['labels']).read_text(encoding='utf-8'))
            self.assertIn(access['log_id'],labels.positive_ids)
