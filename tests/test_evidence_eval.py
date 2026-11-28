import unittest

from pydantic import ValidationError

from eval.evidence_eval import EvidenceLabels, score_evidence
from src.schema import AttackChainReport, LogRecord
from support import node, record, report_data


class EvidenceEvalTests(unittest.TestCase):
    def setUp(self):
        self.rows = {key: LogRecord.model_validate(record(key)) for key in ('attack', 'benign', 'unknown')}
        self.labels = EvidenceLabels(policy='Direct-action labels', provenance='Controlled test',
            positive_ids=['attack'], negative_ids=['benign'], unknown_ids=['unknown'],
            steps=[{'name': 'action', 'log_ids': ['attack']}])

    def report(self, ids):
        return AttackChainReport.model_validate(report_data([
            node(self.rows['attack'].model_dump(), stage='Observed action', supporting_log_ids=ids)]))

    def test_real_background_and_unknown_citations_are_not_rewarded_as_correct(self):
        score = score_evidence(self.report(['attack', 'benign', 'unknown', 'invented']), self.rows, self.labels)
        self.assertEqual((score['true_positive'], score['false_positive'], score['unknown_predictions']), (1, 2, 1))
        self.assertEqual(score['fabricated_predictions'], 1)
        self.assertEqual(score['precision_lower_bound'], .25)
        self.assertFalse(score['exact_labels'])

    def test_wrong_coordinates_do_not_cover_attack_steps(self):
        report = self.report(['attack'])
        report.timeline[0].host = 'wrong-host'
        score = score_evidence(report, self.rows, self.labels)
        self.assertEqual((score['true_positive'], score['false_negative'], score['step_coverage']), (0, 1, 0))

    def test_incomplete_and_overlapping_annotation_is_rejected(self):
        with self.assertRaises(ValueError):
            score_evidence(self.report(['attack']), {}, self.labels)
        with self.assertRaises(ValidationError):
            EvidenceLabels.model_validate(self.labels.model_dump() | {'negative_ids': ['attack']})
