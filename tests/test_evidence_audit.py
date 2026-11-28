import json
import tempfile
import unittest
from unittest.mock import Mock

from src.agent import APTHunterAgent
from src.evidence_audit import AuditResult, apply_review, candidates
from src.log_engine import LogEngine
from src.schema import AttackChainReport, LogRecord
from support import completion, node, record, report_data, settings, write_logs


class EvidenceAuditTests(unittest.TestCase):
    def setUp(self):
        self.anchor = record('anchor', event_id='1')
        self.extra = LogRecord.model_validate(record('extra', event_id='7045'))
        self.report = AttackChainReport.model_validate(report_data([node(self.anchor)]))

    def test_only_explicit_direct_decisions_extend_original_citations(self):
        review = AuditResult.model_validate({'decisions': [dict(log_id='extra', classification='direct',
            node_index=1, reason='Matching service installation')]})
        after, changes = apply_review(self.report, [self.extra], review)
        self.assertEqual(after.timeline[0].supporting_log_ids, ['anchor', 'extra'])
        self.assertEqual(after.model_dump(exclude={'timeline'}), self.report.model_dump(exclude={'timeline'}))
        self.assertEqual(len(changes), 1)
        self.assertEqual(candidates(after, {'extra':self.extra}), [])

    def test_incomplete_fabricated_duplicate_or_invalid_attachment_is_rejected(self):
        direct = dict(log_id='extra', classification='direct', node_index=1, reason='Evidence')
        for decisions in ([], [direct | {'log_id':'invented'}], [direct,direct],
                          [direct | {'node_index':99}],
                          [direct | {'classification':'context'}]):
            with self.subTest(decisions=decisions), self.assertRaises(ValueError):
                apply_review(self.report, [self.extra], AuditResult.model_validate({'decisions':decisions}))

    def test_failed_review_keeps_valid_report_and_benign_does_not_call_model(self):
        with tempfile.TemporaryDirectory() as directory:
            with LogEngine(write_logs(directory, [self.anchor, self.extra.model_dump()])) as engine:
                agent = APTHunterAgent(engine, settings(directory))
                client = Mock()
                client.chat.completions.create.return_value = completion('{"decisions":[]}')
                evidence = {'anchor':LogRecord.model_validate(self.anchor),'extra':self.extra}
                self.assertEqual(agent._audit_evidence(client,self.report,evidence), self.report)
                self.assertEqual(agent.trace['evidence_audit']['status'], 'failed')
                client.reset_mock()
                benign = self.report.model_copy(update={'verdict':'benign'})
                self.assertEqual(agent._audit_evidence(client,benign,evidence), benign)
                client.chat.completions.create.assert_not_called()

    def test_later_repeated_execution_and_other_host_are_not_old_action_evidence(self):
        review=AuditResult.model_validate({'decisions':[dict(log_id='extra',classification='direct',
            node_index=1,reason='Same service name')]})
        for override in ({'host':'other'},{'timestamp':'2025-01-01T00:02:06Z'}):
            row=self.extra.model_copy(update=override)
            self.assertEqual(candidates(self.report,{'extra':row}),[])
            with self.assertRaises(ValueError):
                apply_review(self.report,[row],review)
