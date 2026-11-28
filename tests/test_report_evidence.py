import unittest

from main import render_report
from src.report_evidence import normalize_observations,separate_observations
from src.schema import AttackChainReport,FoldedAlert,InitialAlert,LogRecord
from src.orchestrator import _Investigation,_merge
from support import node,record,report_data


class ReportEvidenceTests(unittest.TestCase):
    def test_inconclusive_observations_are_preserved_without_attack_submission(self):
        row=record('observed')
        before=AttackChainReport.model_validate(report_data([node(row)]) | {'verdict':'inconclusive'})
        after,moved=separate_observations(before)
        self.assertEqual(after.timeline,[])
        self.assertEqual(after.affected_hosts,[])
        self.assertEqual(moved,['observed'])
        self.assertEqual(after.observations,before.timeline)
        self.assertEqual(after.verdict,before.verdict)
        self.assertEqual(separate_observations(after),(after,[]))
        markdown=render_report(after)
        self.assertIn('调查观察（未确认为攻击）',markdown)
        self.assertIn('observed',markdown)

    def test_confirmed_attack_is_not_reclassified_or_dropped(self):
        report=AttackChainReport.model_validate(report_data([node(record('attack'))]))
        self.assertEqual(separate_observations(report),(report,[]))

    def test_shared_observations_do_not_merge_unrelated_incidents(self):
        observed=node(record('context'))
        items=[]
        for index in (1,2):
            row=record(f'attack-{index}',host=f'host-{index}')
            report=AttackChainReport.model_validate(report_data([node(row)]) | {'observations':[observed]})
            alert=InitialAlert(rule_name='Review',severity='medium',matched_log_id=row['log_id'],
                host=row['host'],timestamp=row['timestamp'],summary='Review')
            folded=FoldedAlert(alert=alert,duplicate_count=0,folded_log_ids=[row['log_id']])
            items.append(_Investigation(index,[folded],report,{row['log_id']:LogRecord.model_validate(row)},{}))
        reports,_=_merge(items)
        self.assertEqual(len(reports),2)
        self.assertTrue(all(r.report.observations[0].supporting_log_ids==['context'] for r in reports))
        items[1].evidence=items[0].evidence
        items[1].report=items[0].report
        reports,_=_merge(items)
        self.assertEqual(len(reports),1)
        self.assertEqual(len(reports[0].report.observations),2)

    def test_only_observation_metadata_is_repaired_from_existing_sources(self):
        source=LogRecord.model_validate(record('context'))
        attack=node(record('attack'))
        observed=node(record('context',host='wrong'),timestamp='2025-01-01T00:03:00Z')
        report=AttackChainReport.model_validate(report_data([attack]) | {'observations':[observed]})
        normalized,changes=normalize_observations(report,{'context':source})
        self.assertEqual(normalized.timeline,report.timeline)
        self.assertEqual(normalized.observations[0].host,source.host)
        self.assertEqual(normalized.observations[0].timestamp,source.timestamp)
        self.assertEqual(normalized.observations[0].supporting_log_ids,['context'])
        self.assertTrue(changes)
        unchanged,_=normalize_observations(report,{})
        self.assertEqual(unchanged.observations,report.observations)
