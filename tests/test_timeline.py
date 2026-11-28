import itertools
import unittest

from src.schema import AttackChainReport, LogRecord
from src.timeline import order_report
from support import node, record, report_data


class TimelineTests(unittest.TestCase):
    def test_permutations_recover_causality_without_losing_or_changing_evidence(self):
        rows = [record('creation', '2025-01-01T00:00:02Z', event_id='1', process_guid='A'),
                record('network', '2025-01-01T00:00:00Z', event_id='3', process_guid='A'),
                record('dns', '2025-01-01T00:00:01Z', event_id='22', process_guid='A')]
        rows = [row | {'channel': 'Microsoft-Windows-Sysmon/Operational'} for row in rows]
        evidence = {row['log_id']: LogRecord.model_validate(row) for row in rows}
        for permutation in itertools.permutations(rows):
            report = AttackChainReport.model_validate(report_data([node(row, i) for i, row in enumerate(permutation, 1)]))
            fixed = order_report(report, evidence)
            self.assertEqual(fixed.timeline[0].supporting_log_ids, ['creation'])
            before = {r.supporting_log_ids[0]: (r.host, r.timestamp, r.description, r.mitre_technique) for r in report.timeline}
            after = {r.supporting_log_ids[0]: (r.host, r.timestamp, r.description, r.mitre_technique) for r in fixed.timeline}
            self.assertEqual(before, after)
            self.assertEqual(fixed, order_report(fixed, evidence))

    def test_same_guid_on_different_hosts_does_not_create_a_causal_edge(self):
        rows = [record('network', event_id='3', process_guid='A', host='host-b'),
                record('creation', event_id='1', process_guid='A')]
        rows = [r | {'channel': 'Microsoft-Windows-Sysmon/Operational'} for r in rows]
        report = AttackChainReport.model_validate(report_data([node(row, i) for i, row in enumerate(rows, 1)]))
        self.assertEqual(order_report(report, {r['log_id']: LogRecord.model_validate(r) for r in rows}), report)

    def test_large_timestamp_inversion_is_not_silently_repaired(self):
        rows = [record('network', '2025-01-01T00:00:00Z', event_id='3', process_guid='A'),
                record('creation', '2025-01-01T00:00:06Z', event_id='1', process_guid='A')]
        rows = [r | {'channel': 'Microsoft-Windows-Sysmon/Operational'} for r in rows]
        report = AttackChainReport.model_validate(report_data([node(row, i) for i, row in enumerate(rows, 1)]))
        self.assertEqual(order_report(report, {r['log_id']: LogRecord.model_validate(r) for r in rows}), report)
