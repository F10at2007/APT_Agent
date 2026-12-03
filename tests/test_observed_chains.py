"""Regressions for incomplete lifecycles and interleaved remote chains."""
from pathlib import Path
import sys
from unittest import TestCase

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from benchmark_chains import fixture
from submission_agent.log_engine import LogEngine, ROW_VALUES
from submission_agent.prediction import EvidenceNode, empty_prediction
from submission_agent.merging import merge_prediction
from submission_agent.provenance import ProvenanceIndex
from test_provenance import row, theft


class ObservedChainsTests(TestCase):
    def graph(self, records):
        engine = LogEngine(Path(__file__).resolve().parents[1])
        self.addCleanup(engine.__exit__, None, None, None)
        engine._insert([ROW_VALUES(r) for r in records])
        return ProvenanceIndex(engine).build()

    def test_missing_start_uses_real_observation_and_merge_path(self):
        records = theft()[1:]
        for item in records:
            item.process_guid = 'stable-guid'
        graph = self.graph(records)
        self.assertEqual(graph.stats['observed_instances'], 1)
        self.assertEqual(graph.instance_for('send'), 'read')
        self.assertEqual(graph.engine.db.execute("SELECT count(*) FROM logs WHERE action = 'create'").fetchone()[0], 0)
        nodes = [EvidenceNode(['read', 'stage', 'send'], ['TA0006'], 'high')]
        prediction = merge_prediction(graph.engine, nodes, empty_prediction(), {},
                                      {r.log_id for r in records}, provenance=graph)
        self.assertEqual(set(prediction['physical_id_set']), {'read', 'stage', 'send'})

    def test_missing_start_does_not_guess_identity_from_pid(self):
        graph = self.graph(theft()[1:])
        self.assertEqual(graph.stats['observed_instances'], 0)
        self.assertFalse(any(c.admissible for c in graph.chains))

    def test_conflicting_guid_pid_image_user_or_session_is_rejected(self):
        for field, value in (('pid', '99'), ('image', '/opt/other'), ('session_id', '2'),
                             ('logon_id', '2'), ('user', 'bob')):
            with self.subTest(field=field):
                records = theft()[1:]
                for item in records:
                    item.process_guid, item.session_id, item.logon_id, item.user = 'g', '1', '1', 'alice'
                setattr(records[-1], field, value)
                graph = self.graph(records)
                self.assertEqual(graph.stats['observed_instances'], 0)

    def test_missing_guid_member_is_not_bound_to_observed_interval(self):
        records = theft()[1:]
        for item in records:
            item.process_guid = 'g'
        records.insert(1, row('no-guid', 101.5, action='read', pid='10', image='/opt/unknown', target='/etc/shadow'))
        graph = self.graph(records)
        self.assertIsNone(graph.instance_for('no-guid'))

    def test_pid_lifecycle_boundary_prevents_guid_recovery(self):
        records = theft()[1:]
        for item in records:
            item.process_guid = 'g'
        records.append(row('stop', 101.5, action='terminate', pid='10', image='/opt/unknown'))
        graph = self.graph(records)
        self.assertEqual(graph.stats['observed_instances'], 0)

    def test_existing_start_conflict_never_falls_back_to_recovered_guid(self):
        records = theft()
        records[0].process_guid = 'first'
        for item in records[1:]:
            item.process_guid = 'different'
        graph = self.graph(records)
        self.assertEqual(graph.stats['observed_instances'], 0)
        self.assertIsNone(graph.instance_for('read'))

    def test_late_sensitive_read_survives_action_cap_and_context(self):
        records = theft()
        records[1].ts = 102
        records[2].ts, records[3].ts = 103, 104
        records.extend(row('routine-' + str(i), 100.1 + i / 10, action='read', pid='10',
                           image='/opt/unknown', target='/srv/catalog') for i in range(12))
        graph = self.graph(records)
        chain = next(c for c in graph.chains if c.admissible)
        self.assertIn('read', {r['log_id'] for r in chain.context()['operations']})

    def test_two_interleaved_remote_chains_preserve_steps_without_crossing_accounts(self):
        rows, steps = fixture(90, 'handoff')
        graph = self.graph(rows)
        chains = [c for c in graph.chains if c.admissible]
        self.assertTrue(all(any(step <= c.supported_ids for c in chains) for step in steps))
        self.assertTrue(all(not (steps[0] | steps[1]) <= c.supported_ids for c in chains))

    def test_ambiguous_remote_login_cannot_establish_handoff(self):
        rows, _ = fixture(91, 'handoff', background=0)
        login = next(r for r in rows if r.action == 'login')
        from dataclasses import replace
        rows.append(replace(login, log_id='duplicate-login'))
        graph = self.graph(rows)
        self.assertFalse(any(e.kind == 'authenticated_handoff' and e.target == login.log_id
                             for c in graph.chains for e in c.relations))

    def test_backward_search_is_bounded_and_respects_deadline(self):
        rows, _ = fixture(92, 'handoff', background=0)
        graph = self.graph(rows)
        def expired():
            raise TimeoutError('fixture deadline')
        with self.assertRaises(TimeoutError):
            graph.neighborhood(next(r.log_id for r in rows if r.action == 'create'), set(), expired)
