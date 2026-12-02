from pathlib import Path
from unittest import TestCase

from submission_agent.detection import evaluate
from submission_agent.log_engine import LogEngine, ROW_VALUES
from submission_agent.prediction import EvidenceNode
from submission_agent.provenance import ProvenanceIndex, resource_key, script_execution


def row(log_id, ts, **fields):
    from submission_agent.records import LogRecord
    return LogRecord(log_id, 'host/events.json', 1, fields.pop('source_type', 'ecar'),
                     canonical_host=fields.pop('canonical_host', 'host'), ts=ts, **fields)


def theft():
    return [row('start', 100, action='create', pid='10', image='/opt/unknown', command='/opt/unknown'),
            row('read', 101, action='read', pid='10', image='/opt/unknown', target='/etc/shadow'),
            row('stage', 102, action='file_write', pid='10', image='/opt/unknown', target='/tmp/opaque.cache'),
            row('send', 103, action='flow', pid='10', image='/opt/unknown', src_ip='10.1.1.2',
                dst_ip='203.0.113.9', src_port='42101', dst_port='443', protocol='tcp')]


class ProvenanceTests(TestCase):
    def graph(self, records):
        engine = LogEngine(Path('.'))
        self.addCleanup(engine.__exit__, None, None, None)
        engine._insert([ROW_VALUES(record) for record in records])
        return ProvenanceIndex(engine).build()

    def test_unfamiliar_read_stage_send_chain_does_not_need_legacy_alerts(self):
        records = theft()
        self.assertTrue(all(evaluate(record, 1, 1).score == 0 for record in records))
        graph = self.graph(records)
        self.assertTrue(any(chain.admissible for chain in graph.chains))
        nodes = [EvidenceNode(['read', 'stage', 'send'], ['TA0006'], 'high')]
        self.assertTrue({'read', 'stage', 'send'} <= graph.confirmed_ids(nodes))
        self.assertEqual(graph.tactics_for('read'), {'TA0006'})

    def test_rare_process_and_remote_connection_alone_do_not_qualify(self):
        graph = self.graph([theft()[0], theft()[3]])
        self.assertFalse(any(chain.admissible for chain in graph.chains))

    def test_reversed_access_after_transfer_is_not_theft_chain(self):
        records = theft()
        records[1].ts = 105
        graph = self.graph(records)
        self.assertFalse(any(chain.admissible for chain in graph.chains))

    def test_pid_reuse_and_source_host_conflicts_do_not_share_state(self):
        records = theft()
        records.extend([row('stop', 101.5, action='terminate', pid='10', image='/opt/unknown'),
                        row('reuse', 101.8, action='create', pid='10', image='/opt/unknown', command='/opt/unknown')])
        graph = self.graph(records)
        self.assertEqual(graph.instance_for('read'), 'start')
        self.assertEqual(graph.instance_for('stage'), 'reuse')
        self.assertFalse(any(chain.admissible for chain in graph.chains))
        records = theft()
        records[1].canonical_host = 'other'
        graph = self.graph(records)
        self.assertIsNone(graph.instance_for('read'))
        self.assertFalse(any(chain.admissible for chain in graph.chains))

    def test_two_suspicious_siblings_do_not_form_a_causal_chain(self):
        records = [row('parent', 10, action='create', pid='1', image='/bin/launcher'),
                   row('one', 100, action='create', pid='10', ppid='1', image='/opt/one', parent='/bin/launcher'),
                   row('read', 101, action='read', pid='10', image='/opt/one', target='/etc/shadow'),
                   row('two', 102, action='create', pid='20', ppid='1', image='/opt/two', parent='/bin/launcher'),
                   row('inject', 103, action='inject', pid='20', image='/opt/two', target='/opt/victim')]
        graph = self.graph(records)
        self.assertFalse(any(chain.admissible for chain in graph.chains))

    def test_file_version_edge_is_directed_and_future_write_is_not_a_cause(self):
        records = [row('writer', 100, action='create', pid='10', image='/opt/writer'),
                   row('write', 101, action='file_write', pid='10', image='/opt/writer', target='/tmp/program'),
                   row('exec', 102, action='create', pid='20', image='/tmp/program')]
        graph = self.graph(records)
        links = graph.engine.db.execute('SELECT writer, consumer, kind FROM pg_artifacts').fetchall()
        self.assertIn(('write', 'exec', 'write_exec'), links)
        records[1].ts = 103
        graph = self.graph(records)
        self.assertEqual(graph.engine.db.execute('SELECT count(*) FROM pg_artifacts').fetchone()[0], 0)

    def test_ambiguous_simultaneous_writers_are_not_resolved_arbitrarily(self):
        records = [row('a', 10, action='create', pid='10', image='/opt/a'),
                   row('b', 10, action='create', pid='20', image='/opt/b'),
                   row('wa', 11, action='file_write', pid='10', image='/opt/a', target='/tmp/tool'),
                   row('wb', 11, action='file_write', pid='20', image='/opt/b', target='/tmp/tool'),
                   row('exec', 12, action='create', pid='30', image='/tmp/tool')]
        graph = self.graph(records)
        self.assertEqual(graph.engine.db.execute('SELECT count(*) FROM pg_artifacts').fetchone()[0], 0)

    def test_model_must_cite_multiple_observed_operations(self):
        graph = self.graph(theft())
        self.assertEqual(graph.confirmed_ids([EvidenceNode(['read'], ['TA0006'], 'high')]), set())
        self.assertEqual(graph.confirmed_ids([EvidenceNode(['read', 'send'], ['TA0006'], 'medium')]), set())
        self.assertEqual(graph.confirmed_ids([EvidenceNode(['stage', 'send'], [], 'high')]), set())

    def test_linux_paths_are_case_sensitive_and_windows_paths_are_not(self):
        self.assertNotEqual(resource_key('/tmp/Tool'), resource_key('/tmp/tool'))
        self.assertEqual(resource_key('C:\\TEMP\\Tool.EXE'), resource_key('c:/temp/tool.exe'))

    def test_renaming_opaque_identifiers_and_time_shift_preserves_structure(self):
        first = self.graph(theft())
        records = theft()
        for record in records:
            record.log_id = 'renamed-' + record.log_id
            record.canonical_host = 'different'
            record.ts += 12345
            record.image = '/srv/other-worker'
            if record.action == 'create':
                record.command = record.image
            if record.action == 'file_write':
                record.target = '/var/tmp/different.bin'
        second = self.graph(records)
        self.assertEqual(any(chain.admissible for chain in first.chains), any(chain.admissible for chain in second.chains))

    def test_non_init_shared_parent_does_not_join_siblings(self):
        records = [row('parent', 10, action='create', pid='99', image='/bin/launcher'),
                   row('one', 100, action='create', pid='10', ppid='99', image='/opt/one', parent='/bin/launcher'),
                   row('read', 101, action='read', pid='10', image='/opt/one', target='/etc/shadow'),
                   row('two', 102, action='create', pid='20', ppid='99', image='/opt/two', parent='/bin/launcher'),
                   row('inject', 103, action='inject', pid='20', image='/opt/two', target='/opt/victim')]
        self.assertFalse(any(chain.admissible for chain in self.graph(records).chains))

    def test_guid_and_session_conflicts_cannot_be_joined_by_pid(self):
        for field in ('process_guid', 'session_id', 'logon_id'):
            records = theft()
            setattr(records[0], field, 'first')
            setattr(records[1], field, 'other')
            graph = self.graph(records)
            self.assertIsNone(graph.instance_for('read'))
            self.assertFalse(any(chain.admissible for chain in graph.chains))

    def test_common_process_still_qualifies_with_multiple_operations(self):
        records = theft()
        records.extend(row('normal-' + str(i), 10 + i, action='create', pid=str(100 + i),
                           image='/opt/unknown', command='/opt/unknown') for i in range(5))
        self.assertTrue(any(chain.admissible for chain in self.graph(records).chains))

    def test_same_timestamp_and_distant_events_do_not_imply_order(self):
        for offset in (0, 10000):
            records = theft()
            if offset:
                records[-1].ts += offset
            else:
                for item in records[1:]:
                    item.ts = 101
            self.assertFalse(any(chain.admissible for chain in self.graph(records).chains))

    def test_script_execution_is_anchored_and_linux_case_sensitive(self):
        start = row('script', 10, action='create', image='/bin/sh', command='/bin/sh /tmp/Tool.sh')
        self.assertTrue(script_execution(start, '/tmp/Tool.sh'))
        self.assertFalse(script_execution(start, '/tmp/tool.sh'))
        start.command = '/bin/sh -c "echo /tmp/Tool.sh"'
        self.assertFalse(script_execution(start, '/tmp/Tool.sh'))

    def test_normal_memory_reader_and_package_install_are_not_candidates(self):
        records = theft()
        records[1].action, records[1].target, records[1].detail = 'access_process', 'C:/Windows/System32/lsass.exe', '0x10'
        self.assertFalse(any(chain.admissible for chain in self.graph(records).chains))
        records = theft()
        for item in records:
            item.image = '/usr/bin/apt-get'
        records[1].action, records[1].target = 'module', '/usr/lib/package-runtime.so'
        self.assertFalse(any(chain.admissible for chain in self.graph(records).chains))

    def test_graph_merge_can_admit_unknown_chain_with_empty_rule_baseline(self):
        from submission_agent.merging import merge_prediction
        from submission_agent.prediction import empty_prediction
        records = theft()
        graph = self.graph(records)
        nodes = [EvidenceNode(['read', 'stage', 'send'], ['TA0006', 'TA0009'], 'high')]
        baseline = empty_prediction()
        ids = {item.log_id for item in records}
        self.assertEqual(merge_prediction(graph.engine, nodes, baseline, {}, ids), baseline)
        prediction = merge_prediction(graph.engine, nodes, baseline, {}, ids, provenance=graph)
        self.assertTrue({'read', 'stage', 'send'} <= set(prediction['physical_id_set']))
        self.assertIn('read', prediction['ta_physical_ids']['TA0006'])

    def test_graph_tool_obeys_output_limit_and_only_reveals_shown_ids(self):
        import json
        from submission_agent.agent import APTHunterAgent
        from submission_agent.gateway import BudgetPool, Gateway
        graph = self.graph(theft())
        agent = APTHunterAgent(graph.engine, Gateway('', '', []), BudgetPool().allocate(1))
        agent.provenance = graph
        for limit in (2, 20, 200, 1600):
            seen = {'read': graph.chains[0].rows['read']}
            result = agent._inspect({'mode': 'causal_chain', 'anchor': 'read'}, seen, max_chars=limit)
            self.assertLessEqual(len(json.dumps(result)), limit)
            shown = {item['log_id'] for item in result.get('operations', [])} if isinstance(result, dict) else set()
            self.assertEqual(set(seen), {'read'} | shown)

    def test_authenticated_handoff_requires_matching_flow_account_and_session(self):
        records = theft()
        records[-1].user = 'alice'
        records.extend([
            row('peer', 103, canonical_host='target', action='flow', user='alice', src_ip='10.1.1.2',
                dst_ip='203.0.113.9', src_port='42101', dst_port='443', protocol='tcp'),
            row('login', 104, canonical_host='target', action='login', user='alice', src_ip='10.1.1.2', session_id='17'),
            row('target-start', 105, canonical_host='target', action='create', pid='88', user='alice',
                session_id='17', image='/opt/remote')])
        graph = self.graph(records)
        self.assertTrue(any(edge.kind == 'logon_execution' for chain in graph.chains for edge in chain.relations))
        records[-1].user = 'bob'
        graph = self.graph(records)
        self.assertFalse(any(edge.kind == 'logon_execution' for chain in graph.chains for edge in chain.relations))

    def test_sensor_mirrors_do_not_create_independent_operations(self):
        records = theft()[:2]
        records += [row('mirror-start', 100, source_type='sysmon', action='create', pid='10', image='/opt/unknown', command='/opt/unknown'),
                    row('mirror-read', 101, source_type='sysmon', action='read', pid='10', image='/opt/unknown', target='/etc/shadow')]
        graph = self.graph(records)
        self.assertFalse(any(chain.admissible for chain in graph.chains))

    def test_verified_creation_mirror_can_bridge_distinct_sensor_operations(self):
        records = theft()
        records.extend([row('mirror-start', 100, source_type='sysmon', action='create', pid='10', image='/opt/unknown', command='/opt/unknown')])
        for item in records[2:4]:
            item.source_type = 'sysmon'
        graph = self.graph(records)
        self.assertTrue(any(chain.admissible for chain in graph.chains))
        records[-1].command = '/opt/unknown --different-session'
        graph = self.graph(records)
        self.assertFalse(any(chain.admissible for chain in graph.chains))

    def test_write_execute_and_credential_operation_link_without_a_shared_parent(self):
        records = [row('writer', 100, action='create', pid='10', image='/opt/opaque'),
                   row('write', 101, action='file_write', pid='10', image='/opt/opaque', target='/tmp/other'),
                   row('execute', 102, action='create', pid='20', image='/tmp/other'),
                   row('secret', 103, action='read', pid='20', image='/tmp/other', target='/etc/shadow')]
        graph = self.graph(records)
        self.assertTrue(any(chain.admissible for chain in graph.chains))
        records[1].target = '/tmp/different'
        self.assertFalse(any(chain.admissible for chain in self.graph(records).chains))

    def test_unfamiliar_drop_execute_connect_is_a_candidate_not_an_automatic_verdict(self):
        from submission_agent.merging import merge_prediction
        from submission_agent.prediction import empty_prediction
        records = [row('writer', 100, action='create', pid='10', image='/opt/opaque'),
                   row('write', 101, action='file_write', pid='10', image='/opt/opaque', target='/tmp/other'),
                   row('execute', 102, action='create', pid='20', image='/tmp/other'),
                   row('connect', 103, action='flow', pid='20', image='/tmp/other', src_ip='10.1.1.2',
                       dst_ip='203.0.113.9', src_port='42101', dst_port='443', protocol='tcp')]
        graph = self.graph(records)
        self.assertTrue(any(chain.admissible for chain in graph.chains))
        baseline = empty_prediction()
        self.assertEqual(merge_prediction(graph.engine, [], baseline, {}, {row.log_id for row in records},
                                          provenance=graph), baseline)

    def test_candidate_retrieval_reports_channel_truncation(self):
        records = [row('a', 10, action='create', pid='10', image='/opt/a')]
        records.extend(row('read-' + str(i), 11 + i, action='read', pid='10', image='/opt/a', target='/etc/shadow')
                       for i in range(20))
        graph = self.graph(records)
        self.assertTrue(graph.stats['channel_limit_reached'])
        self.assertEqual(graph.stats['seed_events'], 12)

    def test_node_truncation_discards_dangling_edges_without_losing_other_candidates(self):
        from unittest.mock import patch
        from submission_agent import provenance
        records = [row('writer', 100, action='create', pid='10', image='/opt/opaque'),
                   row('write', 101, action='file_write', pid='10', image='/opt/opaque', target='/tmp/other'),
                   row('execute', 102, action='create', pid='20', image='/tmp/other'),
                   row('secret', 103, action='read', pid='20', image='/tmp/other', target='/etc/shadow')]
        with patch.object(provenance, 'MAX_NODES', 3):
            graph = self.graph(records)
        self.assertTrue(any(chain.truncated for chain in graph.chains))
        self.assertTrue(all(edge.source in chain.rows and edge.target in chain.rows
                            for chain in graph.chains for edge in chain.relations))

    def test_runner_investigates_graph_without_any_rule_alert(self):
        import json
        import tempfile
        from unittest.mock import patch
        from submission_agent import runner
        from submission_agent.gateway import BudgetPool

        class Gateway:
            models = ['test-only']
            requests = []

            def complete(self, messages, tools, budget, *args, **kwargs):
                initial = json.loads(messages[1]['content'])
                self.requests.append(initial)
                nodes = [dict(verdict='malicious', confidence='high', supporting_log_ids=['pr-' + item],
                              tactic_ids=['TA0006'] if item == 'read' else []) for item in ('read', 'stage', 'send')]
                return 'test-only', {'content': json.dumps({'nodes': nodes})}

        records = theft()
        for item in records:
            item.log_id = 'pr-' + item.log_id
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'data').mkdir()
            index = root / 'Label_Index.json'
            index.write_text(json.dumps({item.log_id: dict(filepath='data/host/ecar.json', linenumber=i)
                                         for i, item in enumerate(records, 1)}), encoding='utf-8')
            def load(engine, grouped, check):
                engine._insert([ROW_VALUES(item) for item in records])
            gateway = Gateway()
            with patch.object(LogEngine, 'load', load):
                result, count = runner.analyze(index, root / 'data', gateway, BudgetPool().allocate(21))
        self.assertEqual(count, 4)
        self.assertEqual(len(gateway.requests), 1)
        self.assertEqual(gateway.requests[0]['investigation_kind'], 'causal_chain')
        self.assertTrue({'pr-read', 'pr-stage', 'pr-send'} <= set(result['physical_id_set']))
