"""Paired corroboration ablation with frozen model outputs and explicit labels."""

from __future__ import annotations

import json
import hashlib
import argparse
from pathlib import Path
import sys
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    sys.path.insert(0, str(ROOT))

from eval.evidence_eval import EvidenceLabels, score_evidence
from src.agent import APTHunterAgent
from src.corroboration import corroborate_report, expand_evidence
from src.log_engine import LogEngine
from src.schema import AttackChainReport, LogRecord
from src.tools import LogTools


def replay_calls(engine, trace):
    if trace.get('data_view_version',1)<engine.data_view_version:
        with LogEngine(engine.log_path,recover_sysmon_source=False) as legacy:
            return replay_calls(legacy,trace)
    tools = LogTools(engine)
    evidence = {}
    for call in trace['tool_calls']:
        if 'returned_log_ids' in call:
            identities=call['returned_log_ids']
            for index in range(0,len(identities),engine.max_query_limit):
                evidence.update({row['log_id']:LogRecord.model_validate(row)
                    for row in engine.get_logs_by_ids(identities[index:index+engine.max_query_limit])})
            continue
        if call.get('arguments') is None:
            continue
        result = tools.execute_tool(call['tool'], call['arguments'])
        if isinstance(result, list):
            evidence.update({row['log_id']: LogRecord.model_validate(row) for row in result})
    return evidence


def evaluate(report, trace, engine, records, labels, output):
    began = perf_counter()
    evidence = replay_calls(engine, trace)
    before = score_evidence(report, records, labels)
    existing, initial_changes = corroborate_report(report, evidence)
    existing_score = score_evidence(existing, records, labels)
    after,details=expand_evidence(report,evidence,engine.get_action_evidence)
    plans=details['lookup_calls']
    changes=details['additions']
    APTHunterAgent._verify_report(after, evidence)
    assert after.model_dump(exclude={'timeline'}) == report.model_dump(exclude={'timeline'})
    for first, second in zip(report.timeline, after.timeline, strict=True):
        assert first.model_dump(exclude={'supporting_log_ids'}) == second.model_dump(exclude={'supporting_log_ids'})
        assert set(first.supporting_log_ids) <= set(second.supporting_log_ids)
    score = score_evidence(after, records, labels)
    output.mkdir(parents=True, exist_ok=True)
    (output/'before.json').write_text(report.model_dump_json(indent=2)+'\n', encoding='utf-8')
    (output/'after.json').write_text(after.model_dump_json(indent=2)+'\n', encoding='utf-8')
    result = {'before': before, 'existing_only': existing_score, 'after_followup': score,
              'abstentions':details['abstentions'],
              'existing_additions': initial_changes, 'all_additions': changes, 'queries': plans,
              'seconds': perf_counter()-began, 'model_calls': 0,
              'scope': 'Frozen-output postprocessing ablation; not fresh end-to-end model performance.'}
    (output/'score.json').write_text(json.dumps(result, indent=2)+'\n', encoding='utf-8')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-name', default='corroboration_v1')
    args = parser.parse_args()
    if not args.run_name.replace('_','').replace('-','').isalnum():
        parser.error('run-name must contain letters, digits, underscores or hyphens')
    output = ROOT/'eval/results/experiments'/args.run_name
    corpus = ROOT/'data/logs/otrf_apt29_day1.jsonl'
    snapshot = ROOT/'eval/results/experiments/apt29_compact'
    report = AttackChainReport.model_validate_json((snapshot/'report_apt29_day1.json').read_text(encoding='utf-8'))
    trace = json.loads((snapshot/'report_apt29_day1.trace.json').read_text(encoding='utf-8'))
    spec = json.loads((ROOT/'eval/apt29_core_labels.json').read_text(encoding='utf-8'))
    steps = [{'name': step['name'], 'log_ids': [spec['prefix']+str(line) for line in step['lines']]}
             for step in spec['steps']]
    positive = [key for step in steps for key in step['log_ids']]
    with LogEngine(corpus) as engine:
        records = {}
        with corpus.open(encoding='utf-8') as source:
            for line in source:
                row = LogRecord.model_validate_json(line)
                records[row.log_id] = row
        labels = EvidenceLabels(policy=spec['scope'], provenance=spec['annotation_basis'],
            positive_ids=positive, negative_ids=[], unknown_ids=sorted(records.keys()-set(positive)), steps=steps)
        public = evaluate(report, trace, engine, records, labels, output/'apt29')
    # Replay both baseline and compact reports; benign controls must not expand.
    cases = json.loads((ROOT/'eval/results/challenge_v1/manifest.json').read_text(encoding='utf-8'))
    controlled = []
    for variant in ('baseline','compact'):
        for case in cases:
            location = ROOT/'eval/results/experiments/v1'/variant/case['id']
            report = AttackChainReport.model_validate_json((location/'report.json').read_text(encoding='utf-8'))
            trace = json.loads((location/'trace.json').read_text(encoding='utf-8'))
            records = {row.log_id: row for line in Path(case['logs']).read_text(encoding='utf-8').splitlines()
                       if (row := LogRecord.model_validate_json(line))}
            labels = EvidenceLabels.model_validate_json(Path(case['labels']).read_text(encoding='utf-8'))
            with LogEngine(case['logs']) as engine:
                result = evaluate(report, trace, engine, records, labels, output/variant/case['id'])
            controlled.append({'variant': variant, 'case': case['id'], 'split': case['split'],
                'before_f1': result['before']['f1_known'], 'after_f1': result['after_followup']['f1_known'],
                'added': len(result['all_additions']), 'after_fp': result['after_followup']['false_positive']})
    summary = {'apt29_partial_labels': public, 'controlled': controlled,
               'source_sha256': {
                   str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
                   for path in (ROOT/'src/corroboration.py', ROOT/'eval/apt29_core_labels.json',
                                snapshot/'report_apt29_day1.json', snapshot/'report_apt29_day1.trace.json')},
               'scope': 'Partial real-data core recall plus exact synthetic negative controls; no full real-data F1 claim.'}
    # A second public corpus was downloaded and inspected before any report was
    # generated. Its labels and limitations are separate from the APT29 target.
    smb_spec = json.loads((ROOT/'eval/smbexec_core_labels.json').read_text(encoding='utf-8'))
    smb_location = ROOT/'eval/results/experiments/smbexec/baseline'
    smb_report = AttackChainReport.model_validate_json((smb_location/'report.json').read_text(encoding='utf-8'))
    smb_trace = json.loads((smb_location/'report.trace.json').read_text(encoding='utf-8'))
    smb_steps = [{'name': step['name'], 'log_ids': [smb_spec['prefix']+str(line) for line in step['lines']]}
                 for step in smb_spec['steps']]
    smb_positive = [key for step in smb_steps for key in step['log_ids']]
    smb_negative = [smb_spec['prefix']+str(line) for line in smb_spec['negative_lines']]
    smb_path = ROOT/'data/logs/otrf_empire_smbexec.jsonl'
    with LogEngine(smb_path) as engine:
        smb_records = {row.log_id: row for line in smb_path.read_text(encoding='utf-8').splitlines()
                       if (row := LogRecord.model_validate_json(line))}
        for step in smb_spec['steps']:
            for number in step['lines']:
                row = smb_records[smb_spec['prefix']+str(number)]
                assert row.event_id in step['event_ids']
                assert step['contains'].casefold() in row.model_dump_json().casefold()
        smb_labels = EvidenceLabels(policy=smb_spec['scope'], provenance=smb_spec['annotation_basis'],
            positive_ids=smb_positive, negative_ids=smb_negative,
            unknown_ids=sorted(smb_records.keys()-set(smb_positive)-set(smb_negative)), steps=smb_steps)
        summary['smbexec_partial_labels'] = evaluate(smb_report, smb_trace, engine, smb_records, smb_labels, output/'smbexec')
    (output/'summary.json').write_text(json.dumps(summary, indent=2)+'\n', encoding='utf-8')
    print('APT29 core hits:', public['before']['true_positive'], '->', public['after_followup']['true_positive'])
    print('APT29 core steps:', public['before']['step_coverage'], '->', public['after_followup']['step_coverage'])
    print('Controlled F1 regressions:', sum(row['after_f1'] < row['before_f1'] for row in controlled))
    print('SMBExec:', summary['smbexec_partial_labels']['before']['true_positive'], '->',
          summary['smbexec_partial_labels']['after_followup']['true_positive'], 'core hits; known FP:',
          summary['smbexec_partial_labels']['after_followup']['false_positive'])
    print(output/'summary.json')


if __name__ == '__main__':
    main()
