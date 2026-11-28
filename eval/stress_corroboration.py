"""Component-level closed-world stress cases; no model-performance claims."""

from datetime import datetime, timedelta, timezone
import json
import argparse
from pathlib import Path
import random
import sys
from uuid import NAMESPACE_URL, uuid5

ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    sys.path.insert(0, str(ROOT))

from src.corroboration import corroborate_report,expand_evidence
from src.log_engine import LogEngine
from src.schema import AttackChainReport, LogRecord
from eval.evidence_eval import EvidenceLabels, score_evidence


def case(seed, family):
    rng = random.Random(seed)
    start = datetime(2025, 1, 1, tzinfo=timezone.utc)
    rows, positive = [], []
    def emit(data, attack=False):
        key = str(uuid5(NAMESPACE_URL, f'{seed}:{family}:{len(rows)}'))
        row = LogRecord(log_id=key, raw_msg='Controlled log fixture', **data)
        rows.append(row)
        if attack:
            positive.append(key)
        return row
    drive = rng.choice(['C','D'])
    path = drive + ':\\Windows\\' + str(uuid5(NAMESPACE_URL, str(seed)))[:8] + '.exe'
    host = f'node-{seed}.lab'
    base = dict(host=host, timestamp=start.isoformat(), channel='Microsoft-Windows-Sysmon/Operational', event_id='1',
                image=path, process_name=path.split('\\')[-1], parent_process='services.exe', process_guid=f'guid-{seed}',
                pid=str(3000+seed), user='LAB\\operator', command_line=path+' --token AaBbCc')
    anchor = emit(base, attack=family != 'benign')
    install = dict(host=host, timestamp=(start+timedelta(seconds=1)).isoformat(), channel='System', event_id='7045',
                   command_line='%SystemRoot%\\'+base['process_name']+' --token AaBbCc', service_name=f'svc-{seed}')
    duplicate = base | {'channel':'Security', 'event_id':'4688', 'process_guid':None, 'pid':hex(3000+seed)}
    if family == 'service':
        emit(install, attack=True)
        controls = [install | {'host':'other.lab'},
                    install | {'timestamp':(start+timedelta(seconds=5,microseconds=1)).isoformat()},
                    install | {'command_line':drive+':\\Other\\'+base['process_name']+' --token AaBbCc'},
                    install | {'command_line':'%SystemRoot%\\'+base['process_name']+' --token aabbcc'}]
    elif family == 'process':
        emit(duplicate, attack=True)
        controls = [duplicate | {'pid':str(99999)}, duplicate | {'user':'LAB\\different'},
                    duplicate | {'command_line':base['command_line'].replace('AaBbCc','aabbcc')},
                    duplicate | {'image':drive+':\\Other\\'+base['process_name']}]
    elif family == 'ambiguous':
        # Unrelated services with indistinguishable image/command/time must not
        # be attributed to the reported process without a service-instance link.
        controls = [install, install | {'service_name':'another-service'}]
    else:
        controls = [install, duplicate]
    for control in controls:
        emit(control)
    rng.shuffle(rows)
    report = AttackChainReport(incident_summary='Controlled report stub for component evaluation.',
        verdict='benign' if family == 'benign' else 'malicious', verdict_rationale='Simulator role; not supplied to matcher.',
        affected_hosts=[] if family == 'benign' else [host],
        timeline=[] if family == 'benign' else [dict(step_index=1, stage='Observed execution',
            timestamp=anchor.timestamp, host=host, description='Observed process creation.',
            supporting_log_ids=[anchor.log_id], confidence='high', tactic_id='TA0002')], unverified_hypotheses=[])
    labels = EvidenceLabels(policy='Simulator event roles; unrelated lookalike events are negative.',
        provenance=f'Controlled component fixture, seed {seed}, family {family}; no model output used.',
        positive_ids=positive, negative_ids=[r.log_id for r in rows if r.log_id not in positive], unknown_ids=[],
        steps=[dict(name='execution',log_ids=positive)] if positive else [])
    return rows, report, labels


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native',action='store_true')
    parser.add_argument('--run-name',default='corroboration_stress')
    parser.add_argument('--seed-start',type=int,default=100)
    args=parser.parse_args()
    if not args.run_name.replace('_','').replace('-','').isalnum():
        parser.error('Invalid run-name')
    root = ROOT/'eval/results/experiments'/args.run_name
    if (root/'summary.json').exists():
        parser.error('Existing result must be preserved')
    root.mkdir(parents=True, exist_ok=True)
    results = []
    for family in ('service','process','ambiguous','benign'):
        for seed in range(args.seed_start,args.seed_start+50):
            rows, report, labels = case(seed, family)
            records = {row.log_id:row for row in rows}
            directory = root/f'{family}_{seed}'
            directory.mkdir(exist_ok=True)
            (directory/'logs.jsonl').write_text(''.join(row.model_dump_json()+'\n' for row in rows),encoding='utf-8')
            (directory/'labels.json').write_text(labels.model_dump_json(indent=2)+'\n',encoding='utf-8')
            if args.native:
                cited={key for n in report.timeline for key in n.supporting_log_ids}
                returned={key:records[key] for key in cited}
                with LogEngine(directory/'logs.jsonl') as engine:
                    after,details=expand_evidence(report,returned,engine.get_action_evidence)
                additions=details['additions']
            else:
                after, additions = corroborate_report(report, records)
            before_score, after_score = score_evidence(report, records, labels), score_evidence(after, records, labels)
            results.append({'family':family,'seed':seed,'before':before_score,'after':after_score,'additions':additions})
    result = {'scope':'Synthetic component stress; input reports are controlled stubs, not LLM results.',
              'native_lookup':args.native,
              'cases':len(results),'false_positives':sum(r['after']['false_positive'] for r in results),
              'f1_regressions':sum(r['after']['f1_known'] < r['before']['f1_known'] for r in results),
              'f1_improvements':sum(r['after']['f1_known'] > r['before']['f1_known'] for r in results),
              'results':results}
    (root/'summary.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({key:value for key,value in result.items() if key!='results'},indent=2))


if __name__ == '__main__':
    main()
