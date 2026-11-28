"""Audit old saved claims with the new target policy; no model calls or relabeling."""
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from eval.replay_corroboration import replay_calls
from src.log_engine import LogEngine
from src.memory_evidence import lsass_proof,unsupported_memory_claims
from src.schema import AttackChainReport


def audit(corpus,report_path,trace_path):
    report=AttackChainReport.model_validate_json(report_path.read_text(encoding='utf-8'))
    trace=json.loads(trace_path.read_text(encoding='utf-8'))
    with LogEngine(corpus) as engine:
        evidence=replay_calls(engine,trace)
    return dict(report=str(report_path.relative_to(ROOT)),unsupported=unsupported_memory_claims(report,evidence),
        supported_lsass_nodes=[dict(step=n.step_index,proof_ids=lsass_proof(n,evidence)) for n in report.timeline
            if n.mitre_technique=='T1003.001' and lsass_proof(n,evidence)])


def main():
    rows=[]
    for name,corpus in (('empire_mimikatz_logonpasswords','otrf_empire_mimikatz_logonpasswords.jsonl'),
                        ('apt29_day1','otrf_apt29_day1.jsonl')):
        rows.append(audit(ROOT/'data/logs'/corpus,ROOT/f'eval/results/report_{name}.json',
                          ROOT/f'eval/results/report_{name}.trace.json'))
    cases=json.loads((ROOT/'eval/results/challenge_v1/manifest.json').read_text(encoding='utf-8'))
    for case in cases:
        if case['family']!='dump':
            continue
        for variant in ('baseline','compact'):
            folder=ROOT/'eval/results/experiments/v1'/variant/case['id']
            rows.append(audit(Path(case['logs']),folder/'report.json',folder/'trace.json'))
    manifest=json.loads((ROOT/'eval/results/memory_target_v1/manifest.json').read_text(encoding='utf-8'))
    for case in manifest:
        if case['split']!='development':
            continue
        folder=ROOT/'eval/results/experiments/memory_v1/auth_guard'/case['id']
        rows.append(audit(Path(case['logs']),folder/'report.json',folder/'trace.json'))
    result={'scope':'Claim support check on frozen outputs. Unsupported != benign. No full-accuracy or fresh-model claim.',
            'results':rows}
    path=ROOT/'eval/results/experiments/memory_replay.json'
    path.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    for row in rows:
        print(row['report'],'unsupported:',len(row['unsupported']),'supported LSASS nodes:',len(row['supported_lsass_nodes']))


if __name__=='__main__':
    main()
