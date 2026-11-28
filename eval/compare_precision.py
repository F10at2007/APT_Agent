"""Summarize precision-first experiments without omitting failures or unknowns."""
import json
from pathlib import Path
from statistics import mean
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from eval.evidence_eval import EvidenceLabels
from src.sigma_scanner import SigmaScanner
from src.log_engine import LogEngine
from src.schema import AttackChainReport


def main():
    cases=json.loads((ROOT/'eval/results/precision_challenge_v1/manifest.json').read_text(encoding='utf-8'))
    by_id={c['id']:c for c in cases}
    candidate_analysis=[]
    for case in cases:
        labels=EvidenceLabels.model_validate_json(Path(case['labels']).read_text(encoding='utf-8'))
        with LogEngine(case['logs']) as engine:
            alerts=SigmaScanner(ROOT/'data/sigma_rules').scan(engine)
        selected={a.matched_log_id for a in alerts}
        candidate_analysis.append(dict(case=case['id'],rule_candidates=len(selected),
            known_negative_candidates=len(selected&set(labels.negative_ids)),
            known_attack_candidates=len(selected&set(labels.positive_ids))))
    runs={}
    for root in sorted(p for p in (ROOT/'eval/results/experiments').glob('precision_v*') if p.is_dir()):
        name=root.name
        for variant in sorted(p for p in root.iterdir() if p.is_dir()):
            rows=[]
            known_status={}
            for summary in variant.glob('summary_*.json'):
                known_status.update({r['case']:r['status'] for r in json.loads(summary.read_text(encoding='utf-8'))['results']})
            for folder in sorted(p for p in variant.iterdir() if p.is_dir() and p.name in by_id):
                score=folder/'score.json'
                case=by_id[folder.name]
                if not score.exists():
                    rows.append(dict(case=folder.name,status=known_status.get(folder.name,'unfinished')))
                    continue
                value=json.loads(score.read_text(encoding='utf-8'))
                rows.append({k:value.get(k) for k in ('case','status','true_positive','false_positive','false_negative',
                    'precision_known','recall_labelled','f1_known','step_coverage','correct_verdict',
                    'model_requests','validation_retries','total_tokens')})
            scored=[r for r in rows if r['status']=='scored']
            runs[f'{name}/{variant.name}']={'cases':rows,'failures_or_unfinished':len(rows)-len(scored),
                'macro':{field:mean(r[field] for r in scored) for field in
                    ('precision_known','recall_labelled','f1_known','model_requests','validation_retries','total_tokens')}
                if scored else {}}
    result={'scope':'Exact synthetic labels; 193 is a held-out seed, NOT an independent attack family. '
                    'Sigma matches are investigation candidates, not attack verdicts; candidate counts are not a Sigma accuracy score.',
            'candidate_analysis':candidate_analysis,'runs':runs}
    output=ROOT/'eval/results/experiments/precision_comparison.json'
    output.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    for key,value in runs.items():
        print(key,'failures/unfinished:',value['failures_or_unfinished'],'macro:',value['macro'])
    print(output)


if __name__=='__main__':
    main()
