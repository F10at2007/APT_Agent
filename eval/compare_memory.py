"""Compare memory-target experiments with unknowns and abstentions visible."""
import json
from pathlib import Path
from statistics import mean

ROOT=Path(__file__).resolve().parents[1]


def main():
    cases=json.loads((ROOT/'eval/results/memory_target_v1/manifest.json').read_text(encoding='utf-8'))
    rows=[]
    for root in sorted((ROOT/'eval/results/experiments').glob('memory_v*')):
        if not root.is_dir():
            continue
        for variant in sorted(p for p in root.iterdir() if p.is_dir()):
            for case in cases:
                directory=variant/case['id']
                if not directory.exists():
                    continue
                score=directory/'score.json'
                if not score.exists():
                    failure=directory/'failure.json'
                    rows.append(dict(run=root.name,variant=variant.name,case=case['id'],
                        status='failed' if failure.exists() else 'unfinished'))
                    continue
                value=json.loads(score.read_text(encoding='utf-8'))
                report=json.loads((directory/'report.json').read_text(encoding='utf-8'))
                rows.append(dict(run=root.name,variant=variant.name,case=case['id'],split=case['split'],
                    status=value['status'],expected_verdict=value['expected_verdict'],verdict=value['verdict'],
                    tp=value['true_positive'],fp=value['false_positive'],fn=value['false_negative'],
                    unknown_citations=value['unknown_predictions'],exact_labels=value['exact_labels'],
                    forbidden_techniques=value['forbidden_technique_assertions'],
                    missing_required_techniques=value['missing_required_techniques'],
                    observations=len(report.get('observations',[])),
                    requests=value['model_requests'],tokens=value['total_tokens'],retries=value['validation_retries']))
    summaries={}
    for key in sorted({r['run']+'/'+r['variant'] for r in rows}):
        selected=[r for r in rows if r['run']+'/'+r['variant']==key]
        scored=[r for r in selected if r['status']=='scored']
        summaries[key]=dict(cases=len(selected),failures=sum(r['status']=='failed' for r in selected),
            unfinished=sum(r['status']=='unfinished' for r in selected),
            malicious=sum(r['verdict']=='malicious' for r in scored),
            inconclusive=sum(r['verdict']=='inconclusive' for r in scored),
            known_false_submissions=sum(r['fp'] for r in scored),
            unknown_submissions=sum(r['unknown_citations'] for r in scored),
            mean_requests=mean(r['requests'] for r in scored) if scored else None,
            mean_tokens=mean(r['tokens'] for r in scored) if scored else None)
    result={'scope':'Synthetic memory-target tests. Unknown-target actions remain unknown; never average partial-label '
                    'F1 as complete detection accuracy. A held-out seed is not an independent scenario family. '
                    'Application diagnostics are constructed benign intent; available logs may justify inconclusive rather than benign.',
            'results':rows,'summaries':summaries}
    target=ROOT/'eval/results/experiments/memory_comparison.json'
    target.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    for row in rows:
        print(row['run'],row['variant'],row['case'],row['status'],
              row.get('verdict',''), 'TP/FP/FN:',row.get('tp'),row.get('fp'),row.get('fn'),
              'unknown:',row.get('unknown_citations'),'forbidden:',row.get('forbidden_techniques'))
    print(target)


if __name__=='__main__':
    main()
