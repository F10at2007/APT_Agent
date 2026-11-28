"""Paired one-pass model review on frozen reports; labels are read after inference."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
from time import perf_counter
from urllib.parse import urlsplit
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from openai import OpenAI
from eval.evidence_eval import EvidenceLabels, score_evidence
from eval.replay_corroboration import replay_calls
from src.agent import APTHunterAgent
from src.config import Settings
from src.log_engine import LogEngine
from src.schema import AttackChainReport, LogRecord


def partial_labels(name, records):
    spec = json.loads((ROOT / f'eval/{name}_core_labels.json').read_text(encoding='utf-8'))
    steps = [{'name':s['name'], 'log_ids':[spec['prefix']+str(n) for n in s['lines']]} for s in spec['steps']]
    positive = [key for step in steps for key in step['log_ids']]
    negative = [spec['prefix']+str(n) for n in spec.get('negative_lines', [])]
    return EvidenceLabels(policy=spec['scope'], provenance=spec['annotation_basis'],
        positive_ids=positive, negative_ids=negative,
        unknown_ids=sorted(records.keys()-set(positive)-set(negative)), steps=steps)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--case', required=True)
    parser.add_argument('--run-name', default='evidence_audit_v1')
    args = parser.parse_args()
    if not args.run_name.replace('_','').replace('-','').isalnum():
        parser.error('Invalid run name')
    cases = json.loads((ROOT/'eval/results/challenge_v1/manifest.json').read_text(encoding='utf-8'))
    case = next((c for c in cases if c['id']==args.case), None)
    if args.case in {'apt29','session_live'}:
        corpus = ROOT/'data/logs/otrf_apt29_day1.jsonl'
        folder = ROOT/'eval/results/experiments'/('apt29_compact' if args.case=='apt29' else 'session_live')
        stem = 'report_apt29_day1' if args.case=='apt29' else 'report'
    elif args.case=='smbexec':
        corpus = ROOT/'data/logs/otrf_empire_smbexec.jsonl'
        folder = ROOT/'eval/results/experiments/smbexec/baseline'
        stem = 'report'
    elif case:
        corpus = Path(case['logs'])
        folder = ROOT/'eval/results/experiments/v1/baseline'/case['id']
        stem = 'report'
    else:
        parser.error('Unknown case')
    report_path = folder/f'{stem}.json'
    trace_path = folder/('trace.json' if case else f'{stem}.trace.json')
    output = ROOT/'eval/results/experiments'/args.run_name/args.case
    if output.exists():
        parser.error('Output exists; choose a fresh run-name to preserve every attempt')
    output.mkdir(parents=True)
    report = AttackChainReport.model_validate_json(report_path.read_text(encoding='utf-8'))
    trace = json.loads(trace_path.read_text(encoding='utf-8'))
    config = Settings.load()
    began = perf_counter()
    with LogEngine(corpus) as engine:
        evidence = replay_calls(engine, trace)
        APTHunterAgent._verify_report(report, evidence)
        agent = APTHunterAgent(engine, config)
        headers = {'User-Agent':'apt-hunter-agent/0.1'}
        if urlsplit(config.base_url).hostname=='opencode.ai':
            headers['x-opencode-session'] = str(uuid4())
        with OpenAI(api_key=config.api_key.get_secret_value(), base_url=config.base_url,
                    timeout=config.request_timeout, max_retries=0, default_headers=headers) as client:
            after = agent._audit_evidence(client, report, evidence)
        (output/'trace.json').write_text(json.dumps({'audit':agent.trace.get('evidence_audit'),
            'model_requests':agent._model_trace},ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
        (output/'after.json').write_text(after.model_dump_json(indent=2)+'\n',encoding='utf-8')
    # No evaluation label enters the model input above.
    records = {r.log_id:r for line in corpus.read_text(encoding='utf-8').splitlines()
               if (r:=LogRecord.model_validate_json(line))}
    labels = (EvidenceLabels.model_validate_json(Path(case['labels']).read_text(encoding='utf-8')) if case
              else partial_labels('smbexec' if args.case=='smbexec' else 'apt29', records))
    result = {'scope':'Paired frozen-report model audit; real labels are partial, not official full F1.',
        'case':args.case,'before':score_evidence(report,records,labels),
        'after':score_evidence(after,records,labels),'model':config.model_name,
        'status':agent.trace.get('evidence_audit',{}).get('status','skipped'),
        'seconds':perf_counter()-began,'returned_evidence':len(evidence),
        'sha256':{str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest()
                  for p in (corpus,report_path,trace_path,ROOT/'src/evidence_audit.py',ROOT/'src/agent.py')}}
    (output/'score.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(result,indent=2),flush=True)


if __name__=='__main__':
    main()
