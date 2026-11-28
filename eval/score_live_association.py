"""Paired native-association score within one newly completed real investigation."""
import hashlib
import argparse
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from eval.evidence_eval import score_evidence
from eval.replay_corroboration import replay_calls
from eval.run_evidence_audit import partial_labels
from src.agent import APTHunterAgent,JSON_FENCE
from src.config import Settings
from src.corroboration import corroborate_report
from src.log_engine import LogEngine
from src.report_evidence import separate_observations,normalize_observations
from src.schema import AttackChainReport,LogRecord
from src.tactic_consistency import repair_tactics
from src.timeline import order_report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-id',default='association_public_v1')
    args=parser.parse_args()
    if not args.run_id.replace('_','').replace('-','').isalnum():
        parser.error('Invalid run-id')
    folder=ROOT/'eval/results/experiments'/args.run_id/'apt29'
    target=folder/'paired_score.json'
    if target.exists():
        raise SystemExit('Existing paired result must be preserved')
    trace=json.loads((folder/'trace.json').read_text(encoding='utf-8'))
    attempt=next(item for item in trace['finalize_attempts'] if item['status']=='accepted')
    content=attempt['content'].strip()
    match=JSON_FENCE.fullmatch(content)
    raw=AttackChainReport.model_validate_json(match[1] if match else content)
    corpus=ROOT/'data/logs/otrf_apt29_day1.jsonl'
    with LogEngine(corpus) as engine:
        evidence=replay_calls(engine,trace)
        before,_=separate_observations(raw)
        before,_=normalize_observations(before,evidence)
        before,_=repair_tactics(before,evidence)
        before=order_report(before,evidence)
        details=trace['corroboration']
        invalid={key for error in details['abstentions'] for key in error['log_ids']}
        eligible={key for args in details['lookup_calls'] for key in args['log_ids']}-invalid
        associated,changes=corroborate_report(before,evidence,eligible_anchor_ids=eligible)
        agent=APTHunterAgent(engine,Settings.load())
        reproduced=agent._attach_memory_proof(associated,evidence)
        after=AttackChainReport.model_validate_json((folder/'report.json').read_text(encoding='utf-8'))
        assert reproduced==after,'Current source does not reproduce saved native additions'
        agent._verify_final_report(after,evidence)
    records={r.log_id:r for line in corpus.read_text(encoding='utf-8').splitlines() if (r:=LogRecord.model_validate_json(line))}
    labels=partial_labels('apt29',records)
    result=dict(scope='Paired native processing in ONE fresh real investigation, partial labels only. '
                'Not a full real-data precision or official-score claim.',
        before=score_evidence(before,records,labels),association_only=score_evidence(associated,records,labels),
        after=score_evidence(after,records,labels),queries=details['queries'],abstentions=details['abstentions'],
        additions=changes,memory_additions=trace.get('memory_evidence_additions',[]),
        extra_model_calls=0,reproduced=True,
        source_sha256={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest()
            for p in (corpus,folder/'trace.json',ROOT/'src/corroboration.py',ROOT/'src/action_lookup.py')})
    target.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print('Core:',result['before']['true_positive'],'->',result['after']['true_positive'])
    print('Core classes:',result['before']['step_coverage'],'->',result['after']['step_coverage'])
    print('Unknown:',result['before']['unknown_predictions'],'->',result['after']['unknown_predictions'])
    print('Native queries:',details['queries'],'abstentions:',len(details['abstentions']))


if __name__=='__main__':
    main()
