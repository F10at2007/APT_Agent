"""Test existing native corroboration on the latest real APT report, paired."""
import hashlib
import argparse
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from eval.replay_corroboration import evaluate,replay_calls
from eval.run_evidence_audit import partial_labels
from src.agent import APTHunterAgent
from src.config import Settings
from src.log_engine import LogEngine
from src.schema import AttackChainReport,LogRecord


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-name',default='current_public_corroboration_v1')
    args=parser.parse_args()
    if not args.run_name.replace('_','').replace('-','').isalnum():
        parser.error('Invalid run-name')
    directory=ROOT/'eval/results/experiments/memory_public_v2/apt29'
    corpus=ROOT/'data/logs/otrf_apt29_day1.jsonl'
    report=AttackChainReport.model_validate_json((directory/'report.json').read_text(encoding='utf-8'))
    trace=json.loads((directory/'trace.json').read_text(encoding='utf-8'))
    records={r.log_id:r for line in corpus.read_text(encoding='utf-8').splitlines() if (r:=LogRecord.model_validate_json(line))}
    output=ROOT/'eval/results/experiments'/args.run_name/'apt29'
    if output.exists():
        parser.error('Existing paired result must be preserved; choose a fresh run-name')
    with LogEngine(corpus) as engine:
        result=evaluate(report,trace,engine,records,partial_labels('apt29',records),output)
        after=AttackChainReport.model_validate_json((output/'after.json').read_text(encoding='utf-8'))
        returned=replay_calls(engine,trace)
        for args in result['queries']:
            returned.update({row['log_id']:LogRecord.model_validate(row) for row in engine.get_action_evidence(**args)})
        APTHunterAgent(engine,Settings.load())._verify_final_report(after,returned)
    result['source_sha256']={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest()
        for p in (corpus,directory/'report.json',directory/'trace.json',ROOT/'src/corroboration.py')}
    (output/'score.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print('Core:',result['before']['true_positive'],'->',result['after_followup']['true_positive'])
    print('Core classes:',result['before']['step_coverage'],'->',result['after_followup']['step_coverage'])
    print('Unknown citations:',result['before']['unknown_predictions'],'->',result['after_followup']['unknown_predictions'])
    print('Queries:',len(result['queries']),'model calls:',result['model_calls'])


if __name__=='__main__':
    main()
