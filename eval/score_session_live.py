"""Score the saved fresh session-tool investigation against partial core facts."""
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from eval.evidence_eval import score_evidence
from eval.run_evidence_audit import partial_labels
from src.schema import AttackChainReport, LogRecord


def main():
    folder=ROOT/'eval/results/experiments/session_live'
    corpus=ROOT/'data/logs/otrf_apt29_day1.jsonl'
    records={row.log_id:row for line in corpus.read_text(encoding='utf-8').splitlines()
             if (row:=LogRecord.model_validate_json(line))}
    report=AttackChainReport.model_validate_json((folder/'report.json').read_text(encoding='utf-8'))
    trace=json.loads((folder/'report.trace.json').read_text(encoding='utf-8'))
    result={'scope':'One fresh run, partial source-inspected labels; not a paired causal comparison.',
            'score':score_evidence(report,records,partial_labels('apt29',records)),
            'session_calls':[call for call in trace['tool_calls'] if call['tool']=='get_logon_session'],
            'validation_retries':trace['validation_retries'],'configuration':trace['configuration']}
    (folder/'core_score.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(result,indent=2))


if __name__=='__main__':
    main()
