"""Inspect temporal/host attachment claims in saved model evidence reviews."""
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from src.schema import AttackChainReport, LogRecord, parse_timestamp


def main():
    folder=ROOT/'eval/results/experiments/evidence_audit_v1/apt29'
    report=AttackChainReport.model_validate_json((folder/'after.json').read_text(encoding='utf-8'))
    trace=json.loads((folder/'trace.json').read_text(encoding='utf-8'))
    ids={d['log_id'] for d in trace['audit']['additions']}
    records={r.log_id:r for line in (ROOT/'data/logs/otrf_apt29_day1.jsonl').read_text(encoding='utf-8').splitlines()
             if (r:=LogRecord.model_validate_json(line)).log_id in ids}
    checks=[]
    for node in report.timeline:
        for identity in set(node.supporting_log_ids)&ids:
            row=records[identity]
            checks.append({'log_id':identity,'node':node.step_index,'same_host':row.host==node.host,
                'seconds_from_node':(parse_timestamp(row.timestamp)-parse_timestamp(node.timestamp)).total_seconds(),
                'reason':next(d['reason'] for d in trace['audit']['additions'] if d['log_id']==identity)})
    (folder/'attachment_audit.json').write_text(json.dumps(checks,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(checks,ensure_ascii=False,indent=2))


if __name__=='__main__':
    main()
