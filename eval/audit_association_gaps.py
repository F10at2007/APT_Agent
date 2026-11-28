"""Locate omissions in a frozen real investigation before changing retrieval."""
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from eval.replay_corroboration import replay_calls
from src.corroboration import query_plan,relation
from src.log_engine import LogEngine
from src.schema import AttackChainReport,LogRecord


def main():
    folder=ROOT/'eval/results/experiments/memory_public_v2/apt29'
    report=AttackChainReport.model_validate_json((folder/'report.json').read_text(encoding='utf-8'))
    trace=json.loads((folder/'trace.json').read_text(encoding='utf-8'))
    corpus=ROOT/'data/logs/otrf_apt29_day1.jsonl'
    with LogEngine(corpus) as engine:
        returned=replay_calls(engine,trace)
        plans=query_plan(report,returned)
        after=dict(returned)
        for plan in plans:
            after.update({r['log_id']:LogRecord.model_validate(r) for r in engine.query_logs(**plan)})
        cited={key for node in report.timeline for key in node.supporting_log_ids}
        spec=json.loads((ROOT/'eval/apt29_core_labels.json').read_text(encoding='utf-8'))
        identities=[spec['prefix']+str(n) for step in spec['steps'] for n in step['lines']]
        records={r['log_id']:LogRecord.model_validate(r) for r in engine.get_logs_by_ids(identities)}
        rows=[]
        for key,row in records.items():
            matches=[dict(log_id=source,relation=relation(returned[source],row)) for source in sorted(cited)
                     if source in returned and relation(returned[source],row)]
            rows.append(dict(log_id=key,event_id=row.event_id,cited=key in cited,retrieved=key in returned,
                             after_queries=key in after,exact_matching_anchors=matches))
        anchors=[dict(log_id=key,event_id=returned[key].event_id,image=returned[key].image,
            parent=returned[key].parent_process) for key in sorted(cited) if key in returned
            and (returned[key].parent_process or '').lower()=='services.exe']
    result={'core':rows,'plans':plans,'confirmed_service_process_anchors':anchors,
            'scope':'Source-inspected partial facts; no claim that other returned records are benign.'}
    output=ROOT/'eval/results/experiments/association_gap_audit.json'
    output.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    for row in rows:
        print(row['log_id'].rsplit(':',1)[-1],'cited:',row['cited'],'retrieved:',row['retrieved'],
              'after_queries:',row['after_queries'],'matching anchors:',len(row['exact_matching_anchors']))
    print('Service process anchors:',len(anchors),'planned queries:',len(plans))


if __name__=='__main__':
    main()
