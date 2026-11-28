"""Measure correlation readiness and background distribution without inferring truth."""
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from src.log_engine import LogEngine


def profile(path):
    with LogEngine(path) as engine:
        db=engine._connection
        field_counts={}
        for channel,event_id,total in db.execute(
            'SELECT channel,event_id,count(*) FROM logs GROUP BY channel,event_id ORDER BY count(*) DESC').fetchall():
            if event_id not in {'1','4688','4624','4697','7045','3','4104'}:
                continue
            fields=('user','pid','process_guid','parent_process','command_line') if event_id in {'1','4688'} else (
                ('user_sid','logon_id','src_ip') if event_id in {'4624','4697'} else (
                ('src_ip','dst_ip','src_port','dst_port','process_guid') if event_id=='3' else
                ('command_line',) if event_id=='4104' else ('command_line','service_name')))
            counts=db.execute('SELECT '+','.join(f"count(*) FILTER (WHERE nullif(\"{f}\",'') IS NOT NULL)" for f in fields)+
                ' FROM logs WHERE channel IS NOT DISTINCT FROM ? AND event_id=?',[channel,event_id]).fetchone()
            field_counts[f'{channel}:{event_id}']={'records':total,'present':dict(zip(fields,counts))}
        groups=db.execute('''SELECT host,parent_process,process_name,count(*) AS n FROM logs
            WHERE event_id='1' AND lower(channel)='microsoft-windows-sysmon/operational'
            GROUP BY host,parent_process,process_name ORDER BY n DESC,host LIMIT 10''').fetchall()
        return {'records':engine.record_count,'hosts':db.execute('SELECT count(DISTINCT host) FROM logs').fetchone()[0],
                'correlation_fields':field_counts,
                'top_creation_patterns':[dict(host=h,parent=p,process=c,records=n) for h,p,c,n in groups]}


def main():
    result={'scope':'Data availability and observed frequencies only; no malicious/benign classifications.',
            'datasets':{p.stem:profile(p) for p in sorted((ROOT/'data/logs').glob('otrf_*.jsonl'))}}
    target=ROOT/'eval/results/data_profile.json'
    target.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    for name,value in result['datasets'].items():
        print(name,value['records'],'records',value['hosts'],'hosts')
    print(target)


if __name__=='__main__':
    main()
