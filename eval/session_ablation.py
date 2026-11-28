"""Evaluate session-membership retrieval, separately from malicious-log labels."""

import hashlib
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
if not __package__:
    sys.path.insert(0,str(ROOT))

from src.log_engine import LogEngine
from src.schema import parse_timestamp
from datetime import timedelta


def main():
    specs=[dict(dataset='apt29_day1',file='otrf_apt29_day1.jsonl',
                anchor='otrf:apt29_evals_day1_manual_2020-05-01225525.json:94195',
                host='NASHUA.dmevals.local',luid=0x866b2c,sid='S-1-5-21-1830255721-3727074217-2423397540-1107'),
           dict(dataset='empire_smbexec',file='otrf_empire_smbexec.jsonl',
                anchor='otrf:empire_smbexec_dcerpc_smb_svcctl_2020-09-20025716.json:786',
                host='WORKSTATION6.theshire.local',luid=0x2074186,sid='S-1-5-21-4228717743-1032521047-1810997296-1104')]
    results=[]
    for spec in specs:
        path=ROOT/'data/logs'/spec['file']
        with LogEngine(path) as engine:
            anchor=engine.get_log_by_id(spec['anchor'])[0]
            center=parse_timestamp(anchor['timestamp'])
            expected=[]
            # Reference labels use original audit JSON rather than the normalized
            # fields or the tested query implementation. Scope: session membership.
            with path.open(encoding='utf-8') as source:
                for line in source:
                    row=json.loads(line)
                    if row.get('host') != spec['host'] or (row.get('channel') or '').casefold() != 'security':
                        continue
                    if abs(parse_timestamp(row['timestamp'])-center) > timedelta(minutes=5):
                        continue
                    if row.get('event_id') not in {'4624','4634','4647','4688','4697','5140','5145'}:
                        continue
                    raw=json.loads(row['raw_msg'])
                    target=row['event_id'] in {'4624','4634'}
                    if row['event_id']=='4688':
                        target_id=raw.get('TargetLogonId','0x0')
                        target=int(target_id,16 if target_id.lower().startswith('0x') else 10)>0
                    role='Target' if target else 'Subject'
                    value=raw.get(role+'LogonId','0')
                    try:
                        number=int(value,16 if value.lower().startswith('0x') else 10)
                    except (ValueError,AttributeError):
                        continue
                    if number==spec['luid'] and raw.get(role+'UserSid')==spec['sid']:
                        expected.append(row['log_id'])
            truth=set(expected)
            baseline=engine.query_time_window(spec['host'],anchor['timestamp'],minutes_before=5,minutes_after=5,
                event_ids=['4624','4634','4647','4688','4697','5140','5145'],limit=100)
            session=engine.get_logon_session(spec['anchor'],limit=100)
            def score(rows):
                ids={row['log_id'] for row in rows}
                return dict(returned=len(ids),hits=len(ids & truth),unrelated=len(ids-truth),
                            precision=len(ids&truth)/len(ids) if ids else 0,
                            recall=len(ids&truth)/len(truth) if truth else 1,ids=sorted(ids))
            results.append(dict(dataset=spec['dataset'],anchor=spec['anchor'],expected_ids=sorted(truth),
                                input_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                                time_window=score(baseline),session=score(session)))
    out=ROOT/'eval/results/experiments/session_ablation.json'
    out.write_text(json.dumps({'scope':'Audit session membership retrieval, NOT attack precision or detection accuracy.',
                              'results':results},indent=2)+'\n',encoding='utf-8')
    for row in results:
        print(row['dataset'],'time-window',row['time_window']['returned'],'-> session',row['session']['returned'],
              'precision',row['time_window']['precision'],'->',row['session']['precision'],
              'recall',row['time_window']['recall'],'->',row['session']['recall'])


if __name__=='__main__':
    main()
