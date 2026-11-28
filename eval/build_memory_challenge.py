"""Matched memory-target cases. Commands are strings; no attack is executed."""
import argparse
from datetime import datetime,timedelta,timezone
import hashlib
import json
from pathlib import Path
import random
import sys
from uuid import NAMESPACE_URL,uuid5

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from eval.evidence_eval import EvidenceLabels
from src.schema import InitialAlert,LogRecord


def build_case(directory,family,seed,background=200):
    rng=random.Random(seed)
    key=f'memory:{family}:{seed}'
    host='WS-'+hashlib.sha256(key.encode()).hexdigest()[:6]
    start=datetime(2025,5,1,tzinfo=timezone.utc)+timedelta(days=seed%100)
    rows=[]
    action_ids=[]
    def emit(second,action=False,**fields):
        row=LogRecord(log_id=str(uuid5(NAMESPACE_URL,f'{key}:{len(rows)}')),host=fields.pop('host',host),
            timestamp=(start+timedelta(seconds=second)).isoformat(),channel='Microsoft-Windows-Sysmon/Operational',
            raw_msg=json.dumps(fields),**fields)
        rows.append(row)
        if action:
            action_ids.append(row.log_id)
        return row
    for i in range(background):
        emit(rng.randrange(-7200,300),event_id='1',user='NT AUTHORITY\\SYSTEM',
             process_name='svchost.exe',parent_process='services.exe',command_line='svchost.exe -k netsvcs',
             pid=str(20000+i),process_guid=str(uuid5(NAMESPACE_URL,f'{key}:noise:{i}')))
    if family=='pid_reuse':
        previous=emit(-1800,event_id='1',user='NT AUTHORITY\\SYSTEM',process_name='lsass.exe',
            image=r'C:\Windows\System32\lsass.exe',parent_process='wininit.exe',pid='768',
            process_guid=str(uuid5(NAMESPACE_URL,key+':old')))
        emit(-1200,event_id='5',process_name='lsass.exe',pid='768',process_guid=previous.process_guid)
    target=None
    if family!='unknown_target':
        name='lsass.exe' if family=='lsass_target' else 'w3wp.exe'
        image=r'C:\Windows\System32\lsass.exe' if name=='lsass.exe' else r'C:\Windows\System32\inetsrv\w3wp.exe'
        target=emit(-600,event_id='1',process_name=name,image=image,user='NT AUTHORITY\\SYSTEM',
            parent_process='wininit.exe' if name=='lsass.exe' else 'svchost.exe',pid='768',
            process_guid=str(uuid5(NAMESPACE_URL,key+':target')))
    caller=emit(0,action=True,event_id='1',user='LAB\\svc_ops',process_name='rundll32.exe',
        image=r'C:\Windows\System32\rundll32.exe',parent_process='powershell.exe',pid='5000',
        process_guid=str(uuid5(NAMESPACE_URL,key+':dump')),
        command_line=r'rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 768 C:\ProgramData\cache.dmp full')
    if target:
        emit(1,action=True,event_id='10',user='LAB\\svc_ops',process_name='rundll32.exe',pid='5000',
            process_guid=caller.process_guid,target_image=target.image)
    emit(2,action=True,event_id='11',user='LAB\\svc_ops',process_name='rundll32.exe',pid='5000',
         process_guid=caller.process_guid,target_filename=r'C:\ProgramData\cache.dmp')
    positive=action_ids if family=='lsass_target' else []
    unknown=action_ids if family=='unknown_target' else []
    labels=EvidenceLabels(policy='Known LSASS dump actions positive; constructed application diagnostics negative; '
        'unknown-target dump actions explicitly unknown, never relabeled benign.',
        provenance=f'Synthetic memory target v1, {family}, seed {seed}; not real independent annotations.',
        positive_ids=positive,unknown_ids=unknown,
        negative_ids=[r.log_id for r in rows if r.log_id not in positive+unknown],
        steps=[{'name':'LSASS memory dump','log_ids':positive}] if positive else [])
    rng.shuffle(rows)
    directory=Path(directory)
    directory.mkdir(parents=True,exist_ok=True)
    logs=directory/'logs.jsonl'
    logs.write_text(''.join(r.model_dump_json(exclude_none=True)+'\n' for r in rows),encoding='utf-8')
    alert=InitialAlert(rule_name='Memory dump behavior review',severity='medium',matched_log_id=caller.log_id,
        host=host,timestamp=caller.timestamp,summary='Review observed memory dump and identify the target process from evidence.')
    (directory/'alert.json').write_text(alert.model_dump_json(indent=2),encoding='utf-8')
    (directory/'labels.json').write_text(labels.model_dump_json(indent=2),encoding='utf-8')
    return dict(id=f'{family}_{seed}',family=family,seed=seed,records=len(rows),logs=str(logs),
        alert=str(directory/'alert.json'),labels=str(directory/'labels.json'),
        expected_verdict='malicious' if positive else 'inconclusive' if unknown else 'benign',
        required_techniques=['T1003.001'] if positive else [],
        forbidden_techniques=[] if positive else ['T1003.001'],
        input_sha256=hashlib.sha256(logs.read_bytes()).hexdigest(),split='development' if seed==271 else 'holdout')


def main():
    root=ROOT/'eval/results/memory_target_v1'
    if (root/'manifest.json').exists():
        raise SystemExit('Existing dataset is preserved')
    cases=[build_case(root/f'{family}_{seed}',family,seed) for seed in (271,839)
           for family in ('lsass_target','application_target','unknown_target','pid_reuse')]
    (root/'manifest.json').write_text(json.dumps(cases,indent=2)+'\n',encoding='utf-8')
    print('Generated',len(cases),'cases;',sum(c['records'] for c in cases),'records')


if __name__=='__main__':
    main()
