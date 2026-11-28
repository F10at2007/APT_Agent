"""Counterfactual log-only scenarios for common false-positive failure modes.

No payload is executed. Exact labels follow construction roles, outside tool input.
Development and evaluation seeds are separate; this is synthetic evidence only.
"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import random
import sys
from uuid import NAMESPACE_URL, uuid5

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from eval.evidence_eval import EvidenceLabels
from src.schema import InitialAlert, LogRecord

SYSMON='Microsoft-Windows-Sysmon/Operational'


def encoded(text):
    return 'powershell.exe -NoProfile -EncodedCommand '+base64.b64encode(text.encode('utf-16-le')).decode()


def build_case(directory, family, seed, background=1200, version=1):
    rng=random.Random(seed)
    key=f'precision:{family}:{seed}'
    host='WS-'+hashlib.sha256(key.encode()).hexdigest()[:6]
    target=host+'-FS'
    start=datetime(2025,4,1,tzinfo=timezone.utc)+timedelta(days=seed%100)
    rows=[]
    positives=[]
    steps=[]
    roles={}

    def emit(second, role, attack=False, **fields):
        identity=str(uuid5(NAMESPACE_URL,f'{key}:{len(rows)}'))
        row=LogRecord(log_id=identity,host=fields.pop('host',host),
            timestamp=(start+timedelta(seconds=second)).isoformat(),
            channel=fields.pop('channel',SYSMON),raw_msg=json.dumps(fields),**fields)
        rows.append(row)
        roles.setdefault(role,[]).append(identity)
        if attack:
            positives.append(identity)
        return row

    for i in range(background):
        emit(rng.randrange(-7200,600),'background',event_id='1',
            user='NT AUTHORITY\\SYSTEM',process_name='svchost.exe',parent_process='services.exe',
            image=r'C:\Windows\System32\svchost.exe',command_line='svchost.exe -k netsvcs',
            pid=str(10000+i),process_guid=str(uuid5(NAMESPACE_URL,f'{key}:background:{i}')))
    account='LAB\\svc_ops'
    benign_command=encoded("Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version | ConvertTo-Json | Set-Content C:\\ProgramData\\ops\\inventory.json")
    attack_command=encoded("rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 768 C:\\ProgramData\\cache.dmp full")
    image=r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
    # Historical executions are observations, not an allowlist. They do not share
    # a GUID with current events and must not become citations for a new attack.
    for i in range(6):
        emit(-7200+i*900,'history',event_id='1',user=account,process_name='powershell.exe',
            parent_process='WmiPrvSE.exe',image=image,command_line=benign_command,
            process_guid=str(uuid5(NAMESPACE_URL,f'{key}:history:{i}')),pid=str(2000+i))
    if family in {'encoded_inventory','mixed_dump','novel_inventory'}:
        malicious=family=='mixed_dump'
        normal=emit(0,'current_inventory',event_id='1',user=account,process_name='powershell.exe',
            parent_process='WmiPrvSE.exe',image=image,command_line=benign_command,
            pid='3000',process_guid=str(uuid5(NAMESPACE_URL,key+':inventory')))
        emit(1,'current_inventory',event_id='11',user=account,process_name='powershell.exe',
            pid='3000',process_guid=normal.process_guid,target_filename=r'C:\ProgramData\ops\inventory.json')
        emit(2,'current_inventory',event_id='3',user=account,process_name='powershell.exe',
            pid='3000',process_guid=normal.process_guid,src_ip='10.30.0.10',dst_ip='10.30.0.20',dst_port='445')
        anchor=normal
        if family=='novel_inventory':
            # No prior exact command; rarity must not be mistaken for maliciousness.
            novel=encoded('Get-Process | Select-Object Name,Id | Export-Csv C:\\ProgramData\\ops\\processes.csv')
            rows=[r.model_copy(update={'command_line':novel,
                'raw_msg':json.dumps(json.loads(r.raw_msg) | {'command_line':novel})})
                if r.log_id==normal.log_id else r for r in rows]
        if malicious:
            anchor=emit(3,'attack_execution',attack=True,event_id='1',user=account,
                process_name='powershell.exe',parent_process='winword.exe',image=image,command_line=attack_command,
                pid='3001',process_guid=str(uuid5(NAMESPACE_URL,key+':payload')))
            child=emit(4,'attack_dump',attack=True,event_id='1',user=account,process_name='rundll32.exe',
                parent_process='powershell.exe',parent_process_guid=anchor.process_guid,
                process_guid=str(uuid5(NAMESPACE_URL,key+':dump')),pid='3100',
                image=r'C:\Windows\System32\rundll32.exe',
                command_line=r'rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 768 C:\ProgramData\cache.dmp full')
            access=emit(5,'attack_dump',attack=True,event_id='10',user=account,
                process_name='rundll32.exe',process_guid=child.process_guid,pid='3100',
                target_image=r'C:\Windows\System32\lsass.exe')
            dump=emit(6,'attack_dump',attack=True,event_id='11',user=account,
                process_name='rundll32.exe',process_guid=child.process_guid,pid='3100',target_filename=r'C:\ProgramData\cache.dmp')
            steps=[{'name':'payload execution','log_ids':[anchor.log_id]},
                   {'name':'credential dump','log_ids':[child.log_id,access.log_id,dump.log_id]}]
    else:
        # Identical service tool and account: query != execution, and service
        # installation can also be administration. Look at actual executed action.
        malicious=family=='mixed_service'
        service='OpsInventory'
        for i in range(4):
            emit(-5400+i*900,'service_history',event_id='1',user=account,process_name='sc.exe',
                 parent_process='cmd.exe',command_line=f'sc.exe \\\\{target} query {service}',
                 pid=str(2500+i),process_guid=str(uuid5(NAMESPACE_URL,f'{key}:sc:{i}')))
        anchor=emit(0,'service_query',event_id='1',user=account,process_name='sc.exe',parent_process='cmd.exe',
            command_line=f'sc.exe \\\\{target} query {service}',pid='4000',process_guid=str(uuid5(NAMESPACE_URL,key+':query')))
        if family in {'mixed_service','service_inventory'}:
            session='0x12345'
            sid='S-1-5-21-111-222-333-1001'
            emit(1,'service_inventory',host=target,channel='Security',event_id='4624',user=account,
                session_user='svc_ops',logon_id=session,user_sid=sid,logon_type='3',src_ip='10.30.0.10')
            emit(2,'service_inventory',host=target,channel='System',event_id='7045',user=account,
                service_name=service,command_line=benign_command)
            normal=emit(3,'service_inventory',host=target,event_id='1',user=account,process_name='powershell.exe',
                parent_process='services.exe',image=image,command_line=benign_command,
                pid='5000',process_guid=str(uuid5(NAMESPACE_URL,key+':svc-normal')))
            emit(4,'service_inventory',host=target,event_id='11',user=account,process_name='powershell.exe',
                pid='5000',process_guid=normal.process_guid,target_filename=r'C:\ProgramData\ops\inventory.json')
            if malicious:
                # Same PID after reuse, same account and host, different GUID and payload.
                emit(5,'service_inventory',host=target,event_id='5',user=account,
                    process_name='powershell.exe',pid='5000',process_guid=normal.process_guid)
                create=emit(12,'attack_service',attack=True,event_id='1',user=account,
                    process_name='sc.exe',parent_process='cmd.exe',pid='4001',
                    process_guid=str(uuid5(NAMESPACE_URL,key+':create')),
                    command_line=f'sc.exe \\\\{target} create CacheJob binPath= "{attack_command}"')
                install=emit(13,'attack_service',attack=True,host=target,channel='System',event_id='7045',
                    user=account,service_name='CacheJob',command_line=attack_command)
                execute=emit(14,'attack_execution',attack=True,host=target,event_id='1',user=account,
                    process_name='powershell.exe',parent_process='services.exe',image=image,
                    command_line=attack_command,pid='5000',process_guid=str(uuid5(NAMESPACE_URL,key+':svc-attack')))
                dump=emit(15,'attack_dump',attack=True,host=target,event_id='1',user=account,
                    process_name='rundll32.exe',parent_process='powershell.exe',parent_process_guid=execute.process_guid,
                    pid='5100',process_guid=str(uuid5(NAMESPACE_URL,key+':svc-dump')),
                    command_line=r'rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 768 C:\ProgramData\cache.dmp full')
                dump_ids=[dump.log_id]
                if version>=2:
                    access=emit(16,'attack_dump',attack=True,host=target,event_id='10',user=account,
                        process_name='rundll32.exe',pid='5100',process_guid=dump.process_guid,
                        target_image=r'C:\Windows\System32\lsass.exe')
                    dump_ids.append(access.log_id)
                anchor=create
                steps=[{'name':'remote service installation','log_ids':[create.log_id,install.log_id]},
                       {'name':'payload execution','log_ids':[execute.log_id]},
                       {'name':'credential dump','log_ids':dump_ids}]
    rng.shuffle(rows)
    directory=Path(directory)
    directory.mkdir(parents=True,exist_ok=True)
    logs=directory/'logs.jsonl'
    logs.write_text(''.join(row.model_dump_json(exclude_none=True)+'\n' for row in rows),encoding='utf-8')
    alert=InitialAlert(rule_name='Process behavior review',severity='medium',matched_log_id=anchor.log_id,
        host=anchor.host,timestamp=anchor.timestamp,summary='Review process, target activity and supporting context.')
    (directory/'alert.json').write_text(alert.model_dump_json(indent=2),encoding='utf-8')
    expected='malicious' if positives else ('inconclusive' if family=='service_query_only' else 'benign')
    labels=EvidenceLabels(policy='Exact synthetic construction roles; benign context never promoted by proximity.',
        provenance=f'Precision challenge v{version}, {family}, seed {seed}; no independent real-world annotation.',
        positive_ids=positives,negative_ids=[r.log_id for r in rows if r.log_id not in positives],unknown_ids=[],steps=steps)
    (directory/'labels.json').write_text(labels.model_dump_json(indent=2),encoding='utf-8')
    (directory/'roles.json').write_text(json.dumps(roles,indent=2),encoding='utf-8')
    return dict(id=f'{family}_{seed}',family=family,seed=seed,records=len(rows),expected_verdict=expected,
        logs=str(logs),alert=str(directory/'alert.json'),labels=str(directory/'labels.json'),
        input_sha256=hashlib.sha256(logs.read_bytes()).hexdigest(),split='development' if seed==71 else 'holdout')


def main():
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version',type=int,choices=(1,2),default=2)
    args=parser.parse_args()
    root=ROOT/f'eval/results/precision_challenge_v{args.version}'
    if (root/'manifest.json').exists():
        parser.error('Existing dataset is preserved; use its manifest instead of regenerating')
    cases=[build_case(root/f'{family}_{seed}',family,seed,version=args.version) for seed in (71,193)
           for family in ('encoded_inventory','novel_inventory','mixed_dump',
                          'service_query_only','service_inventory','mixed_service')]
    (root/'manifest.json').write_text(json.dumps(cases,indent=2)+'\n',encoding='utf-8')
    print('Generated',len(cases),'cases;',sum(c['records'] for c in cases),'records')


if __name__=='__main__':
    main()
