"""Resolve observed memory targets and reject unsupported LSASS assertions.

PID numbers, dump filenames, and the presence of comsvcs are not target names.
All operations parse strings or inspect local records; no command is executed.
"""
from __future__ import annotations

from datetime import timedelta
import re

from .execution_context import decode_powershell
from .schema import LogRecord,parse_timestamp

SYSMON='microsoft-windows-sysmon/operational'
DUMP_PID=re.compile(r'(?i)(?<![\w.])comsvcs\.dll["\']?(?:\s*,\s*|\s+)MiniDump\s+(0x[0-9a-f]+|[0-9]+)(?=\s|$)')


def numeric_pid(value):
    try:
        text=str(value or '').strip().lower()
        number=int(text,16 if text.startswith('0x') else 10)
        return number if number>0 else None
    except ValueError:
        return None


def dump_pid(row):
    name=(row.process_name or row.image or '').replace('/','\\').rsplit('\\',1)[-1].lower()
    text=row.command_line or ''
    decoded=decode_powershell(row.model_dump())
    if decoded and decoded[0].get('status')=='decoded':
        text=decoded[0]['text']
        if not re.match(r'(?i)^\s*(?:&\s*)?(?:rundll32(?:\.exe)?|"[a-z]:[\\/][^"\r\n]*[\\/]rundll32\.exe")\s',text):
            return None  # A printed/quoted example is not a dump invocation.
    elif name not in {'rundll32.exe','rundll32'}:
        return None
    matches=DUMP_PID.findall(text)
    return numeric_pid(matches[0]) if len(matches)==1 else None


def target_at_time(rows,host,pid,when,lookback_minutes=1440):
    when=parse_timestamp(when)
    starts=[r for r in rows if r.host==host and (r.channel or '').lower()==SYSMON and r.event_id=='1'
            and numeric_pid(r.pid)==pid and when-timedelta(minutes=lookback_minutes)<=parse_timestamp(r.timestamp)<=when]
    if not starts:
        return None
    latest=max(parse_timestamp(r.timestamp) for r in starts)
    choices=[r for r in starts if parse_timestamp(r.timestamp)==latest]
    identities={((r.process_guid or '').lower(),(r.image or r.process_name or '').lower()) for r in choices}
    if len(identities)!=1 or not any(image for guid,image in identities):
        return None
    target=choices[0]
    guid=(target.process_guid or '').lower()
    if not guid:
        return None  # Cannot bound a terminated/reused instance without identity.
    if any(r.host==host and (r.channel or '').lower()==SYSMON and r.event_id=='5'
           and (r.process_guid or '').lower()==guid and latest<=parse_timestamp(r.timestamp)<=when for r in rows):
        return None
    return target


def memory_target_records(engine,log_id,lookback_minutes=1440,limit=20):
    if not 1<=lookback_minutes<=10080 or not 1<=limit<=100:
        raise ValueError('Require lookback 1..10080 minutes and limit 1..100')
    anchors=engine.get_log_by_id(log_id)
    if not anchors:
        raise ValueError('Unknown anchor log_id')
    anchor=LogRecord.model_validate(anchors[0])
    pid=dump_pid(anchor)
    if pid is None:
        raise ValueError('Anchor does not contain one supported comsvcs MiniDump PID; use the actual dump process record')
    center=parse_timestamp(anchor.timestamp)
    def bounded_query(where,params):
        count=engine._connection.execute('SELECT count(*) FROM logs WHERE '+where,params).fetchone()[0]
        if count>limit:
            raise ValueError('Memory evidence exceeds limit; increase limit instead of silently truncating process identity')
        return engine._query(where,params,max(count,1))
    identities=engine._connection.execute("""SELECT log_id FROM logs WHERE host=? AND lower(channel)=?
        AND event_id='1' AND TRY_CAST(pid AS UBIGINT)=? AND event_time BETWEEN ? AND ?
        QUALIFY dense_rank() OVER (ORDER BY event_time DESC)<=2
        ORDER BY event_time DESC,log_id LIMIT ?""",
        [anchor.host,SYSMON,pid,center-timedelta(minutes=lookback_minutes),center,limit+1]).fetchall()
    if len(identities)>limit:
        raise ValueError('Ambiguous target history exceeds limit; increase limit')
    targets=engine.get_logs_by_ids([identity[0] for identity in identities])
    guids=[r['process_guid'].lower() for r in targets if r['process_guid']]
    ended=bounded_query("""host=? AND lower(channel)=? AND event_id='5'
        AND lower(process_guid) IN (SELECT unnest(?::VARCHAR[])) AND event_time<=?""",
        [anchor.host,SYSMON,guids,center]) if guids else []
    access=bounded_query("""host=? AND lower(channel)=? AND event_id='10' AND lower(process_guid)=?
        AND event_time BETWEEN ? AND ?""",
        [anchor.host,SYSMON,anchor.process_guid.lower(),center-timedelta(seconds=5),center+timedelta(seconds=5)]
    ) if anchor.process_guid else []
    combined={r['log_id']:r for r in [*targets,*ended,*access]}
    if len(combined)>limit:
        raise ValueError('Memory target evidence exceeds limit; increase limit rather than silently truncating identity history')
    return sorted(combined.values(),key=lambda r:(parse_timestamp(r['timestamp']),r['log_id']))


def _lsass_image(value):
    # A user-writable binary named lsass.exe is not system LSASS identity.
    # Nonstandard system roots need explicit normalization before this check.
    return bool(re.fullmatch(r'(?i)[a-z]:[\\/]windows[\\/]system32[\\/]lsass\.exe',value or ''))


def lsass_proof(node,evidence):
    cited=[evidence[key] for key in node.supporting_log_ids if key in evidence and evidence[key].host==node.host]
    guids={(r.process_guid or '').lower() for r in cited if r.process_guid}
    # A PowerShell action can cite a child dump. Do not join by process name or PID.
    original_guids=set(guids)
    guids.update((r.process_guid or '').lower() for r in evidence.values()
        if r.host==node.host and r.process_guid and (r.parent_process_guid or '').lower() in original_guids
        and abs((parse_timestamp(r.timestamp)-parse_timestamp(node.timestamp)).total_seconds())<=5)
    proof=[]
    for row in evidence.values():
        if row.host!=node.host:
            continue
        if ((row.channel or '').lower()==SYSMON and row.event_id=='10' and _lsass_image(row.target_image)
            and (row.log_id in node.supporting_log_ids or (row.process_guid or '').lower() in guids)
            and abs((parse_timestamp(row.timestamp)-parse_timestamp(node.timestamp)).total_seconds())<=5):
            proof.append(row.log_id)
    related=cited+[r for r in evidence.values() if r.host==node.host and r.process_guid
                   and r.process_guid.lower() in guids and r.log_id not in node.supporting_log_ids]
    for row in related:
        pid=dump_pid(row)
        if pid is not None:
            target=target_at_time(evidence.values(),row.host,pid,row.timestamp)
            if target is not None and _lsass_image(target.image or target.process_name):
                proof.append(target.log_id)
        name=(row.process_name or row.image or '').replace('/','\\').rsplit('\\',1)[-1].lower()
        if name in {'procdump.exe','procdump64.exe','procdump64a.exe'} and re.search(
                r'(?i)(?:^|\s)["\']?lsass(?:\.exe)?["\']?(?=\s|$)',row.command_line or ''):
            proof.append(row.log_id)
    return sorted(set(proof))


def unsupported_memory_claims(report,evidence):
    problems=[]
    for node in report.timeline:
        cited=[evidence[key] for key in node.supporting_log_ids if key in evidence]
        memory_dump=any(dump_pid(r) is not None for r in cited)
        # Do not keyword-match narrative: "not LSASS" is a valid observation.
        claims_lsass=node.mitre_technique=='T1003.001'
        node_guids={(r.process_guid or '').lower() for r in cited if r.process_guid}
        memory_dump=memory_dump or any(r.host==node.host and r.process_guid
            and r.process_guid.lower() in node_guids and dump_pid(r) is not None for r in evidence.values())
        claims_credentials=node.tactic_id=='TA0006' and memory_dump
        if (claims_lsass or claims_credentials) and not lsass_proof(node,evidence):
            targets=[]
            for row in cited:
                pid=dump_pid(row)
                target=target_at_time(evidence.values(),row.host,pid,row.timestamp) if pid else None
                if target:
                    targets.append({'pid':pid,'observed_image':target.image or target.process_name,
                                    'context_log_id':target.log_id})
            problems.append(dict(step_index=node.step_index,log_ids=node.supporting_log_ids,observed_targets=targets))
    return problems


def verify_memory_evidence(report,evidence):
    problems=unsupported_memory_claims(report,evidence)
    messages=[]
    if problems:
        messages.append('内存目标缺证：MiniDump、固定PID（包括768）或转储文件名不能证明目标是LSASS或凭据。'
            '需要同进程GUID的Sysmon 10目标证据，或转储发生时有效的目标PID创建/终止记录。'
            '未知或已知其他目标时，时间线仅陈述已证实的内存转储，不标T1003.001或据此标TA0006，'
            '不在已确认节点中断言LSASS；推断移入unverified_hypotheses。记录本身不自动判恶意或良性：'+str(problems))
    if standalone_unresolved_dump(report,evidence):
        messages.append('恶意性缺证：当前提交的全部活动只是单个非LSASS或目标未知的内存转储链及其身份上下文，'
            '尚无独立攻击行为支持。零历史频次、ProgramData路径、PowerShell父进程及rundll32工具名均不足以确认恶意。'
            '仅换成T1218等技术不能解决这个缺口。应填verdict=inconclusive，说明已观察行为和缺失证据；'
            '不得为通过校验增加背景日志，也不应仅据此判benign。')
    if messages:
        raise ValueError('\n'.join(messages))


def standalone_unresolved_dump(report,evidence):
    if report.verdict!='malicious' or not report.timeline:
        return False
    cited={key for n in report.timeline for key in n.supporting_log_ids}
    rows=[evidence[key] for key in cited if key in evidence]
    dumps=[row for row in rows if dump_pid(row) is not None]
    if not dumps or any(lsass_proof(n,evidence) for n in report.timeline):
        return False
    callers={(r.host,r.process_guid.lower()) for r in dumps if r.process_guid}
    targets={(r.host,dump_pid(r)) for r in dumps}
    if not callers:
        return False
    for row in rows:
        if (row.channel or '').lower()!=SYSMON:
            return False
        if row.event_id in {'1','5'} and (row.host,numeric_pid(row.pid)) in targets:
            continue  # Target lifecycle is context, not an independent attack.
        if row.event_id in {'1','10','11'} and row.process_guid and (row.host,row.process_guid.lower()) in callers:
            continue
        return False
    return True
