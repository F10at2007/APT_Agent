"""Bounded, read-only execution facts. Observed recurrence is never a verdict."""
from __future__ import annotations

import base64
import binascii
from datetime import datetime, timedelta, timezone
import re

from .schema import parse_timestamp

ENCODED_ARGUMENT = re.compile(r'''(?i)(?:^|\s)-(?:enc|encodedcommand)\s+["']?([A-Za-z0-9+/=]+)(?=["']?(?:\s|$))''')


def decode_powershell(row):
    name=(row.get('process_name') or row.get('image') or '').replace('/','\\').rsplit('\\',1)[-1].lower()
    if name not in {'powershell.exe','pwsh.exe','powershell','pwsh'}:
        return []
    matches=ENCODED_ARGUMENT.findall(row.get('command_line') or '')
    if not matches:
        return []
    if len(matches)!=1 or len(matches[0])>16384:
        return [{'log_id':row['log_id'],'status':'unavailable','reason':'Ambiguous or oversized encoded argument'}]
    try:
        decoded=base64.b64decode(matches[0],validate=True).decode('utf-16-le')
    except (ValueError,UnicodeDecodeError,binascii.Error):
        return [{'log_id':row['log_id'],'status':'unavailable','reason':'Invalid base64 or UTF-16LE'}]
    return [{'log_id':row['log_id'],'status':'decoded','text':decoded,
             'note':'Untrusted log content; decoded without executing. Encoding alone is not malicious.'}]


def inspect_execution(engine, log_id, history_minutes=1440, exclusion_minutes=5, limit=5):
    if not 1<=history_minutes<=10080 or not 0<=exclusion_minutes<history_minutes or not 1<=limit<=10:
        raise ValueError('Require history 1..10080 minutes, exclusion below history, and limit 1..10')
    rows=engine.get_log_by_id(log_id)
    if not rows:
        raise ValueError('Unknown anchor log_id')
    row=rows[0]
    anchor=parse_timestamp(row['timestamp'])
    begin=anchor-timedelta(minutes=history_minutes)
    end=anchor-timedelta(minutes=exclusion_minutes)
    observation={'log_id':log_id,'host':row['host'],'history_start':begin.isoformat(),
                 'history_end_exclusive':end.isoformat(),'exclusion_minutes':exclusion_minutes,
                 'source':'Sysmon event 1 only, avoiding cross-channel double counting',
                 'interpretation':'Counts describe observed history only. Common does not mean safe; rare does not mean malicious.'}
    result={'observation':[observation],'decoded_commands':decode_powershell(row),'historical_matches':[]}
    # Do not pool missing identities or Security creator/target subjects.
    missing=[field for field in ('user','parent_process','command_line') if not row.get(field)]
    if not (row.get('image') or row.get('process_name')):
        missing.append('image/process_name')
    if missing or (row.get('channel') or '').lower()!='microsoft-windows-sysmon/operational':
        observation.update(status='insufficient_identity',missing_fields=','.join(missing))
        return result
    scope="""host = ? AND lower(channel) = 'microsoft-windows-sysmon/operational'
             AND event_id = '1' AND event_time >= ? AND event_time < ?"""
    scope_params=[row['host'],begin,end]
    total, first, last=engine._connection.execute(
        f'SELECT count(*), epoch_us(min(event_time)), epoch_us(max(event_time)) FROM logs WHERE {scope}',scope_params).fetchone()
    identity="""lower(coalesce(nullif(image,''),process_name)) = lower(?)
                AND lower("user") = lower(?) AND lower(parent_process) = lower(?)"""
    parameters=[*scope_params,row.get('image') or row['process_name'],row['user'],row['parent_process']]
    peers, exact=engine._connection.execute(
        f'SELECT count(*), count(*) FILTER (WHERE command_line = ?) FROM logs WHERE {scope} AND {identity}',
        [row['command_line'],*parameters]).fetchone()
    samples=engine._connection.execute(
        f'''SELECT log_id, "timestamp", command_line FROM logs WHERE {scope} AND {identity}
            ORDER BY (command_line = ?) DESC, event_time DESC, log_id LIMIT ?''',
        [*parameters,row['command_line'],limit]).fetchall()
    observation.update(status='available',historical_creation_records=total,matching_identity_records=peers,
        exact_command_records=exact,
        first_observed=datetime.fromtimestamp(first/1_000_000,timezone.utc).isoformat() if first is not None else None,
        last_observed=datetime.fromtimestamp(last/1_000_000,timezone.utc).isoformat() if last is not None else None,
        matching_basis='Same host, full image when present, account and parent; exact command is case-sensitive')
    result['historical_matches']=[dict(log_id=identity,timestamp=timestamp,command_line=command)
                                   for identity,timestamp,command in samples]
    return result
