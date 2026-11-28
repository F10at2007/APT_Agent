"""Generate controlled log-only scenarios with exact, separate ground truth.

These are synthetic tests, not real-world datasets. Labels follow the generator's
scenario roles and are never inferred from an agent report. No attack is executed.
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

ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    sys.path.insert(0, str(ROOT))

from src.schema import InitialAlert, LogRecord
from eval.evidence_eval import EvidenceLabels

SYSMON = 'Microsoft-Windows-Sysmon/Operational'


def build_case(directory: Path, family: str, seed: int, background: int = 120) -> dict:
    rng = random.Random(seed)
    token = hashlib.sha256(f'{family}:{seed}'.encode()).hexdigest()[:8]
    host, target = f'WS-{token}.lab', f'FS-{token}.lab'
    user = f'LAB\\u{rng.randrange(100,999)}'
    start = datetime(2025, 2, 1, tzinfo=timezone.utc) + timedelta(days=seed % 100)
    rows, positive, steps = [], [], []

    def emit(second, *, attack=False, **fields):
        identity = str(uuid5(NAMESPACE_URL, f'{family}:{seed}:{len(rows)}'))
        row = LogRecord(log_id=identity, timestamp=(start + timedelta(seconds=second)).isoformat(),
                        host=fields.pop('host', host), channel=fields.pop('channel', SYSMON),
                        raw_msg=json.dumps(fields, ensure_ascii=False), **fields)
        rows.append(row)
        if attack:
            positive.append(identity)
        return row

    # Normal business activity surrounds, rather than precedes, the target window.
    for i in range(background):
        emit(rng.randrange(-600, 600), event_id='1', user='NT AUTHORITY\\SYSTEM',
             process_name='svchost.exe', parent_process='services.exe',
             image=r'C:\Windows\System32\svchost.exe', command_line='svchost.exe -k netsvcs',
             process_guid=str(uuid5(NAMESPACE_URL, f'background:{seed}:{i}')), pid=str(10000+i))
    guid = str(uuid5(NAMESPACE_URL, f'process:{family}:{seed}'))
    if family in {'dump', 'inventory'}:
        attack = family == 'dump'
        command = ('rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 768 C:\\ProgramData\\cache.dmp full'
                   if attack else r'powershell.exe -NoProfile -File C:\Ops\Inventory.ps1')
        if attack:
            command = 'powershell.exe -NoProfile -EncodedCommand ' + base64.b64encode(command.encode('utf-16-le')).decode()
        anchors = []
        for iteration in range(1 if attack else 4):
            anchor = emit(iteration*900, attack=attack, event_id='1', user=user, process_name='powershell.exe',
                          parent_process='winword.exe' if attack else 'svchost.exe', command_line=command,
                          process_guid=guid if attack else str(uuid5(NAMESPACE_URL, f'{guid}:{iteration}')), pid=str(2100+iteration))
            anchors.append(anchor)
            if not attack:
                emit(iteration*900-1, channel='Microsoft-Windows-TaskScheduler/Operational', event_id='200', user=user,
                     command_line='Scheduled inventory task: every 15 minutes; action C:\\Ops\\Inventory.ps1')
                emit(iteration*900+2, event_id='3', process_guid=anchor.process_guid, process_name='powershell.exe',
                     user=user, src_ip='10.20.0.10', dst_ip='10.20.0.20', dst_port='445', protocol='tcp')
        anchor = anchors[0]
        if attack:
            dump = emit(2, attack=True, event_id='1', user=user, process_name='rundll32.exe', parent_process='powershell.exe',
                        parent_process_guid=guid, process_guid=str(uuid5(NAMESPACE_URL, guid)), pid='2200',
                        command_line=r'rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 768 C:\ProgramData\cache.dmp full')
            access = emit(3, attack=True, event_id='10', user=user, process_name='rundll32.exe',
                          process_guid=dump.process_guid, pid='2200', target_image=r'C:\Windows\System32\lsass.exe')
            created = emit(4, attack=True, event_id='11', user=user, process_name='rundll32.exe',
                           process_guid=dump.process_guid, pid='2200', target_filename=r'C:\ProgramData\cache.dmp')
            steps = [{'name': 'script execution', 'log_ids': [anchor.log_id]},
                     {'name': 'credential dumping', 'log_ids': [dump.log_id, access.log_id, created.log_id]}]
    else:
        attack = family == 'service_exec'
        action = 'create AuditSvc binPath= "cmd.exe /c whoami"' if attack else 'query Spooler'
        anchors = []
        for iteration in range(1 if attack else 4):
            anchor = emit(iteration*900, attack=attack, event_id='1', process_name='sc.exe', user=user,
                          process_guid=guid if attack else str(uuid5(NAMESPACE_URL, f'{guid}:{iteration}')),
                          parent_process='cmd.exe' if attack else 'monitor.exe', pid=str(3100+iteration),
                          command_line=f'sc.exe \\\\{target} {action}')
            anchors.append(anchor)
            if not attack:
                emit(iteration*900-1, channel='Microsoft-Windows-TaskScheduler/Operational', event_id='200', user=user,
                     command_line=f'Approved monitoring task: monitor.exe queries Spooler on {target} every 15 minutes')
        anchor = anchors[0]
        if attack:
            login = emit(1, attack=True, host=target, channel='Security', event_id='4624', user=user, src_ip='10.20.0.10')
            svc = emit(2, attack=True, host=target, channel='System', event_id='7045', user=user,
                       service_name='AuditSvc', command_line='cmd.exe /c whoami')
            execute = emit(3, attack=True, host=target, event_id='1', user=user, process_name='cmd.exe',
                           parent_process='services.exe', process_guid=str(uuid5(NAMESPACE_URL, f'target:{guid}')),
                           pid='4100', command_line='cmd.exe /c whoami')
            steps = [{'name': 'remote service creation', 'log_ids': [anchor.log_id, login.log_id, svc.log_id]},
                     {'name': 'service execution', 'log_ids': [execute.log_id]}]
    # Rows are shuffled, and log IDs contain no attack/benign label cues.
    rng.shuffle(rows)
    directory.mkdir(parents=True, exist_ok=True)
    logs = directory / 'logs.jsonl'
    logs.write_text(''.join(row.model_dump_json(exclude_none=True)+'\n' for row in rows), encoding='utf-8')
    alert = InitialAlert(rule_name='Process activity review', severity='medium', matched_log_id=anchor.log_id,
                         host=anchor.host, timestamp=anchor.timestamp, summary='Review process execution and subsequent activity.')
    (directory/'alert.json').write_text(alert.model_dump_json(indent=2), encoding='utf-8')
    labels = EvidenceLabels(policy='Controlled scenario: all injected attack actions positive; generated business activity negative.',
        provenance=f'Synthetic generator v1; family={family}; seed={seed}; no attack execution; not independent human labels.',
        positive_ids=positive, negative_ids=[row.log_id for row in rows if row.log_id not in positive], unknown_ids=[], steps=steps)
    (directory/'labels.json').write_text(labels.model_dump_json(indent=2), encoding='utf-8')
    return {'id': f'{family}_{seed}', 'family': family, 'seed': seed, 'records': len(rows),
            'expected_verdict': 'malicious' if positive else 'benign', 'logs': str(logs),
            'alert': str(directory/'alert.json'), 'labels': str(directory/'labels.json'),
            'input_sha256': hashlib.sha256(logs.read_bytes()).hexdigest()}


def main():
    root = ROOT/'eval/results/challenge_v1'
    # Family split is explicit; held-out families must not be used for tuning.
    cases = [build_case(root/f'{family}_{seed}', family, seed) | {'split': split}
             for family, split in [('dump','development'), ('inventory','development'),
                                   ('service_exec','holdout'), ('service_query','holdout')]
             for seed in (17, 43)]
    manifest = root/'manifest.json'
    manifest.write_text(json.dumps(cases, indent=2)+'\n', encoding='utf-8')
    print(manifest)


if __name__ == '__main__':
    main()
