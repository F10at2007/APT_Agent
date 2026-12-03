"""Translate NODLINK ETW observations, retaining original line coordinates.

Use whole published anomaly and benign captures. Capture membership is not an
event label. This adapter never executes a captured command.
"""
import argparse
from collections import Counter
import hashlib
import html
import io
import json
from pathlib import Path
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from submission_agent.records import LogRecord


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(args.archive) as outer:
        nested_name = next(n for n in outer.namelist() if n.endswith('win10.zip'))
        with zipfile.ZipFile(io.BytesIO(outer.read(nested_name))) as archive:
            reports = []
            for member in ('win10/anomaly.json', 'win10/benign.json'):
                target = args.output / (Path(member).stem + '.jsonl')
                counts, kept, digest = Counter(), 0, hashlib.sha256()
                with archive.open(member) as stream, target.open('w', encoding='utf-8') as output:
                    for number, raw in enumerate(stream, 1):
                        digest.update(raw)
                        data = json.loads(raw)
                        event = data.get('EventName', '')
                        counts[event] += 1
                        # Preserve every process launch, registry mutation, and
                        # explicit network connection, without attack filtering.
                        action = {'Process/Start': 'create', 'Process/Stop': 'terminate',
                                  'FileIO/Write': 'file_write', 'FileIO/Read': 'read',
                                  'TcpIp/Connect': 'flow'}.get(event)
                        if not action:
                            continue
                        command = html.unescape(str(data.get('CommandLine') or ''))
                        if action in {'read', 'file_write'}:
                            # Noisy I/O is counted in the manifest, but this
                            # first semantic comparison consumes execution logs.
                            continue
                        image = str(data.get('ImageFileName') or data.get('PName') or '')
                        opaque = hashlib.sha256(f'{member}:{number}'.encode()).hexdigest()[:24]
                        record = LogRecord('pr-' + opaque, member, number, 'ecar',
                            canonical_host='nodlink-win10', ts=float(data.get('MSec', '0')) / 1000,
                            pid=str(data.get('PID', '')), ppid=str(data.get('ParentID', '')), action=action,
                            image=image, command=command, src_ip=str(data.get('saddr', '')),
                            dst_ip=str(data.get('daddr', '')), src_port=str(data.get('sport', '')),
                            dst_port=str(data.get('dport', '')), protocol='tcp' if action == 'flow' else '')
                        from dataclasses import asdict
                        output.write(json.dumps(asdict(record)) + '\n')
                        kept += 1
                reports.append(dict(member=member, sha256=digest.hexdigest(), events=sum(counts.values()),
                                    event_types=dict(counts), translated=kept, output=str(target)))
                print(json.dumps({k: v for k, v in reports[-1].items() if k != 'event_types'}), flush=True)
    with args.archive.open('rb') as stream:
        archive_hash = hashlib.file_digest(stream, 'sha256').hexdigest()
    manifest = dict(source='https://github.com/PKU-ASAL/Simulated-Data', archive_sha256=archive_hash,
                    scope='All process/launch/stop/TCP-connect observations; file I/O omitted, counted; no event gold', reports=reports)
    (args.output / 'manifest.json').write_text(json.dumps(manifest, indent=2), encoding='utf-8')


if __name__ == '__main__':
    main()
