"""Emit contest-format eCAR from normalized external observations, without gold."""
import argparse
import hashlib
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    manifest = []
    for path in sorted(args.source.glob('*.jsonl')):
        scene = 'capture-' + hashlib.sha256(path.name.encode()).hexdigest()[:8]
        folder = args.output / scene / 'data' / 'nodlink'
        folder.mkdir(parents=True, exist_ok=True)
        index = {}
        with path.open(encoding='utf-8') as stream, (folder / 'ecar.json').open('w', encoding='utf-8') as output:
            for number, line in enumerate(stream, 1):
                row = json.loads(line)
                action = row['action']
                event = dict(hostname=row['canonical_host'], timestamp_ms=row['ts'] * 1000,
                    object='FLOW' if action == 'flow' else 'PROCESS',
                    action={'create':'CREATE','terminate':'TERMINATE','flow':'START'}[action],
                    pid=row['pid'], ppid=row['ppid'], properties=dict(image_path=row['image'],
                    command_line=row['command'], src_ip=row['src_ip'], dst_ip=row['dst_ip'],
                    src_port=row['src_port'], dst_port=row['dst_port'], protocol=row['protocol']))
                output.write(json.dumps(event) + '\n')
                index[row['log_id']] = dict(filepath='data/nodlink/ecar.json', linenumber=number)
        (folder.parent.parent / 'Label_Index.json').write_text(json.dumps(index), encoding='utf-8')
        manifest.append(dict(scene=scene, source=str(path), events=len(index)))
    (args.output.parent / 'nodlink-input-manifest.json').write_text(json.dumps(manifest, indent=2), encoding='utf-8')
    print(json.dumps(manifest))


if __name__ == '__main__':
    main()
