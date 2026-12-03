"""Verify exported Docker submission metadata and exact application sources."""
import argparse
import hashlib
import json
from pathlib import Path
import tarfile


ROOT = Path(__file__).resolve().parents[1]


def verify(archive, track, source_root=ROOT):
    expected = {str(p.relative_to(source_root)).replace('\\', '/'): p.read_bytes()
                for p in (source_root / 'submission_agent').glob('*.py')}
    embedded = {}
    with tarfile.open(archive) as bundle:
        manifests = json.load(bundle.extractfile('manifest.json'))
        if len(manifests) != 1:
            raise ValueError('Expected exactly one image in submission archive')
        image = manifests[0]
        config = json.load(bundle.extractfile(image['Config']))
        settings = config['config']
        env = dict(item.split('=', 1) for item in settings.get('Env', []))
        if (config['os'], config['architecture']) != ('linux', 'amd64'):
            raise ValueError('Submission must target linux/amd64')
        if settings.get('User') != 'root' or settings.get('Entrypoint') != ['python', '-m', 'submission_agent.runner']:
            raise ValueError('Unexpected runtime user or entrypoint')
        if env.get('AGENT_TRACK') != track:
            raise ValueError('Wrong track configuration')
        if any(name.startswith('OPENAI_') or 'API_KEY' in name for name in env):
            raise ValueError('Image contains model configuration or a credential environment variable')
        for layer in image['Layers']:
            with tarfile.open(fileobj=bundle.extractfile(layer), mode='r|*') as content:
                for item in content:
                    path = item.name.lstrip('./')
                    if (path.endswith('/.env') or path.startswith(('workspace/data/', 'opt/contest/data/'))):
                        raise ValueError('Unexpected private configuration or dataset in image')
                    if path.startswith('opt/contest/submission_agent/') and item.isfile():
                        relative = path.removeprefix('opt/contest/')
                        if relative not in expected:
                            raise ValueError('Unexpected application file: ' + relative)
                        embedded[relative] = content.extractfile(item).read()
        if embedded != expected:
            raise ValueError('Image application sources differ from current workspace')
    with archive.open('rb') as stream:
        checksum = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(archive.resolve()), bytes=archive.stat().st_size, sha256=checksum,
                track=track, platform='linux/amd64', user='root', entrypoint=settings['Entrypoint'],
                source_files=len(embedded), sources_match=True, repo_tags=image.get('RepoTags'),
                source_hashes={name: hashlib.sha256(data).hexdigest() for name, data in sorted(embedded.items())})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--track', choices=('A', 'B'), required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = verify(args.archive.resolve(), args.track)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({k: v for k, v in report.items() if k != 'source_hashes'}))


if __name__ == '__main__':
    main()
