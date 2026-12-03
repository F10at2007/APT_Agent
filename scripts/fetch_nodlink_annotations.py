"""Fetch author annotations; never pass these to the inference process."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import httpx

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / '.local-output/nodlink-v10/annotations'
OUTPUT.mkdir(parents=True, exist_ok=True)
with httpx.Client(proxy='http://127.0.0.1:7890', timeout=45, follow_redirects=True) as client:
    response = client.get('https://api.github.com/repos/PKU-ASAL/Simulated-Data/git/trees/main?recursive=1')
    response.raise_for_status()
    tree = response.json()
    revision = tree['sha']
    paths = [i['path'] for i in tree['tree'] if i['path'].startswith('doc/SimulatedW10-attack/')
             and i['path'].endswith('.txt')]
    def fetch(path):
        url = f'https://raw.githubusercontent.com/PKU-ASAL/Simulated-Data/{revision}/{path}'
        result = client.get(url)
        result.raise_for_status()
        target = OUTPUT / Path(path).relative_to('doc/SimulatedW10-attack')
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(result.content)
        return dict(source=url, relative=str(target.relative_to(OUTPUT)), sha256=hashlib.sha256(result.content).hexdigest())
    manifest = list(ThreadPoolExecutor(max_workers=4).map(fetch, paths))
(OUTPUT / 'manifest.json').write_text(json.dumps(dict(revision=revision, files=manifest), indent=2), encoding='utf-8')
print(json.dumps(dict(revision=revision, annotation_files=len(manifest))))
