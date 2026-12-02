"""Launch isolated v5/v6 A1 trials using the authorized .env provider configuration."""
import json
import os
from pathlib import Path
import shutil
import subprocess

from local_model_config import load_model_config

ROOT = Path(__file__).resolve().parents[1]
# Override with DOCKER_EXE when docker is not on PATH.
DOCKER = os.environ.get('DOCKER_EXE') or shutil.which('docker') or 'docker'
settings = load_model_config(ROOT / '.env')
environment = dict(os.environ)
environment.update(OPENAI_BASE_URL=settings['BASE_URL'], OPENAI_API_KEY=settings['API_KEY'],
                   OPENAI_MODEL_NAME=settings['MODEL_NAME'])
for variant in ('a-v5', 'a-v6'):
    output = ROOT / '.local-output/live-A1-comparison' / variant
    output.mkdir(parents=True, exist_ok=True)
    if (output / 'report.json').exists():
        raise FileExistsError('A completed live trial already exists; do not spend again implicitly.')
    command = [str(DOCKER), '--context', 'desktop-linux', 'run', '--rm', '--platform', 'linux/amd64',
               '--mount', f'type=bind,source={ROOT / "scripts"},target=/validation/scripts,readonly',
               '--mount', f'type=bind,source={ROOT / "scoring"},target=/validation/scoring,readonly',
               '--mount', f'type=bind,source={ROOT / "data"},target=/validation/data,readonly',
               '--mount', f'type=bind,source={output},target=/validation/output',
               '--env', 'OPENAI_BASE_URL', '--env', 'OPENAI_API_KEY', '--env', 'OPENAI_MODEL_NAME',
               '--entrypoint', 'python', f'apt-agent:{variant}',
               '/validation/scripts/live_model_worker.py', '--variant', variant, '--cap', '1.4']
    # Pass credentials through inherited environment, never arguments or an env file.
    print(json.dumps({'starting': variant, 'cap_cny': 1.4}), flush=True)
    subprocess.run(command, env=environment, check=True)
