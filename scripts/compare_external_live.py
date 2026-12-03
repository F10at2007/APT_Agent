"""One authorized v9/v10 comparison; two variants share a 2 CNY upper budget.

Use source model configuration without printing or persisting credentials.
No annotation is mounted in either inference container.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
from local_model_config import load_model_config

ROOT = Path(__file__).resolve().parents[1]
DOCKER = r'C:\Users\lurui\AppData\Local\Programs\DockerDesktop\resources\bin\docker.exe'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--current-image', default='apt-agent:b-v10-test')
    parser.add_argument('--cap-per-variant', type=float, default=1.0)
    parser.add_argument('--prior-results', type=Path, action='append', default=[])
    args = parser.parse_args()
    prior = 0
    for prior_folder in args.prior_results:
        for report in prior_folder.glob('*/report.json'):
            prior += json.loads(report.read_text(encoding='utf-8'))['cost_upper_estimate']
    if not 0 < args.cap_per_variant <= 1 or prior + args.cap_per_variant * 2 > 2:
        parser.error('Total previous costs plus both variant caps must not exceed the authorized 2 CNY')
    settings = load_model_config(ROOT / '.env')
    env = dict(os.environ, OPENAI_BASE_URL=settings['BASE_URL'], OPENAI_API_KEY=settings['API_KEY'],
               OPENAI_MODEL_NAME=settings['MODEL_NAME'])
    for variant, image in (('v9', 'apt-agent:b-v9'), ('v10', args.current_image)):
        output = args.output.resolve() / variant
        if output.exists():
            raise FileExistsError('Do not repeat paid trials or overwrite their outputs implicitly')
        output.mkdir(parents=True)
        cmd = [DOCKER, '--context', 'desktop-linux', 'run', '--rm', '--platform', 'linux/amd64',
               '--mount', f'type=bind,source={ROOT / "scripts"},target=/validation/scripts,readonly',
               '--mount', f'type=bind,source={args.data.resolve()},target=/validation/data,readonly',
               '--mount', f'type=bind,source={output},target=/validation/output',
               '--env', 'OPENAI_BASE_URL', '--env', 'OPENAI_API_KEY', '--env', 'OPENAI_MODEL_NAME',
               '--env', 'AGENT_TRACK=B', '--entrypoint', 'python', image,
               '/validation/scripts/external_live_worker.py', '--variant', variant, '--cap', str(args.cap_per_variant)]
        with (output / 'runner.log').open('w', encoding='utf-8') as log:
            process = subprocess.run(cmd, env=env, stdout=log, stderr=subprocess.STDOUT)
        if process.returncode:
            raise RuntimeError(f'{variant} failed; inspect sanitized runner log before any retry')
        report = json.loads((output / 'report.json').read_text(encoding='utf-8'))
        print(json.dumps(dict(variant=variant, model=settings['MODEL_NAME'],
                              cost_upper_estimate=report['cost_upper_estimate'],
                              events=[(r['scene'], len(r['prediction']['physical_id_set'])) for r in report['scenes']])), flush=True)


if __name__ == '__main__':
    main()
