"""Run the real entry point and official scorer without make, sh or Docker.

Labels are only opened by the scorer after the agent subprocess has exited.
This is a native validation; container validation is still required for release.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import platform
import sys
import time


ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data', type=Path, default=ROOT / 'data' / 'train')
    parser.add_argument('--output', type=Path, required=True,
                        help='New directory for this run; existing results are never reused')
    parser.add_argument('--offline', action='store_true', help='Disable all model calls')
    parser.add_argument('--image', help='Validate a built Linux Docker image instead of native Python')
    args = parser.parse_args()
    data, output = args.data.resolve(), args.output.resolve()
    if data == output or data in output.parents or output in data.parents:
        parser.error('Data and output directories must be disjoint')
    scenarios = sorted(p.parent for p in data.glob('*/Label_Index.json'))
    if not scenarios or any(not (p / 'Label.json').is_file() for p in scenarios):
        parser.error('Every indexed training scenario must have Label.json')
    if output.exists():
        parser.error('Output directory already exists; choose a new run directory')
    if not args.offline and not all(os.environ.get(key, '').strip() for key in (
            'OPENAI_BASE_URL', 'OPENAI_API_KEY', 'OPENAI_MODEL')):
        parser.error('Configure OPENAI_BASE_URL, OPENAI_API_KEY and OPENAI_MODEL, or pass --offline')
    output.mkdir(parents=True)
    answers = output / 'answers'
    env = dict(os.environ, DATA_PATH=str(data), ANSWER_PATH=str(answers), PYTHONPATH=str(ROOT),
               AGENT_TRACK='A')
    if args.offline:
        env.update(OPENAI_BASE_URL='', OPENAI_API_KEY='', OPENAI_MODEL='[]')
    command = [sys.executable, '-m', 'submission_agent.runner']
    if args.image:
        answers.mkdir()
        command = ['docker', 'run', '--rm', '--platform', 'linux/amd64',
                   '--mount', f'type=bind,source={data},target=/data,readonly',
                   '--mount', f'type=bind,source={answers},target=/answers',
                   '-e', 'DATA_PATH=/data', '-e', 'ANSWER_PATH=/answers']
        if args.offline:
            command.extend(['--network', 'none'])
        for name in ('OPENAI_BASE_URL', 'OPENAI_API_KEY', 'OPENAI_MODEL',
                     'AGENT_TRACK', 'AGENT_BUDGET_CNY', 'AGENT_TIME_SECONDS'):
            if name in env:
                command.extend(['-e', name])
        command.append(args.image)
    started = time.monotonic()
    with (output / 'runner.log').open('w', encoding='utf-8') as log:
        process = subprocess.run(command,
                                 env=env, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
    reports = []
    for scenario in scenarios:
        prediction = answers / scenario.name / 'predict.json'
        scored = subprocess.run([
            sys.executable, str(ROOT / 'scoring' / 'score_predictions_v2.py'),
            '--gold', str(scenario / 'Label.json'), '--prediction', str(prediction),
        ], capture_output=True, text=True, encoding='utf-8', env=dict(os.environ, PYTHONIOENCODING='utf-8'))
        try:
            report = json.loads(scored.stdout)
        except (ValueError, TypeError):
            raise RuntimeError(f'Scorer failed for {scenario.name}: exit={scored.returncode}') from None
        report['scenario'] = scenario.name
        (output / f'{scenario.name}.evaluation.json').write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        reports.append(report)
        print(json.dumps({key: report.get(key) for key in (
            'scenario', 'score', 'status', 'ta_stage', 'physical_id_set', 'storyline_attack_steps'
        )}, ensure_ascii=True), flush=True)
    summary = {
        'mode': 'offline' if args.offline else 'environment-models',
        'validation': f'docker image {args.image}' if args.image else 'native (not a container test)',
        'python': sys.version,
        'platform': platform.platform(),
        'runner_exit_code': process.returncode,
        'done_exists': (answers / 'done.txt').is_file(),
        'seconds': time.monotonic() - started,
        'scenario_count': len(scenarios),
        'mean_score': sum(r.get('score', 0) for r in reports) / len(scenarios),
        'scenarios': reports,
    }
    (output / 'summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(f"Mean={summary['mean_score']:.4f} seconds={summary['seconds']:.2f} exit={process.returncode}", flush=True)
    return int(process.returncode != 0 or not summary['done_exists'] or any(r.get('status') != 'ok' for r in reports))


if __name__ == '__main__':
    raise SystemExit(main())
