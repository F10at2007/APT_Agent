"""Inspect the observed failure without running its logged commands."""
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from src.log_engine import LogEngine


def main():
    directory=ROOT/'eval/results/experiments/association_public_v1/apt29'
    trace=json.loads((directory/'trace.json').read_text(encoding='utf-8'))
    for attempt in trace['finalize_attempts']:
        data=json.loads(attempt['content'])
        print('Attempt',attempt['attempt'],attempt.get('validation_error',''))
        for node in data['timeline']:
            if node.get('mitre_technique')=='T1003.001' or node.get('step_index')==5:
                print(json.dumps(node,ensure_ascii=False))
    with LogEngine(ROOT/'data/logs/otrf_apt29_day1.jsonl') as engine:
        for row in engine.get_log_by_id('otrf:apt29_evals_day1_manual_2020-05-01225525.json:53268'):
            print(json.dumps(row,ensure_ascii=False))


if __name__=='__main__':
    main()
