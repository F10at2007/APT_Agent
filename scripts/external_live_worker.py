"""Run the unchanged contest analyze entrypoint on unlabeled external captures."""
import argparse
from dataclasses import asdict
import json
import os
from pathlib import Path
import time
from urllib.parse import urlsplit
import httpx
from submission_agent.gateway import ALL_EFFORTS, BudgetPool, Gateway, Model
from submission_agent.runner import analyze


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--variant', required=True)
    parser.add_argument('--cap', type=float, required=True)
    args = parser.parse_args()
    if not 0 < args.cap <= 1:
        raise ValueError('Per-variant cap must not exceed 1 CNY')
    output = Path('/validation/output')
    # Official Chinese pricing verified 2026-12-03: Flash peak, cache-miss
    # input 2 CNY/M and output 8 CNY/M. Ignore cache/off-peak discounts.
    if (os.environ['OPENAI_MODEL_NAME'] != 'deepseek-flash'
            or urlsplit(os.environ['OPENAI_BASE_URL']).hostname != 'api.deepseek.com'):
        raise ValueError('Verify provider pricing before using another local model')
    model = Model(os.environ['OPENAI_MODEL_NAME'], 2, 8, 'none', ALL_EFFORTS)
    calls = []
    def send(body, timeout):
        request = {**body, 'thinking': {'type': 'disabled'}}
        with httpx.Client(timeout=timeout, trust_env=False, follow_redirects=False) as client:
            response = client.post(os.environ['OPENAI_BASE_URL'].rstrip('/') + '/chat/completions',
                                   headers={'Authorization': 'Bearer ' + os.environ['OPENAI_API_KEY']}, json=request)
        response.raise_for_status()
        doc = response.json()
        calls.append(dict(request=request, response={key: doc.get(key) for key in ('choices','usage')}))
        (output / 'calls.json').write_text(json.dumps(calls, ensure_ascii=False, indent=2), encoding='utf-8')
        return doc
    gateway = Gateway(os.environ['OPENAI_BASE_URL'], os.environ['OPENAI_API_KEY'], [model], send=send)
    pool = BudgetPool(args.cap, 1200)
    scenes = sorted(Path('/validation/data').glob('*/Label_Index.json'))
    reports = []
    for number, index in enumerate(scenes):
        budget = pool.allocate(len(scenes) - number)
        started = time.monotonic()
        checkpoint = output / (index.parent.name + '.prediction.json')
        def save(prediction):
            checkpoint.write_text(json.dumps(prediction, ensure_ascii=False, indent=2), encoding='utf-8')
        prediction, indexed = analyze(index, index.parent / 'data', gateway, budget, save)
        reports.append(dict(scene=index.parent.name, indexed=indexed, prediction=prediction,
                            counters=asdict(budget.counters), cost_upper_estimate=budget.spent,
                            seconds=time.monotonic() - started))
        (output / 'report.json').write_text(json.dumps(dict(variant=args.variant, scenes=reports,
                    model=model.name, accounting_input_per_million=2, accounting_output_per_million=8,
                    cost_upper_estimate=pool.spent), indent=2), encoding='utf-8')


if __name__ == '__main__':
    main()
