"""Container worker for explicit local-provider validation, never a contest entry point."""
import argparse
from dataclasses import asdict
import json
import os
from pathlib import Path
import sys

import httpx

sys.path.append('/validation')
from scoring.score_predictions_v2 import score_submission
from submission_agent.gateway import ALL_EFFORTS, BudgetPool, Gateway, Model
from submission_agent.runner import analyze


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--variant', required=True)
    parser.add_argument('--cap', type=float, default=1.4)
    args = parser.parse_args()
    output = Path('/validation/output')
    calls = []
    endpoint = os.environ['OPENAI_BASE_URL'].rstrip('/') + '/chat/completions'
    key = os.environ['OPENAI_API_KEY']
    model = Model(os.environ['OPENAI_MODEL_NAME'], 2, 8, 'none', ALL_EFFORTS)

    def send(body, timeout):
        # Adapt only the direct-provider test request; the platform adapter is unchanged.
        request = {**body, 'thinking': {'type': 'disabled'}}
        with httpx.Client(timeout=timeout, trust_env=False, follow_redirects=False) as client:
            response = client.post(endpoint, headers={'Authorization': 'Bearer ' + key}, json=request)
        response.raise_for_status()
        document = response.json()
        # Whitelist response data. Authorization headers and environment values are never saved.
        calls.append({'model': model.name, 'request': request, 'response': {
            'choices': document.get('choices'), 'usage': document.get('usage')}})
        print(json.dumps({'variant': args.variant, 'call': len(calls), 'status': response.status_code,
                          'usage': document.get('usage')}), flush=True)
        (output / 'calls.json').write_text(json.dumps(calls, ensure_ascii=False, indent=2), encoding='utf-8')
        return document

    pool = BudgetPool(cap=min(args.cap, 1.4), seconds=1000)
    budget = pool.allocate(1)
    gateway = Gateway(os.environ['OPENAI_BASE_URL'], key, [model], send=send)
    root = Path('/validation/data/train/uat4356')
    checkpoints = []
    prediction, indexed = analyze(root / 'Label_Index.json', root / 'data', gateway, budget, checkpoints.append)
    # Inference has completed; no labels were passed into it.
    gold = json.loads((root / 'Label.json').read_text(encoding='utf-8-sig'))
    report = {'mode': 'fresh local-provider inference, not platform scoring', 'variant': args.variant,
              'model': model.name, 'indexed': indexed, 'prediction': prediction,
              'score': score_submission(gold, prediction), 'usage': asdict(budget.counters),
              'cost_cny_peak_uncached_upper_estimate': budget.spent,
              'checkpoints': [score_submission(gold, item)['score'] for item in checkpoints]}
    (output / 'report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps({k: report[k] for k in ('mode', 'variant', 'cost_cny_peak_uncached_upper_estimate', 'checkpoints')}), flush=True)
    print(json.dumps({'variant': args.variant, 'score': report['score']['score'],
                      'physical': report['score']['physical_id_set'], 'ta': report['score']['ta_stage']}), flush=True)


if __name__ == '__main__':
    main()
