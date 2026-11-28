"""Describe paired results without turning small-sample changes into significance claims."""

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]


def main():
    directory = ROOT/'eval/results/experiments/v1'
    pairs = []
    for score_file in sorted((directory/'compact').glob('*/score.json')):
        reference = directory/'baseline'/score_file.parent.name/'score.json'
        if not reference.exists():
            continue
        before = json.loads(reference.read_text(encoding='utf-8'))
        after = json.loads(score_file.read_text(encoding='utf-8'))
        baseline_trace = json.loads((reference.parent/'trace.json').read_text(encoding='utf-8'))
        compact_trace = json.loads((score_file.parent/'trace.json').read_text(encoding='utf-8'))
        context = compact_trace.get('report_context', {})
        def tokens(trace, phase):
            return sum((request.get('usage') or {}).get('total_tokens', 0)
                       for request in trace.get('model_requests', []) if request['phase'] == phase)
        pairs.append({'case': before['case'], 'split': before['split'],
                      'before_f1': before['f1_known'], 'after_f1': after['f1_known'],
                      'before_tokens': before['total_tokens'], 'after_tokens': after['total_tokens'],
                      'before_finalize_tokens': tokens(baseline_trace, 'finalize'),
                      'after_finalize_tokens': tokens(compact_trace, 'finalize'),
                      'history_bytes': context.get('history_bytes'), 'packet_bytes': context.get('packet_bytes'),
                      'before_requests': before['model_requests'], 'after_requests': after['model_requests']})
    result = {'scope': 'Descriptive, small synthetic sample; independent model runs have retrieval variation.',
              'pairs': pairs}
    (directory/'comparison.json').write_text(json.dumps(result, indent=2)+'\n', encoding='utf-8')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
