"""Collect immutable trial costs and final partial-label validation evidence."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / '.local-output'
trials = []
total = 0
for name in ('v10-live-external', 'v10-final-live-external', 'v10-verified-live-external'):
    for variant in ('v9', 'v10'):
        report = json.loads((OUTPUT / name / variant / 'report.json').read_text(encoding='utf-8'))
        total += report['cost_upper_estimate']
        trials.append(dict(trial=name, variant=variant, cost_upper_estimate=report['cost_upper_estimate'],
                           accounting_rates=[report['accounting_input_per_million'], report['accounting_output_per_million']],
                           scenes=[dict(scene=s['scene'], records=s['indexed'], predicted=len(s['prediction']['physical_id_set']),
                                        calls=s['counters']['calls'], failed_calls=s['counters']['failed_requests'],
                                        seconds=s['seconds']) for s in report['scenes']]))
assert total <= 2, 'Authorized total cost exceeded'
score = json.loads((OUTPUT / 'v10-verified-external-command-score.json').read_text(encoding='utf-8'))
inputs = {str(p.relative_to(OUTPUT / 'nodlink-v10-input')): hashlib.sha256(p.read_bytes()).hexdigest()
          for p in (OUTPUT / 'nodlink-v10-input').rglob('*') if p.is_file()}
result = dict(authorized_cny=2, cumulative_cost_upper_estimate=total, model='deepseek-flash',
              final_comparison=score, trials=trials, input_sha256=inputs,
              caveat='Repeated development comparisons with partial author command annotations; not blind B score or event F1')
(OUTPUT / 'v10-validation-summary.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
print(json.dumps(dict(cost_upper_estimate=total, final_comparison=score['reports'],
                      input_files=len(inputs)), ensure_ascii=False))
