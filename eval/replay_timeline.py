"""Paired causal-order ablation on saved reports; does not call a model."""

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    sys.path.insert(0, str(ROOT))

from src.agent import APTHunterAgent
from src.schema import AttackChainReport, LogRecord
from src.timeline import order_report
from eval.run_eval import _causal_diagnostics


def main():
    result = []
    cases = json.loads((ROOT/'eval/cases.json').read_text(encoding='utf-8'))
    for case in cases:
        path = ROOT/case['report_path']
        if not path.exists():
            continue
        report = AttackChainReport.model_validate_json(path.read_text(encoding='utf-8'))
        evidence = {row['log_id']: LogRecord.model_validate(row)
                    for line in (ROOT/case['log_path']).read_text(encoding='utf-8').splitlines()
                    if (row := json.loads(line))}
        fixed = order_report(report, evidence)
        # A pairing by complete node payload catches loss, altered citations,
        # changed timestamps, labels, or descriptions, not merely union equality.
        def payloads(value):
            return sorted(json.dumps(node.model_dump(exclude={'step_index','clock_skew_note'}), sort_keys=True)
                          for node in value.timeline)
        assert payloads(report) == payloads(fixed), 'Repair changed evidence payloads'
        assert order_report(fixed, evidence) == fixed, 'Repair is not idempotent'
        APTHunterAgent._verify_report(fixed, evidence)
        before, before_factor = _causal_diagnostics(report.timeline, evidence)
        after, after_factor = _causal_diagnostics(fixed.timeline, evidence)
        output = ROOT/'eval/results/experiments/timeline_replay'/case['id']
        output.mkdir(parents=True, exist_ok=True)
        (output/'before.json').write_text(report.model_dump_json(indent=2)+'\n', encoding='utf-8')
        (output/'after.json').write_text(fixed.model_dump_json(indent=2)+'\n', encoding='utf-8')
        result.append({'case': case['id'], 'before_order_factor': before_factor, 'after_order_factor': after_factor,
                       'before_diagnostics': before, 'after_diagnostics': after,
                       'nodes_preserved': len(report.timeline), 'payloads_preserved': True})
    path = ROOT/'eval/results/experiments/timeline_ablation.json'
    path.write_text(json.dumps({'scope': 'Paired repair of existing output; no detection-accuracy claim.',
                                'results': result}, indent=2)+'\n', encoding='utf-8')
    print(path)
    for row in result:
        print(row['case'], row['before_order_factor'], '->', row['after_order_factor'], 'payloads preserved')


if __name__ == '__main__':
    main()
