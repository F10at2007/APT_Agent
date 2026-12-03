"""Evaluate exact reference-command anchors AFTER external inference.

Author pCommand strings do not label every event: unmatched predictions in the
attack capture are UNKNOWN, not false positives. The benign capture is a control.
This reports command-anchor coverage, never contest F1 or complete attack steps.
"""
import argparse
import html
import json
from pathlib import Path
import re


def normalized(command):
    return re.sub(r'\s+', ' ', html.unescape(command).strip()).casefold()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--annotations', type=Path, required=True)
    parser.add_argument('--normalized', type=Path, required=True)
    parser.add_argument('--results', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    references = {}
    for path in sorted(args.annotations.rglob('*.txt')):
        text = path.read_text(encoding='utf-8-sig', errors='replace')
        match = re.search(r'\[pCommand\]\s*([^\[]+)', text)
        if match:
            command = normalized(match[1])
            # Bare names and short generic commands cannot define an exact
            # attack event from this format. Keep them out of the denominator.
            if len(command) >= 12 and (' ' in command or '\\' in command or '/' in command):
                references[str(path.relative_to(args.annotations))] = command
    rows = [json.loads(line) for line in (args.normalized / 'anomaly.jsonl').read_text(encoding='utf-8').splitlines()]
    matches = {name: {r['log_id'] for r in rows if command in normalized(r['command'])}
               for name, command in references.items()}
    matches = {name: ids for name, ids in matches.items() if ids}
    gold_ids = set().union(*matches.values()) if matches else set()
    benign_ids = {json.loads(line)['log_id'] for line in (args.normalized / 'benign.jsonl').read_text(encoding='utf-8').splitlines()}
    reports = []
    for variant in ('v9', 'v10'):
        report = json.loads((args.results / variant / 'report.json').read_text(encoding='utf-8'))
        predicted = {item for scene in report['scenes'] for item in scene['prediction']['physical_id_set']}
        reports.append(dict(variant=variant, reference_commands=len(references), observable_reference_anchors=len(matches),
            covered_reference_anchors=sum(bool(ids & predicted) for ids in matches.values()),
            predicted=len(predicted), matched_reference_events=len(predicted & gold_ids),
            benign_control_false_positives=len(predicted & benign_ids),
            unknown_attack_capture_predictions=sorted(predicted - gold_ids - benign_ids),
            covered_anchor_names=[name for name, ids in matches.items() if ids & predicted],
            cost_upper_estimate=report['cost_upper_estimate']))
    result = dict(metric='author reference-command anchor coverage; NOT event F1 or contest StepScore',
                  observable_anchors={name: sorted(ids) for name, ids in matches.items()}, reports=reports)
    args.output.write_text(json.dumps(result, indent=2), encoding='utf-8')
    print(json.dumps(reports))


if __name__ == '__main__':
    main()
