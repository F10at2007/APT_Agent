"""Score partial, source-inspected APT29 core facts without claiming full F1."""

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    sys.path.insert(0, str(ROOT))

from eval.evidence_eval import EvidenceLabels, score_evidence
from src.schema import AttackChainReport, LogRecord


def main():
    spec = json.loads((ROOT/'eval/apt29_core_labels.json').read_text(encoding='utf-8'))
    records = {}
    with (ROOT/'data/logs/otrf_apt29_day1.jsonl').open(encoding='utf-8') as source:
        for line in source:
            row = LogRecord.model_validate_json(line)
            records[row.log_id] = row
    steps = []
    for step in spec['steps']:
        ids = [spec['prefix']+str(number) for number in step['lines']]
        for identity in ids:
            row = records[identity]
            assert row.event_id in step['event_ids']
            assert step['contains'].casefold() in row.model_dump_json().casefold()
        steps.append({'name': step['name'], 'log_ids': ids})
    positive = [identity for step in steps for identity in step['log_ids']]
    labels = EvidenceLabels(policy=spec['scope'], provenance=spec['annotation_basis'],
                            positive_ids=positive, negative_ids=[],
                            unknown_ids=sorted(records.keys()-set(positive)), steps=steps)
    path = ROOT/'eval/results/report_apt29_day1.json'
    report = AttackChainReport.model_validate_json(path.read_text(encoding='utf-8'))
    score = score_evidence(report, records, labels)
    score['scope'] = spec['scope']
    score['missing_core_ids'] = sorted(set(positive)-{key for node in report.timeline for key in node.supporting_log_ids})
    (ROOT/'eval/results/apt29_core_score.json').write_text(json.dumps(score, indent=2)+'\n', encoding='utf-8')
    print(json.dumps(score, indent=2))


if __name__ == '__main__':
    main()
