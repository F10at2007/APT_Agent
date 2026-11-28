"""Audit pre/post corroboration from a single fresh investigation's saved attempt."""

import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    sys.path.insert(0, str(ROOT))

from src.agent import JSON_FENCE
from src.corroboration import corroborate_report
from src.schema import AttackChainReport, LogRecord
from src.timeline import order_report
from src.log_engine import LogEngine
from src.tools import LogTools
from eval.evidence_eval import EvidenceLabels, score_evidence


def main():
    directory = ROOT/'eval/results/experiments/apt29_corroborated_live'
    trace = json.loads((directory/'report.trace.json').read_text(encoding='utf-8'))
    attempt = next(item for item in trace['finalize_attempts'] if item['status'] == 'accepted')
    content = attempt['content'].strip()
    fence = JSON_FENCE.fullmatch(content)
    before = AttackChainReport.model_validate_json(fence[1] if fence else content)
    after = AttackChainReport.model_validate_json((directory/'report.json').read_text(encoding='utf-8'))
    spec = json.loads((ROOT/'eval/apt29_core_labels.json').read_text(encoding='utf-8'))
    steps = [{'name': step['name'],'log_ids':[spec['prefix']+str(line) for line in step['lines']]} for step in spec['steps']]
    positive = [key for step in steps for key in step['log_ids']]
    path = ROOT/'data/logs/otrf_apt29_day1.jsonl'
    with LogEngine(path) as engine:
        tools = LogTools(engine)
        returned = {}
        for call in trace['tool_calls']:
            if call.get('arguments') is None:
                continue
            result = tools.execute_tool(call['tool'], call['arguments'])
            if isinstance(result,list):
                returned.update({row['log_id']:LogRecord.model_validate(row) for row in result})
        current, _ = corroborate_report(order_report(before, returned), returned)
        assert current == after, 'Current implementation does not reproduce saved live output'
    records = {}
    with path.open(encoding='utf-8') as source:
        for line in source:
            row = LogRecord.model_validate_json(line)
            records[row.log_id] = row
    labels = EvidenceLabels(policy=spec['scope'], provenance=spec['annotation_basis'],positive_ids=positive,
        negative_ids=[],unknown_ids=sorted(records.keys()-set(positive)),steps=steps)
    result = {'scope':'Paired pre/post from ONE live investigation; partial labels, not complete real-world precision.',
              'before':score_evidence(before,records,labels),'after':score_evidence(after,records,labels),
              'corroboration':trace.get('corroboration'), 'current_reproduces_live_output': True,
              'model':trace.get('model'), 'source_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),
              'validation_retries':trace['validation_retries']}
    (directory/'paired_score.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(result,indent=2))


if __name__ == '__main__':
    main()
