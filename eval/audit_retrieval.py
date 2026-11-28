"""Replay read-only tool calls to distinguish retrieval misses from report omissions."""

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    sys.path.insert(0, str(ROOT))

from src.log_engine import LogEngine
from src.tools import LogTools


def main():
    trace = json.loads((ROOT/'eval/results/report_apt29_day1.trace.json').read_text(encoding='utf-8'))
    spec = json.loads((ROOT/'eval/apt29_core_labels.json').read_text(encoding='utf-8'))
    gold = {spec['prefix']+str(line) for step in spec['steps'] for line in step['lines']}
    selected = {key for node in trace['report']['timeline'] for key in node['supporting_log_ids']}
    returned = set()
    with LogEngine(ROOT/'data/logs/otrf_apt29_day1.jsonl') as engine:
        tools = LogTools(engine)
        for call in trace['tool_calls']:
            if call.get('arguments') is None:
                continue
            result = tools.execute_tool(call['tool'], call['arguments'])
            if isinstance(result, list):
                returned.update(row['log_id'] for row in result)
    result = {'core_total': len(gold), 'retrieved_core': len(gold & returned), 'reported_core': len(gold & selected),
              'retrieval_misses': sorted(gold-returned), 'report_omissions': sorted((gold & returned)-selected),
              'returned_records': len(returned), 'scope': 'Partial core facts only, no complete precision claim'}
    path = ROOT/'eval/results/apt29_retrieval_audit.json'
    path.write_text(json.dumps(result, indent=2)+'\n', encoding='utf-8')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
