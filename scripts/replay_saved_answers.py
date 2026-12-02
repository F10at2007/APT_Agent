"""Run the actual investigation/merge path using sanitized saved model responses.

No credentials or network client are used. Labels are read only after inference.
Input: the scene/calls objects exported by the platform-log diagnostic script.
"""
import argparse
import json
from pathlib import Path
import sys

sys.path.append(str(Path(__file__).resolve().parents[1]))
from scoring.score_predictions_v2 import score_submission
from submission_agent.gateway import BudgetPool
from submission_agent.runner import analyze


class SavedGateway:
    models = ['saved-response']

    def __init__(self, calls):
        self.calls = iter(calls)
        self.used = 0
        self.expected = len(calls)
        self.extra_calls = 0
        self.unsampled_graph_calls = 0

    def complete(self, messages, tools, budget, model_hint=None, **options):
        # Historical rule replies cannot stand in for a new graph investigation.
        initial = json.loads(messages[1]['content'])
        if initial.get('investigation_kind') == 'causal_chain':
            self.unsampled_graph_calls += 1
            return None
        try:
            call = next(self.calls)
        except StopIteration:
            self.extra_calls += 1
            raise RuntimeError('Unexpected investigation beyond saved responses')
        self.used += 1
        if call.get('tools'):
            message = {'tool_calls': [
                {'id': f'saved-{self.used}-{i}', 'type': 'function',
                 'function': {'name': tool['name'], 'arguments': tool['arguments']}}
                for i, tool in enumerate(call['tools'])]}
        else:
            message = {'content': json.dumps({'nodes': call.get('nodes', [])})}
        return call.get('model', 'saved-response'), message


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--responses', type=Path, required=True)
    parser.add_argument('--data-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    reports = json.loads(args.responses.read_text(encoding='utf-8-sig'))
    results = []
    for report in reports:
        root = args.data_root / report['scene']
        gateway = SavedGateway(report['calls'])
        checkpoints = []
        prediction, count = analyze(root / 'Label_Index.json', root / 'data', gateway,
                                    BudgetPool().allocate(1), checkpoints.append)
        if gateway.used != gateway.expected or gateway.extra_calls:
            raise RuntimeError(f"Saved call count mismatch: {gateway.used}/{gateway.expected}")
        # Neither the runner nor the gateway receives a label or a score.
        gold = json.loads((root / 'Label.json').read_text(encoding='utf-8-sig'))
        score = score_submission(gold, prediction)
        result = dict(platform=report['platform'], scene=report['scene'],
                      indexed=count, calls=gateway.used, unsampled_graph_calls=gateway.unsampled_graph_calls,
                      prediction=prediction, score=score,
                      checkpoints=[score_submission(gold, item)['score'] for item in checkpoints])
        results.append(result)
        print(json.dumps(dict(platform=result['platform'], score=score['score'],
                              physical=score['physical_id_set'], ta=score['ta_stage'],
                              checkpoints=result['checkpoints'])), flush=True)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(dict(mode='historical rule replies only; new graph investigations unsampled; no live API',
                                          mean_score=sum(r['score']['score'] for r in results) / len(results),
                                          scenarios=results), ensure_ascii=False, indent=2), encoding='utf-8')


if __name__ == '__main__':
    main()
