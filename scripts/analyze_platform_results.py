"""Export scores and whitelisted model responses, never platform credentials."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scoring.score_predictions_v2 import score_submission
from submission_agent.agent import _extract_json
from submission_agent.records import HostAliases, file_records, parse, source_type


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    logs = list(args.input.glob('*.log'))
    counts = re.findall(r'\[runner\] scenario=(\S+) .*? calls=(\d+)', logs[0].read_text(encoding='utf-8-sig'))
    raw_calls = sorted(json.loads(next(args.input.glob('*llm_log.json')).read_text(encoding='utf-8-sig')),
                       key=lambda item: item['startTime'])
    references = {}
    for label_path in sorted((ROOT / 'data/train').glob('*/Label.json')):
        root = label_path.parent
        references[root.name] = (root, json.loads(label_path.read_text(encoding='utf-8-sig')),
                                 json.loads((root / 'Label_Index.json').read_text(encoding='utf-8-sig')))
    reports, offset = [], 0
    with zipfile.ZipFile(next(args.input.glob('*.zip'))) as archive:
        for platform, count_text in counts:
            prediction = json.loads(archive.read(platform + '/predict.json'))
            all_ids = set(prediction['physical_id_set'])
            matches = [(scene, data) for scene, data in references.items() if all_ids and all_ids <= data[2].keys()]
            if len(matches) != 1:
                raise ValueError('Scenario mapping is missing or ambiguous')
            scene, (root, gold, index) = matches[0]
            score = score_submission(gold, prediction)
            calls = []
            for call in raw_calls[offset:offset + int(count_text)]:
                choice = (call.get('response', {}).get('choices') or [{}])[0]
                message = choice.get('message') or {}
                document = _extract_json(message['content']) if isinstance(message.get('content'), str) else None
                nodes = document.get('nodes', []) if isinstance(document, dict) else []
                calls.append(dict(model=call['model'], finish=choice.get('finish_reason'), nodes=nodes,
                                  tools=[dict(name=tool.get('function', {}).get('name'),
                                              arguments=tool.get('function', {}).get('arguments'))
                                         for tool in message.get('tool_calls') or []]))
            offset += int(count_text)
            direct = {record_id for call in calls for node in call['nodes'] if isinstance(node, dict)
                      for record_id in node.get('supporting_log_ids', [])}
            false = all_ids - set(gold['physical_id_set'])
            missed = set(gold['physical_id_set']) - all_ids
            groups = defaultdict(dict)
            for record_id in false | missed:
                item = index[record_id]
                groups[root / item['filepath']][item['linenumber']] = record_id
            aliases = HostAliases({Path(item['filepath']).parts[1] for item in index.values()})
            evidence = []
            for file, positions in groups.items():
                for number, body in enumerate(file_records(file, source_type(file)), 1):
                    if number in positions:
                        record_id = positions[number]
                        row = parse(record_id, file.relative_to(root / 'data'), number, source_type(file),
                                    body, aliases, 1717000000)
                        evidence.append(dict(id=record_id, model_cited=record_id in direct,
                                             status='false_positive' if record_id in false else 'missed',
                                             action=row.action, source=row.source_type, host=row.canonical_host,
                                             ts=row.ts, pid=row.pid, ppid=row.ppid, image=row.image,
                                             command=row.command, target=row.target, session_id=row.session_id,
                                             logon_id=row.logon_id, user=row.user))
                    if number >= max(positions):
                        break
            report = dict(platform=platform, scene=scene, calls=calls, prediction=prediction,
                          score=score, evidence=evidence)
            reports.append(report)
            print(json.dumps(dict(platform=platform, scene=scene, score=score['score'],
                                  physical=score['physical_id_set'], ta=score['ta_stage'],
                                  steps=score['storyline_attack_steps'], evidence=evidence)), flush=True)
            for call in calls:
                if call['nodes']:
                    print(json.dumps(dict(platform=platform, nodes=call['nodes'])), flush=True)
    if offset != len(raw_calls):
        raise ValueError('Model log count does not match runner statistics')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(reports, ensure_ascii=False, indent=2), encoding='utf-8')


if __name__ == '__main__':
    main()
