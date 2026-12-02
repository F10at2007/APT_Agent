"""Read-only consistency audit of extracted contest training attachments."""
from collections import defaultdict
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from submission_agent.records import file_records, source_type


def main():
    reports = []
    for scene in sorted((ROOT / 'data' / 'train').iterdir()):
        if not scene.is_dir():
            continue
        index = json.loads((scene / 'Label_Index.json').read_text(encoding='utf-8-sig'))
        gold = json.loads((scene / 'Label.json').read_text(encoding='utf-8-sig'))
        grouped = defaultdict(set)
        errors = []
        for record_id, location in index.items():
            relative = Path(location['filepath'])
            path = (scene / relative).resolve()
            if relative.is_absolute() or not path.is_relative_to(scene.resolve() / 'data'):
                errors.append(f'Out-of-scene path: {record_id}')
                continue
            ordinal = location['linenumber']
            if type(ordinal) is not int or ordinal < 1 or ordinal in grouped[path]:
                errors.append(f'Invalid/duplicate ordinal: {record_id}')
            grouped[path].add(ordinal)
        records = 0
        for path, ordinals in grouped.items():
            if not path.is_file():
                errors.append(f'Missing file: {path.relative_to(scene)}')
                continue
            count = sum(1 for _ in file_records(path, source_type(path)))
            records += count
            if ordinals != set(range(1, count + 1)):
                errors.append(f'Index/record mismatch: {path.relative_to(scene)}')
        ids = set(index)
        gold_ids = set(gold['physical_id_set'])
        for field in ('ta_physical_ids', 'storyline_attack_steps'):
            for values in gold[field].values():
                gold_ids.update([values] if isinstance(values, str) else values)
        if gold_ids - ids:
            errors.append(f'{len(gold_ids - ids)} gold IDs missing from index')
        report = dict(scenario=scene.name, indexed_records=len(index),
                      actual_records=records, indexed_files=len(grouped),
                      gold_records=len(gold['physical_id_set']), errors=errors)
        reports.append(report)
        print(json.dumps(report, ensure_ascii=True), flush=True)
    return int(not reports or any(report['errors'] for report in reports))


if __name__ == '__main__':
    raise SystemExit(main())
