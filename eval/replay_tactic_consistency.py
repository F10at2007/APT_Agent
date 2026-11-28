"""Validate fixed, saved model drafts before/after taxonomy-only repair."""
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from eval.replay_corroboration import replay_calls
from src.agent import APTHunterAgent, JSON_FENCE
from src.log_engine import LogEngine
from src.schema import AttackChainReport
from src.tactic_consistency import repair_tactics


def main():
    manifest=json.loads((ROOT/'eval/results/precision_challenge_v1/manifest.json').read_text(encoding='utf-8'))
    cases={c['id']:c for c in manifest}
    results=[]
    for run in ('precision_v1','precision_v2'):
        for path in sorted((ROOT/'eval/results/experiments'/run).glob('*/*/trace.json')):
            trace=json.loads(path.read_text(encoding='utf-8'))
            case=cases[path.parent.name]
            with LogEngine(case['logs']) as engine:
                evidence=replay_calls(engine,trace)
                for attempt in trace.get('finalize_attempts',[]):
                    content=attempt['content'].strip()
                    fenced=JSON_FENCE.fullmatch(content)
                    try:
                        before=AttackChainReport.model_validate_json(fenced[1] if fenced else content)
                    except ValueError:
                        continue  # Schema failures are deliberately not repaired here.
                    after,changes=repair_tactics(before)
                    if not changes:
                        continue
                    try:
                        APTHunterAgent._verify_report(before,evidence)
                        before_valid=True
                    except ValueError:
                        before_valid=False
                    try:
                        APTHunterAgent._verify_report(after,evidence)
                        after_valid=True
                    except ValueError:
                        after_valid=False
                    assert before.model_dump(exclude={'timeline'})==after.model_dump(exclude={'timeline'})
                    for a,b in zip(before.timeline,after.timeline,strict=True):
                        assert a.model_dump(exclude={'tactic_id'})==b.model_dump(exclude={'tactic_id'})
                    results.append(dict(trace=str(path.relative_to(ROOT)),attempt=attempt['attempt'],
                        before_valid=before_valid,after_valid=after_valid,changes=changes,
                        preserved_citations=sum(len(n.supporting_log_ids) for n in after.timeline)))
    output=ROOT/'eval/results/experiments/tactic_consistency_replay.json'
    output.write_text(json.dumps({'scope':'Frozen saved drafts; taxonomy consistency, not detection accuracy or fresh model runs.',
        'results':results},indent=2)+'\n',encoding='utf-8')
    print(json.dumps(results,indent=2))


if __name__=='__main__':
    main()
