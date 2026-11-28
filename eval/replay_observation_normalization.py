"""Repair observation-only metadata in a failed real draft, preserving attack output."""
import hashlib
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from eval.evidence_eval import score_evidence
from eval.replay_corroboration import replay_calls
from eval.run_evidence_audit import partial_labels
from src.agent import APTHunterAgent,JSON_FENCE
from src.config import Settings
from src.log_engine import LogEngine
from src.report_evidence import normalize_observations
from src.schema import AttackChainReport,LogRecord
from main import render_report


def main():
    source=ROOT/'eval/results/experiments/memory_public_v1/mimikatz/trace.json'
    trace=json.loads(source.read_text(encoding='utf-8'))
    content=trace['finalize_attempts'][0]['content'].strip()
    match=JSON_FENCE.fullmatch(content)
    before=AttackChainReport.model_validate_json(match[1] if match else content)
    corpus=ROOT/'data/logs/otrf_empire_mimikatz_logonpasswords.jsonl'
    with LogEngine(corpus) as engine:
        evidence=replay_calls(engine,trace)
        agent=APTHunterAgent(engine,Settings.load())
        try:
            agent._verify_final_report(before,evidence)
            valid_before=True
        except ValueError:
            valid_before=False
        after,changes=normalize_observations(before,evidence)
        agent._verify_final_report(after,evidence)
    assert before.timeline==after.timeline
    assert before.model_dump(exclude={'observations'})==after.model_dump(exclude={'observations'})
    assert {key for n in before.observations for key in n.supporting_log_ids}=={
        key for n in after.observations for key in n.supporting_log_ids}
    records={row.log_id:row for line in corpus.read_text(encoding='utf-8').splitlines()
             if (row:=LogRecord.model_validate_json(line))}
    result={'scope':'Frozen first draft from a failed real investigation. No new model calls. '
                    'Only representative observation coordinates/order repaired; all attack facts and references unchanged.',
            'before_valid':valid_before,'after_valid':True,'changes':changes,'model_calls':0,
            'source_sha256':hashlib.sha256(source.read_bytes()).hexdigest(),
            'partial_core_score':score_evidence(after,records,partial_labels('mimikatz',records))}
    output=ROOT/'eval/results/experiments/observation_replay/mimikatz'
    output.mkdir(parents=True,exist_ok=True)
    (output/'after.json').write_text(after.model_dump_json(indent=2)+'\n',encoding='utf-8')
    (output/'after.md').write_text(render_report(after),encoding='utf-8')
    (output/'score.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(result,indent=2))


if __name__=='__main__':
    main()
