"""Fresh default-policy investigation of pinned, previously imported public logs."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
from time import perf_counter
import zipfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from eval.evidence_eval import score_evidence
from eval.run_evidence_audit import partial_labels
from src.agent import APTHunterAgent
from src.authentication_evidence import unsupported_logons
from src.config import Settings
from src.log_engine import LogEngine
from src.orchestrator import _records
from src.schema import InitialAlert, LogRecord
from main import render_report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dataset',choices=('smbexec','apt29','mimikatz'),required=True)
    parser.add_argument('--run-id',default='precision_public_v1')
    parser.add_argument('--corroborate',action='store_true')
    args=parser.parse_args()
    if not args.run_id.replace('_','').replace('-','').isalnum():
        parser.error('Invalid run-id')
    output=ROOT/'eval/results/experiments'/args.run_id/args.dataset
    if output.exists():
        parser.error('Existing attempt must be retained; choose a new run-id')
    output.mkdir(parents=True)
    corpus=ROOT/'data/logs'/dict(smbexec='otrf_empire_smbexec.jsonl',apt29='otrf_apt29_day1.jsonl',
                                mimikatz='otrf_empire_mimikatz_logonpasswords.jsonl')[args.dataset]
    alert_path=(ROOT/'eval/fixtures/smbexec_alert.json' if args.dataset=='smbexec' else
                ROOT/'eval/results/experiments/apt29_corroborated_live/alert.json')
    if args.dataset=='mimikatz':
        old=json.loads((ROOT/'eval/results/report_empire_mimikatz_logonpasswords.trace.json').read_text(encoding='utf-8'))
        alert_path=output/'alert.json'
        alert_path.write_text(json.dumps(old['initial_alert'],indent=2),encoding='utf-8')
    config=Settings.load()
    if args.corroborate:
        config=config.model_copy(update={'corroborate_evidence':True})
    metadata={'dataset':args.dataset,'model':config.model_name,'strict_auth_evidence':config.strict_auth_evidence,
              'repair_tactics':config.repair_tactics,'max_steps':config.max_steps,
              'strict_memory_evidence':config.strict_memory_evidence,
              'corroborate_evidence':config.corroborate_evidence,
              'corpus_sha256':hashlib.sha256(corpus.read_bytes()).hexdigest(),'source':{}}
    with zipfile.ZipFile(output/'source.zip','x',compression=zipfile.ZIP_DEFLATED) as archive:
        for p in sorted((ROOT/'src').glob('*.py')):
            archive.write(p,str(p.relative_to(ROOT)))
            metadata['source'][str(p.relative_to(ROOT))]=hashlib.sha256(p.read_bytes()).hexdigest()
    (output/'run.json').write_text(json.dumps(metadata,indent=2)+'\n',encoding='utf-8')
    began=perf_counter()
    with LogEngine(corpus) as engine:
        agent=APTHunterAgent(engine,config)
        try:
            report=agent.run(InitialAlert.model_validate_json(alert_path.read_text(encoding='utf-8')))
        except Exception as exc:
            (output/'failure.json').write_text(json.dumps({'status':'failed','error_type':type(exc).__name__}),encoding='utf-8')
            raise
        finally:
            (output/'trace.json').write_text(json.dumps(agent.trace,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
        (output/'report.json').write_text(report.model_dump_json(indent=2)+'\n',encoding='utf-8')
        (output/'report.md').write_text(render_report(report),encoding='utf-8')
        evidence={r.log_id:r for line in corpus.read_text(encoding='utf-8').splitlines()
                  if (r:=LogRecord.model_validate_json(line))}
        # Recover session fields from original audit JSON for cited IDs only.
        cited={key for n in report.timeline for key in n.supporting_log_ids}
        returned=_records(engine,sorted(cited))
        score=score_evidence(report,evidence,partial_labels(args.dataset,evidence))
        score.update(scope='One fresh default-policy run; partial source-inspected labels, NOT real full F1 or official score.',
            seconds=perf_counter()-began,unsupported_submitted_logons=unsupported_logons(report,returned),
            model_requests=len(agent.trace['model_requests']),validation_retries=len(agent.trace['validation_retries']))
        (output/'score.json').write_text(json.dumps(score,indent=2)+'\n',encoding='utf-8')
        print(json.dumps(score,indent=2),flush=True)


if __name__=='__main__':
    main()
