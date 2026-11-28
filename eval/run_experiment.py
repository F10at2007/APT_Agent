"""Resumable real-model experiments; labels are read only after investigation."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from statistics import mean
import sys
import zipfile
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    sys.path.insert(0, str(ROOT))

from src.agent import APTHunterAgent
from src.config import Settings
from src.log_engine import LogEngine
from src.schema import AttackChainReport, InitialAlert, LogRecord
from main import render_report
from eval.evidence_eval import EvidenceLabels, score_evidence
from eval.run_eval import _causal_diagnostics


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--variant', choices=('baseline', 'causal', 'compact', 'corroborated', 'current', 'anchored','auth_guard','memory_guard'), required=True)
    parser.add_argument('--suite', choices=('challenge_v1','precision_challenge_v1','precision_challenge_v2','memory_target_v1'), default='challenge_v1')
    parser.add_argument('--split', choices=('development', 'holdout'), default='development')
    parser.add_argument('--case')
    parser.add_argument('--run-id', default='v1')
    parser.add_argument('--score-only', action='store_true')
    parser.add_argument('--repair-tactics', action='store_true')
    args = parser.parse_args(argv)
    if not args.run_id.replace('-', '').replace('_', '').isalnum():
        parser.error('run-id must contain letters, digits, hyphens or underscores')
    manifest = ROOT/'eval/results'/args.suite/'manifest.json'
    cases = json.loads(manifest.read_text(encoding='utf-8'))
    cases = [case for case in cases if case['split'] == args.split and (args.case is None or case['id'] == args.case)]
    if not cases:
        parser.error('No matching cases')
    settings = Settings.load().model_copy(update={
        'repair_timeline': args.variant != 'baseline',
        'compact_report_context': args.variant in {'compact','corroborated'},
        'corroborate_evidence': args.variant == 'corroborated', 'audit_evidence': False,
        'anchor_context': args.variant == 'anchored', 'repair_tactics':args.repair_tactics,
        'strict_auth_evidence':args.variant in {'auth_guard','memory_guard'},
        'strict_memory_evidence':args.variant=='memory_guard'})
    output = ROOT/'eval/results/experiments'/args.run_id/args.variant
    output.mkdir(parents=True, exist_ok=True)
    code = {str(path.relative_to(ROOT)): digest(path) for path in sorted((ROOT/'src').glob('*.py'))}
    fingerprint=hashlib.sha256(json.dumps(code,sort_keys=True).encode()).hexdigest()
    snapshot=output/f'source_{fingerprint}.zip'
    if not snapshot.exists():
        with zipfile.ZipFile(snapshot,'x',compression=zipfile.ZIP_DEFLATED) as archive:
            for path in sorted((ROOT/'src').glob('*.py')):
                archive.write(path,str(path.relative_to(ROOT)))
            for name in ('run_experiment.py','evidence_eval.py','build_precision_challenge.py','build_memory_challenge.py'):
                archive.write(ROOT/'eval'/name,'eval/'+name)
            archive.write(ROOT/'main.py','main.py')
    results = []
    for case in cases:
        path = output/case['id']
        path.mkdir(exist_ok=True)
        report_file, trace_file = path/'report.json', path/'trace.json'
        run_file = path/'run.json'
        identity = {'input_sha256': digest(case['logs']), 'code': code, 'variant': args.variant,
                    'model': settings.model_name, 'provider_host': urlsplit(settings.base_url).hostname,
                    'max_steps': settings.max_steps, 'repair_timeline': settings.repair_timeline,
                    'compact_report_context': settings.compact_report_context,
                    'corroborate_evidence': settings.corroborate_evidence,
                    'anchor_context': getattr(settings,'anchor_context',False), 'suite':args.suite}
        identity['source_archive']=snapshot.name
        identity['repair_tactics']=settings.repair_tactics
        identity['strict_auth_evidence']=settings.strict_auth_evidence
        identity['strict_memory_evidence']=settings.strict_memory_evidence
        metadata = dict(identity, case=case['id'], started_at=datetime.now(timezone.utc).isoformat())
        try:
            if digest(case['logs']) != case['input_sha256']:
                raise ValueError('Input was modified after manifest generation')
            with LogEngine(case['logs']) as engine:
                if report_file.exists():
                    previous = json.loads(run_file.read_text(encoding='utf-8'))
                    if any(previous.get(key) != value for key, value in identity.items()) and not args.score_only:
                        raise ValueError('Existing run has different code/config: choose a new run-id')
                    report = AttackChainReport.model_validate_json(report_file.read_text(encoding='utf-8'))
                    trace = json.loads(trace_file.read_text(encoding='utf-8'))
                else:
                    if args.score_only:
                        raise ValueError('No existing report')
                    if run_file.exists():
                        raise ValueError('Existing pending/failed attempt is preserved; choose a new run-id')
                    run_file.write_text(json.dumps(metadata, indent=2)+'\n', encoding='utf-8')
                    alert = InitialAlert.model_validate_json(Path(case['alert']).read_text(encoding='utf-8'))
                    agent = APTHunterAgent(engine, settings)
                    print(f"Running {args.variant} {case['id']}", flush=True)
                    try:
                        report = agent.run(alert)
                    finally:
                        trace_file.write_text(json.dumps(agent.trace, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
                    trace = agent.trace
                    report_file.write_text(report.model_dump_json(indent=2)+'\n', encoding='utf-8')
                    (path/'report.md').write_text(render_report(report), encoding='utf-8')
                # Ground truth is accessed only after model generation; never passed to agent/tools.
                labels = EvidenceLabels.model_validate_json(Path(case['labels']).read_text(encoding='utf-8'))
                records = {row['log_id']: LogRecord.model_validate(row)
                           for line in Path(case['logs']).read_text(encoding='utf-8').splitlines()
                           if (row := json.loads(line))}
                score = score_evidence(report, records, labels)
                warnings, causal_factor = _causal_diagnostics(report.timeline, records)
                score.update(case=case['id'], split=case['split'], family=case['family'],
                    expected_verdict=case['expected_verdict'], verdict=report.verdict,
                    correct_verdict=report.verdict == case['expected_verdict'],
                    false_alarm=not bool(labels.positive_ids or labels.unknown_ids) and report.verdict=='malicious',
                    unsupported_attack_verdict=bool(labels.unknown_ids) and not labels.positive_ids and report.verdict=='malicious',
                    missed_attack=bool(labels.positive_ids) and report.verdict!='malicious',
                    causal_warnings=warnings, causal_factor=causal_factor,
                    model_requests=len(trace.get('model_requests', [])),
                    validation_retries=len(trace.get('validation_retries', [])),
                    total_tokens=sum((request.get('usage') or {}).get('total_tokens', 0) for request in trace.get('model_requests', [])),
                    labels_sha256=digest(case['labels']), status='scored')
                techniques={node.mitre_technique for node in report.timeline if node.mitre_technique}
                score['missing_required_techniques']=sorted(set(case.get('required_techniques',[]))-techniques)
                score['forbidden_technique_assertions']=sorted(set(case.get('forbidden_techniques',[]))&techniques)
                score['observation_nodes']=len(report.observations)
                score['observation_log_ids']=sorted({key for n in report.observations for key in n.supporting_log_ids})
            (path/'score.json').write_text(json.dumps(score, indent=2)+'\n', encoding='utf-8')
            results.append(score)
            print(f"{case['id']}: verdict={report.verdict}, correct_verdict={score['correct_verdict']}, "
                  f"known-F1={score['f1_known']:.3f}, exact_labels={score['exact_labels']}, "
                  f"unknown_citations={score['unknown_predictions']}", flush=True)
        except Exception as exc:
            results.append({'case': case['id'], 'status': 'failed', 'error_type': type(exc).__name__})
            failure=path/'failure.json'
            if not failure.exists():
                failure.write_text(json.dumps(results[-1],indent=2)+'\n',encoding='utf-8')
            print(f"{case['id']}: failed ({type(exc).__name__})", flush=True)
    scored = [row for row in results if row['status'] == 'scored']
    exact = [row for row in scored if row['exact_labels']]
    summary = {'variant': args.variant, 'split': args.split, 'results': results,
               'scope': 'Synthetic controlled scenarios; not real-world or competition performance.',
               'failures': len(results)-len(scored), 'scored': len(scored),
               'macro_scope':'Exact-label cases only; partial unknown-target cases excluded from detection macro.',
               'partial_cases':len(scored)-len(exact),
               'unsupported_attack_verdicts':sum(row.get('unsupported_attack_verdict',False) for row in scored),
               'macro': {key: mean(row[key] for row in exact) for key in (
                   'precision_known', 'recall_labelled', 'f1_known', 'step_coverage', 'correct_verdict', 'total_tokens')}
                        if exact else {}}
    (output/f'summary_{args.split}.json').write_text(json.dumps(summary, indent=2)+'\n', encoding='utf-8')
    return int(len(scored) != len(results))


if __name__ == '__main__':
    raise SystemExit(main())
