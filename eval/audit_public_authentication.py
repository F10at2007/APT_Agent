"""Check conservative auth policy on saved public-corpus reports, without relabeling them."""
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from eval.replay_corroboration import replay_calls
from src.authentication_evidence import session_identity, unsupported_logons
from src.log_engine import LogEngine
from src.schema import AttackChainReport


def main():
    results=[]
    for name,corpus,folder,stem in (
        ('smbexec','otrf_empire_smbexec.jsonl','smbexec/baseline','report'),
        ('apt29_compact','otrf_apt29_day1.jsonl','apt29_compact','report_apt29_day1'),
        ('apt29_session','otrf_apt29_day1.jsonl','session_live','report')):
        directory=ROOT/'eval/results/experiments'/folder
        report=AttackChainReport.model_validate_json((directory/f'{stem}.json').read_text(encoding='utf-8'))
        trace=json.loads((directory/f'{stem}.trace.json').read_text(encoding='utf-8'))
        with LogEngine(ROOT/'data/logs'/corpus) as engine:
            evidence=replay_calls(engine,trace)
            unsupported=unsupported_logons(report,evidence)
            cited={key for n in report.timeline for key in n.supporting_log_ids}
            logons=[key for key in cited if evidence[key].event_id=='4624']
            supported=sorted(set(logons)-set(unsupported))
            results.append(dict(case=name,submitted_logons=sorted(logons),
                supported_by_cited_session_action=supported,unlinked_submission_leads=unsupported))
            if name=='smbexec':
                expected='otrf:empire_smbexec_dcerpc_smb_svcctl_2020-09-20025716.json:543'
                assert expected in supported, 'Positive real session control was rejected'
                assert session_identity(evidence[expected])==session_identity(evidence[
                    'otrf:empire_smbexec_dcerpc_smb_svcctl_2020-09-20025716.json:786'])
    result={'scope':'Session-link availability only; an unlinked lead is NOT labeled benign or a false positive.',
            'results':results}
    path=ROOT/'eval/results/experiments/public_authentication_audit.json'
    path.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(result,indent=2))


if __name__=='__main__':
    main()
