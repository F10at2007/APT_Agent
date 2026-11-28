"""Require an observed session link before submitting a successful logon.

This is an explicit conservative submission policy, not a benign classifier.
Unlinked logons remain available to the investigation and may be hypotheses.
"""
from .schema import parse_timestamp


def session_identity(row):
    sid=(row.user_sid or '').upper()
    try:
        value=(row.logon_id or '').strip().lower()
        luid=int(value,16 if value.startswith('0x') else 10)
    except ValueError:
        return None
    if luid<=0 or luid in {0x3e7,0x3e4,0x3e5} or not sid or sid in {'S-1-0-0','S-1-5-18','S-1-5-19','S-1-5-20'}:
        return None
    return row.host,sid,luid


def unsupported_logons(report,evidence,window_minutes=5):
    cited={identity for node in report.timeline for identity in node.supporting_log_ids}
    actions=[evidence[key] for key in cited if key in evidence
             and (evidence[key].channel or '').lower()=='security'
             and evidence[key].event_id in {'4688','4697','5140','5145'}]
    unsupported=[]
    for identity in sorted(cited):
        row=evidence.get(identity)
        if row is None or (row.channel or '').lower()!='security' or row.event_id!='4624':
            continue
        session=session_identity(row)
        matches=[other.log_id for other in actions if session is not None and session_identity(other)==session
                 and abs((parse_timestamp(other.timestamp)-parse_timestamp(row.timestamp)).total_seconds())<=window_minutes*60]
        if not matches:
            unsupported.append(identity)
    return unsupported


def verify_authentication_evidence(report,evidence):
    unsupported=unsupported_logons(report,evidence)
    if unsupported:
        raise ValueError('认证证据缺少与已提交攻击动作的会话关联（同主机、有效登录ID、账号SID及5分钟窗口）。'
            '不能仅凭账号、IP或时间相近把登录当成攻击。以下ID保留为调查线索，从攻击引用中移除；'
            '必要时将关联假设写入 unverified_hypotheses，保留其他已证实步骤：'+str(unsupported))
