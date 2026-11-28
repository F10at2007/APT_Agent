"""Repair verified metadata conflicts and abstain from unsupported event purpose.

The event-8 rule preserves an already reported injection mechanism while
withdrawing an incompatible purpose. It never makes a maliciousness decision.
"""
from .attack_taxonomy import TacticId,validate_technique_tactic

# Checked against MITRE primary technique pages on 2026-11-28. Deliberately do
# not infer a sub-technique's tactic from a possibly multi-tactic parent.
VERIFIED_TACTICS={
    'T1569.002':('TA0002','https://attack.mitre.org/techniques/T1569/002/'),
    'T1003.001':('TA0006','https://attack.mitre.org/techniques/T1003/001/'),
}


def repair_tactics(report,evidence=None):
    nodes=[]
    changes=[]
    for node in report.timeline:
        rows=[evidence[key] for key in node.supporting_log_ids if key in evidence] if evidence else []
        if (node.mitre_technique=='T1055' and node.tactic_id is not None
            and not validate_technique_tactic(node.mitre_technique,node.tactic_id) and rows
            and len(rows)==len(node.supporting_log_ids)
            and all(row.event_id=='8' and (row.channel or '').lower()=='microsoft-windows-sysmon/operational' for row in rows)):
            targets=', '.join(sorted({row.target_image for row in rows if row.target_image})) or '目标进程'
            changes.append(dict(step_index=node.step_index,technique='T1055',before=node.tactic_id.value,
                after=None,reason='Remote-thread creation supports injection, not a credential-reading purpose',
                source='https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon'))
            node=node.model_copy(update={'tactic_id':None,'stage':'进程注入（远程线程）',
                'description':f'Sysmon 事件8记录了向 {targets} 创建远程线程。单独此事件不能确认凭据读取或具体战术目的。'})
        mapping=VERIFIED_TACTICS.get(node.mitre_technique)
        if mapping and node.tactic_id is not None and node.tactic_id!=mapping[0]:
            changes.append(dict(step_index=node.step_index,technique=node.mitre_technique,
                before=node.tactic_id.value,after=mapping[0],source=mapping[1]))
            node=node.model_copy(update={'tactic_id':TacticId(mapping[0])})
        nodes.append(node)
    return report.model_copy(update={'timeline':nodes}),changes
