"""The competition's 14-tactic Enterprise ATT&CK classification."""

from enum import Enum


class TacticId(str, Enum):
    RECONNAISSANCE = "TA0043"
    RESOURCE_DEVELOPMENT = "TA0042"
    INITIAL_ACCESS = "TA0001"
    EXECUTION = "TA0002"
    PERSISTENCE = "TA0003"
    PRIVILEGE_ESCALATION = "TA0004"
    DEFENSE_EVASION = "TA0005"
    CREDENTIAL_ACCESS = "TA0006"
    DISCOVERY = "TA0007"
    LATERAL_MOVEMENT = "TA0008"
    COLLECTION = "TA0009"
    COMMAND_AND_CONTROL = "TA0011"
    EXFILTRATION = "TA0010"
    IMPACT = "TA0040"


TACTIC_NAMES = {
    tactic: (chinese, english)
    for tactic, chinese, english in (
        (TacticId.RECONNAISSANCE, "侦察", "Reconnaissance"),
        (TacticId.RESOURCE_DEVELOPMENT, "资源开发", "Resource Development"),
        (TacticId.INITIAL_ACCESS, "初始访问", "Initial Access"),
        (TacticId.EXECUTION, "执行", "Execution"),
        (TacticId.PERSISTENCE, "持久化", "Persistence"),
        (TacticId.PRIVILEGE_ESCALATION, "权限提升", "Privilege Escalation"),
        (TacticId.DEFENSE_EVASION, "防御规避", "Defense Evasion"),
        (TacticId.CREDENTIAL_ACCESS, "凭据访问", "Credential Access"),
        (TacticId.DISCOVERY, "发现", "Discovery"),
        (TacticId.LATERAL_MOVEMENT, "横向移动", "Lateral Movement"),
        (TacticId.COLLECTION, "收集", "Collection"),
        (TacticId.COMMAND_AND_CONTROL, "命令与控制", "Command and Control"),
        (TacticId.EXFILTRATION, "数据渗出", "Exfiltration"),
        (TacticId.IMPACT, "影响", "Impact"),
    )
}

TECHNIQUE_TACTICS = {
    "T1059": {"TA0002"}, "T1548": {"TA0004", "TA0005"},
    "T1003": {"TA0006"}, "T1007": {"TA0007"}, "T1016": {"TA0007"},
    "T1033": {"TA0007"}, "T1082": {"TA0007"}, "T1087": {"TA0007"},
    "T1018": {"TA0007"}, "T1046": {"TA0007"}, "T1057": {"TA0007"},
    "T1021": {"TA0008"}, "T1569": {"TA0002"}, "T1543": {"TA0003", "TA0004"},
    "T1027": {"TA0005"}, "T1070": {"TA0005"}, "T1218": {"TA0005"},
    "T1071": {"TA0011"}, "T1105": {"TA0011"}, "T1573": {"TA0011"},
    "T1560": {"TA0009"}, "T1041": {"TA0010"}, "T1048": {"TA0010"},
    "T1204": {"TA0002"}, "T1110": {"TA0006"}, "T1053": {"TA0002", "TA0003", "TA0004"},
    "T1047": {"TA0002"}, "T1078": {"TA0001", "TA0003", "TA0004", "TA0005"},
    "T1055": {"TA0004", "TA0005"}, "T1566": {"TA0001"}, "T1486": {"TA0040"},
}


def validate_technique_tactic(technique: str | None, tactic_id: TacticId | str) -> bool:
    """Accept valid tactics and reject conflicts covered by the static mapping."""
    if tactic_id not in TACTIC_NAMES:
        return False
    if technique is None:
        return True
    tactics = TECHNIQUE_TACTICS.get(technique, TECHNIQUE_TACTICS.get(technique.partition(".")[0]))
    return tactics is None or tactic_id in tactics
