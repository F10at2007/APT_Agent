"""Enterprise and ICS ATT&CK tactic names for interpreting observed evidence."""
import re

TACTIC_RE = re.compile(r"TA[0-9]{4}")
TACTIC_NAMES = {
    "TA0043": "Reconnaissance", "TA0042": "Resource Development",
    "TA0001": "Initial Access", "TA0002": "Execution", "TA0003": "Persistence",
    "TA0004": "Privilege Escalation", "TA0005": "Defense Evasion",
    "TA0006": "Credential Access", "TA0007": "Discovery", "TA0008": "Lateral Movement",
    "TA0009": "Collection", "TA0011": "Command and Control", "TA0010": "Exfiltration",
    "TA0040": "Impact", "TA0112": "Defense Impairment",
}
ICS_TACTIC_NAMES = {
    "TA0100": "Collection", "TA0101": "Command and Control", "TA0102": "Discovery",
    "TA0103": "Evasion", "TA0104": "Execution", "TA0105": "Impact",
    "TA0106": "Impair Process Control", "TA0107": "Inhibit Response Function",
    "TA0108": "Initial Access", "TA0109": "Lateral Movement", "TA0110": "Persistence",
    "TA0111": "Privilege Escalation",
}
TACTIC_DEFINITIONS = {
    "TA0001": "gain entry to the target",
    "TA0002": "execute attacker-controlled code",
    "TA0003": "maintain access across restarts or interruptions",
    "TA0004": "obtain higher permissions",
    "TA0005": "conceal activity or bypass detection",
    "TA0006": "obtain passwords, keys, tokens, or equivalent credentials",
    "TA0007": "learn about the compromised environment",
    "TA0008": "move to another account, system, or remote resource",
    "TA0009": "gather targeted data",
    "TA0010": "transfer stolen data out of the target",
    "TA0011": "communicate with or control compromised systems",
    "TA0040": "disrupt, destroy, or manipulate operations or data",
    "TA0042": "prepare infrastructure, accounts, or capabilities for an operation",
    "TA0043": "gather information to plan future operations",
    "TA0112": "disable or degrade security controls or monitoring",
    "TA0100": "gather information relevant to industrial operations",
    "TA0101": "communicate with compromised industrial systems",
    "TA0102": "learn about industrial devices, networks, or processes",
    "TA0103": "avoid detection in an industrial environment",
    "TA0104": "run attacker-controlled code on industrial systems",
    "TA0105": "disrupt industrial operations or cause adverse physical effects",
    "TA0106": "manipulate, disable, or damage industrial process control",
    "TA0107": "prevent safety, protection, or response functions from operating",
    "TA0108": "gain entry to an industrial control environment",
    "TA0109": "move between systems in an industrial environment",
    "TA0110": "maintain access within an industrial environment",
    "TA0111": "gain higher privileges on industrial systems",
}


def valid_tactic(value):
    return isinstance(value, str) and TACTIC_RE.fullmatch(value) is not None
