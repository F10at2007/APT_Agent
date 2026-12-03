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


def valid_tactic(value):
    return isinstance(value, str) and TACTIC_RE.fullmatch(value) is not None
