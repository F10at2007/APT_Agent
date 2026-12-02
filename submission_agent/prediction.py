"""Map validated evidence nodes to the two official scoring inputs."""
from dataclasses import dataclass
import re

from .attack_taxonomy import valid_tactic
from .corroboration import NETWORK_ACTIONS, expand, unique_termination
from .detection import INTERPRETER, RISKY_PARENT, basename, external
from .evidence import interactive_support


@dataclass(slots=True)
class EvidenceNode:
    supporting_log_ids: list[str]
    tactic_ids: list[str]
    confidence: str


CONFIDENCE = {"high": 3, "medium": 2, "low": 1}
DIRECT = {"terminate": 0, "x509": 0, "ocsp": 0, "module": 1, "flow": 2, "conn": 2}
C2_ACTIONS = NETWORK_ACTIONS - {"pe"}
NETWORK_COMMAND = re.compile(
    r"https?://|/dev/tcp/|\bdownload(?:string|file)\s*\("
    r"|(?<![\w.-])(?:curl|wget|invoke-webrequest|bitsadmin|certutil|nc|ncat|ssh|scp)(?:\.exe)?"
    r"(?=[\s\"']|$)", re.I,
)
SCRIPT_ARGUMENT = re.compile(r"\.(?:ps1|vbs|js|hta|bat|cmd|sh|bash|py|pl)(?=[\s\"']|$)", re.I)


def empty_prediction():
    return {"ta_physical_ids": {}, "physical_id_set": []}


def validate_prediction(prediction, index_ids):
    if not isinstance(prediction, dict) or set(prediction) != {"ta_physical_ids", "physical_id_set"}:
        raise ValueError("Invalid prediction keys")
    tactics, ids = prediction["ta_physical_ids"], prediction["physical_id_set"]
    if not isinstance(ids, list) or not isinstance(tactics, dict):
        raise ValueError("Invalid prediction types")
    if any(not isinstance(item, str) or not item or item not in index_ids for item in ids):
        raise ValueError("Unknown physical evidence ID")
    allowed = set(ids)
    if len(allowed) != len(ids):
        raise ValueError("Duplicate physical evidence")
    for tactic, evidence in tactics.items():
        if not valid_tactic(tactic) or not isinstance(evidence, list) or not 1 <= len(evidence) <= 3:
            raise ValueError("Invalid tactic evidence")
        if any(not isinstance(item, str) or item not in allowed for item in evidence):
            raise ValueError("Tactic evidence absent from physical evidence")
        if len(set(evidence)) != len(evidence):
            raise ValueError("Duplicate tactic evidence")


def supported_tactics(node, records, c2_signal_ids):
    tactics = {tactic for tactic in node.tactic_ids if valid_tactic(tactic)}
    confirmed_c2 = any(row.log_id in c2_signal_ids for row in records)
    if "TA0011" in tactics and not confirmed_c2 and not any(
            row.action in C2_ACTIONS or NETWORK_COMMAND.search(row.command) for row in records):
        tactics.discard("TA0011")
    if "TA0001" in tactics and not any(
            row.action == "http" or (row.action == "login" and external(row.src_ip))
            or (row.action == "create" and RISKY_PARENT.fullmatch(basename(row.parent))
                and INTERPRETER.fullmatch(basename(row.image))) for row in records):
        tactics.discard("TA0001")
    if confirmed_c2 and "TA0002" in tactics and not any(
            row.action in {"command", "privileged_command"}
            or (row.action == "create" and (INTERPRETER.fullmatch(basename(row.image))
                or SCRIPT_ARGUMENT.search(row.command) or NETWORK_COMMAND.search(row.command)))
            for row in records):
        tactics.discard("TA0002")
    return tactics


def build_prediction(engine, nodes, signal_scores, index_ids, check_deadline=lambda: None,
                     *, c2_signal_ids=frozenset(), preceding_login_ids=frozenset()):
    ids = {}
    ranked = {}
    references = {item for node in nodes for item in node.supporting_log_ids if item in index_ids}
    rows = {row.log_id: row for row in engine.by_ids(references)}
    mirrors_cache = {}
    termination_cache = {}

    def mirrors(row):
        if row.log_id not in mirrors_cache:
            # The strong login rule already resolved eligible records independently per source.
            mirrors_cache[row.log_id] = [] if row.log_id in preceding_login_ids else expand(engine, row)
        return mirrors_cache[row.log_id]

    for node in nodes:
        records = {}
        for log_id in node.supporting_log_ids:
            check_deadline()
            anchor = rows.get(log_id)
            if anchor is None:
                continue
            for row in [anchor, *mirrors(anchor)]:
                if row.log_id in index_ids:
                    records[row.log_id] = row
        for start in list(records.values()):
            if start.action != "create":
                continue
            check_deadline()
            if start.log_id not in termination_cache:
                termination_cache[start.log_id] = unique_termination(engine, start)
            if stop := termination_cache[start.log_id]:
                for row in [stop, *mirrors(stop)]:
                    if row.log_id in index_ids:
                        records[row.log_id] = row
        tactics = supported_tactics(node, records.values(), c2_signal_ids)
        direct_ids = set(node.supporting_log_ids)
        for row in records.values():
            ids[row.log_id] = None
            for tactic in tactics:
                candidates = ranked.setdefault(tactic, {})
                rank = (
                    CONFIDENCE[node.confidence], DIRECT.get(row.action, 3),
                    signal_scores.get(row.log_id, 0), row.log_id in direct_ids,
                )
                candidates[row.log_id] = max(rank, candidates.get(row.log_id, rank))
        # Only a model-confirmed interactive action (not a C2 daemon by itself)
        # can open its exact login/ancestry as execution evidence.
        if node.confidence == 'high' and not any(log_id in c2_signal_ids for log_id in direct_ids):
            for support in interactive_support(engine, records.values()):
                for row in [support, *mirrors(support)]:
                    if row.log_id not in index_ids:
                        continue
                    ids[row.log_id] = None
                    rank = (CONFIDENCE[node.confidence], DIRECT.get(row.action, 3),
                            signal_scores.get(row.log_id, 0), True)
                    candidates = ranked.setdefault('TA0002', {})
                    candidates[row.log_id] = max(rank, candidates.get(row.log_id, rank))
    prediction = {
        "ta_physical_ids": {
            tactic: sorted(candidates, key=lambda item: (candidates[item], item), reverse=True)[:3]
            for tactic, candidates in sorted(ranked.items())
        },
        "physical_id_set": list(ids),
    }
    validate_prediction(prediction, index_ids)
    return prediction
