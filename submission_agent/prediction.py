"""Map validated evidence nodes to the two official scoring inputs."""
from dataclasses import dataclass, replace
import re

from .attack_taxonomy import valid_tactic
from .corroboration import NETWORK_ACTIONS, expand, unique_termination
from .detection import (COMMAND_ACTIONS, DOWNLOAD, INTERPRETER, PERSISTENCE, RISKY_PARENT,
                        TUNNEL, UNUSUAL_PATH, basename, external, path)


@dataclass(slots=True)
class EvidenceNode:
    supporting_log_ids: list[str]
    tactic_ids: list[str]
    confidence: str
    direct_ids: tuple[str, ...] | None = None


CONFIDENCE = {"high": 3, "medium": 2, "low": 1}
DIRECT = {"terminate": 0, "x509": 0, "ocsp": 0, "module": 1, "flow": 2, "conn": 2}
C2_ACTIONS = NETWORK_ACTIONS - {"pe"}
NETWORK_COMMAND = re.compile(
    r"https?://|/dev/tcp/|\bdownload(?:string|file)\s*\("
    r"|(?<![\w.-])(?:curl|wget|invoke-webrequest|bitsadmin|certutil|nc|ncat|ssh|scp)(?:\.exe)?"
    r"(?=[\s\"']|$)", re.I,
)
SCRIPT_ARGUMENT = re.compile(r"\.(?:ps1|vbs|js|hta|bat|cmd|sh|bash|py|pl)(?=[\s\"']|$)", re.I)
REMOTE_LOGON = re.compile(r"(?:^|\bLogonType=)(?:3|8|10)\b", re.I)
WEB_WORKER = re.compile(r"(?:w3wp|httpd|apache2|nginx|tomcat|php-fpm)(?:\.exe)?$", re.I)
RESOURCE_FILE = re.compile(
    r"\.(?:dll|pri|mui|resx?|resources|dat|csv|json|xml|ini|txt)(?=[\s\"',;]|$)", re.I,
)
PERSISTENCE_LOCATION = re.compile(
    r"(?:^|[/\\])(?:startup|autostart|systemd|cron(?:\.[a-z]+)?|services|tasks|"
    r"run(?:once)?|init\.d|launchagents|launchdaemons|\.ssh)(?=[/\\\s\"']|$)"
    r"|\b(?:authorized_keys|crontab|rc\.local|passwd|shadow|sudoers)\b"
    r"|\b(?:scheduled[- ]?task|startup[- ]?item|ssh[- ]?key|(?:user|service)[- ]?account|control[- ]?plane)\b",
    re.I,
)


def resource_only(records):
    operations = {"file_write", "file_copy", "copy", "create", "command", "privileged_command", "terminate"}
    return bool(records) and all(
        row.action in operations
        and not any(PERSISTENCE_LOCATION.search(value) or PERSISTENCE.search(path(value))
                    for value in (row.target, row.command, row.detail))
        and (row.action == "terminate" or RESOURCE_FILE.search(row.target)
             or len(RESOURCE_FILE.findall(row.command)) >= 2)
        for row in records
    ) and any(row.action != "terminate" for row in records)


def initial_access_record(row):
    if row.action == "http":
        return True
    if row.action in {"login", "explicit_login", "session_open"} and row.src_ip:
        return row.src_ip not in {"127.0.0.1", "::1", "0.0.0.0", "::", "-"} and (
            row.action == "explicit_login" or row.source_type in {"ecar", "syslog"}
            or external(row.src_ip) or bool(REMOTE_LOGON.search(row.detail))
        )
    if row.action == "create":
        parent = basename(row.parent)
        if RISKY_PARENT.fullmatch(parent) and (
                INTERPRETER.fullmatch(basename(row.image)) or WEB_WORKER.fullmatch(parent)):
            return bool(row.image)
        if UNUSUAL_PATH.search(path(row.image)) and "/downloads/" in path(row.image):
            return True
    return (row.action in COMMAND_ACTIONS and bool(DOWNLOAD.search(row.command))
            and bool(UNUSUAL_PATH.search(path(row.command))))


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
    records = tuple(records)
    tactics = {tactic for tactic in node.tactic_ids if valid_tactic(tactic)}
    if "TA0003" in tactics:
        starts = [row for row in records if row.action == "create"]
        plain_start = starts and all(row.image and path(row.command) == path(row.image) for row in starts)
        if resource_only(records) or (plain_start and all(row.action in {"create", "terminate"} for row in records)):
            tactics.discard("TA0003")
    confirmed_c2 = any(row.log_id in c2_signal_ids for row in records)
    if "TA0011" in tactics and not confirmed_c2 and not any(
            row.action in C2_ACTIONS or NETWORK_COMMAND.search(row.command) or TUNNEL.search(row.command)
            for row in records):
        tactics.discard("TA0011")
    if "TA0001" in tactics and not any(initial_access_record(row) for row in records):
        tactics.discard("TA0001")
    if confirmed_c2 and "TA0002" in tactics and not any(
            row.action in {"command", "scheduled_command", "privileged_command", "script_block"}
            or (row.action == "create" and (INTERPRETER.fullmatch(basename(row.image))
                or SCRIPT_ARGUMENT.search(row.command) or NETWORK_COMMAND.search(row.command)
                or UNUSUAL_PATH.search(path(row.image))))
            for row in records):
        tactics.discard("TA0002")
    return tactics


def build_prediction(engine, nodes, signal_scores, index_ids, check_deadline=lambda: None,
                     *, c2_signal_ids=frozenset(), preceding_login_ids=frozenset(), confirmed_tactics=None,
                     closed=False):
    ids = {}
    ranked = {}
    eligible = set()
    confirmed_tactics = confirmed_tactics or {}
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
            for row in [anchor, *([] if closed else mirrors(anchor))]:
                if row.log_id in index_ids:
                    records[row.log_id] = row
        for start in [] if closed else list(records.values()):
            if start.action != "create":
                continue
            check_deadline()
            if start.log_id not in termination_cache:
                termination_cache[start.log_id] = unique_termination(engine, start)
            if stop := termination_cache[start.log_id]:
                for row in [stop, *mirrors(stop)]:
                    if row.log_id in index_ids:
                        records[row.log_id] = row
        confirmations = {row.log_id: set(confirmed_tactics.get(row.log_id, ())) for row in records.values()}
        for log_id in confirmations.keys() & c2_signal_ids:
            confirmations[log_id].add("TA0011")
        known = set().union(*confirmations.values())
        tactics = supported_tactics(replace(node, tactic_ids=[*node.tactic_ids, *sorted(known)]),
                                    records.values(), c2_signal_ids)
        direct = node.direct_ids if node.direct_ids is not None else node.supporting_log_ids
        direct_ids = {log_id: position for position, log_id in enumerate(direct)}
        signature = frozenset(direct) or frozenset(records)
        for row in records.values():
            ids[row.log_id] = None
            confirmed = confirmations[row.log_id] & tactics
            eligible.update(confirmed)
            for tactic in tactics:
                if node.tactic_ids and tactic == node.tactic_ids[0]:
                    eligible.add(tactic)
                candidates = ranked.setdefault(tactic, {}).setdefault(signature, {})
                rank = (
                    tactic in confirmed,
                    CONFIDENCE[node.confidence],
                    tactic == "TA0001" and initial_access_record(row),
                    row.action != "terminate", row.log_id in direct_ids, DIRECT.get(row.action, 3),
                    signal_scores.get(row.log_id, 0), -direct_ids.get(row.log_id, 0),
                )
                candidates[row.log_id] = max(rank, candidates.get(row.log_id, rank))
    tactic_ids = {}
    for tactic, votes in sorted(ranked.items()):
        if tactic not in eligible and len(votes) < 2:
            continue
        ordered = sorted(votes.values(), key=lambda candidates: max(candidates.values()), reverse=True)
        chosen = {}
        for candidates in ordered:
            remaining = candidates.keys() - chosen.keys()
            if remaining:
                chosen[max(remaining, key=lambda item: (candidates[item], item))] = None
            if len(chosen) == 3:
                break
        if len(chosen) < 3:
            ranked_ids = sorted(((rank, item) for candidates in ordered for item, rank in candidates.items()),
                                reverse=True)
            for _, item in ranked_ids:
                chosen[item] = None
                if len(chosen) == 3:
                    break
        tactic_ids[tactic] = list(chosen)
    prediction = {
        "ta_physical_ids": tactic_ids,
        "physical_id_set": list(ids),
    }
    validate_prediction(prediction, index_ids)
    return prediction
