"""Stream contest records in physical index order within each source file."""
from __future__ import annotations

import ipaddress
import json
import re
import xml.etree.ElementTree as ET
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime
from itertools import chain
from pathlib import Path, PurePosixPath

ZEEK = frozenset("conn dns http ssl files x509 ocsp dhcp smtp pe".split())
BASH_TIMESTAMP = re.compile(r"#\d+")
RFC5424 = re.compile(r"^<\d+>\d+ (\S+) (\S+) (\S+) (\S+) \S+ (?:-|\[[^\]]*\](?:\[[^\]]*\])*) (.*)$")
RFC3164 = re.compile(r"^(?:<\d+>)?([A-Za-z]{3}\s+\d+ \d\d:\d\d:\d\d) (\S+) ([\w./-]+)(?:\[(\d+)\])?: (.*)$")
WEB = re.compile(r'^(\S+) \S+ (\S+) \[([^\]]+)\] "(\S+) (.*?) HTTP/[^"]+" (\d+) (\S+)(?: "([^"]*)" "([^"]*)")?')
SSH = re.compile(r"\bAccepted \S+ for (\S+) from (\S+)(?: port (\d+))?", re.I)
PAM = re.compile(r"session opened for user ([^\s(]+)", re.I)
CRON = re.compile(r"^\(([^)]+)\) CMD \((.*)\)$")
XML_ACTIONS = {
    "sysmon": {"1":"create", "2":"timestomp", "3":"flow", "5":"terminate", "6":"driver_load", "7":"module", "8":"inject",
               "10":"access_process", "11":"file_write", "12":"registry", "13":"registry",
               "14":"registry", "15":"file_stream", "17":"pipe", "18":"pipe", "19":"wmi",
               "20":"wmi", "21":"wmi", "22":"dns", "23":"file_delete", "25":"inject", "26":"file_delete"},
    "security": {"4624":"login", "4625":"login_failed", "4688":"create","4689":"terminate",
                 "4697":"service", "4698":"task", "4702":"task", "5140":"share","5145":"share",
                 "1102":"clear_log", "7045":"service", "4648":"explicit_login", "4662":"ad_access",
                 "4672":"priv_login", "4720":"account_change", "4722":"account_change",
                 "4724":"account_change", "4728":"account_change", "4732":"account_change",
                 "4756":"account_change", "4699":"task", "4700":"task", "4701":"task",
                 "4768":"kerberos", "4769":"kerberos", "4771":"kerberos",
                 "4103":"script_block", "4104":"script_block"},
}
ECAR_ACTIONS = {
    ("PROCESS", "CREATE"):"create", ("PROCESS", "START"):"create",
    ("PROCESS", "TERMINATE"):"terminate", ("PROCESS", "END"):"terminate",
    ("MODULE", "LOAD"):"module", ("FILE", "CREATE"):"file_write", ("FILE", "WRITE"):"file_write",
    ("USER_SESSION", "LOGIN"):"login",
    ("USER_SESSION", "LOGOUT"):"logout", ("USER_SESSION", "REMOTE"):"login",
    ("FILE", "MODIFY"):"file_write", ("FILE", "RENAME"):"file_write", ("FILE", "DELETE"):"file_delete",
    ("REGISTRY", "ADD"):"registry", ("REGISTRY", "EDIT"):"registry", ("REGISTRY", "REMOVE"):"registry",
    ("THREAD", "REMOTE_CREATE"):"inject",
}


@dataclass(slots=True)
class LogRecord:
    log_id: str
    filepath: str
    linenumber: int
    source_type: str
    host: str = ""
    canonical_host: str = ""
    ts: float | None = None
    object_type: str = ""
    action: str = ""
    event_id: str = ""
    process_guid: str = ""
    object_id: str = ""
    actor_id: str = ""
    pid: str = ""
    ppid: str = ""
    logon_id: str = ""
    session_id: str = ""
    user: str = ""
    image: str = ""
    parent: str = ""
    command: str = ""
    target: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    src_port: str = ""
    dst_port: str = ""
    protocol: str = ""
    network_uid: str = ""
    network_links: list[str] | None = None
    file_uid: str = ""
    file_links: list[str] | None = None
    detail: str = ""
    raw_msg: str = ""


def first(data, *names):
    for name in names:
        value = data.get(name)
        if value is not None and value != "":
            return value
    return ""


def norm(value):
    return str(value).strip().casefold() if value not in (None, "-") else ""


def number(value):
    try:
        text = str(value).strip()
        result = int(text, 16 if text.lower().startswith("0x") else 10)
        return str(result) if result > 0 else ""
    except (ValueError, TypeError):
        return ""


def address(value):
    value = norm(value)
    if ":" not in value:
        return value
    try:
        parsed = ipaddress.ip_address(value)
        return str(getattr(parsed, "ipv4_mapped", None) or parsed)
    except ValueError:
        return value


def epoch(value):
    try:
        if isinstance(value, (int, float)):
            return float(value)
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return (parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)).timestamp()
    except (ValueError, AttributeError, OverflowError, OSError):
        return None


class HostAliases:
    def __init__(self, directories):
        self.full = defaultdict(set)
        for directory in directories:
            name = norm(directory).rstrip(".")
            if "." in name:
                self.full[name.split(".")[0]].add(name)

    def __call__(self, observed, directory):
        name = norm(observed or directory).rstrip(".")
        if "." in name:
            return name
        matches = self.full.get(name, ())
        if len(matches) == 1:
            return next(iter(matches))
        folder = norm(directory).rstrip(".")
        return folder if folder.startswith(name + ".") else name


def grouped_index(index_path, data_dir):
    root = data_dir.resolve()
    paths = {}
    grouped = defaultdict(dict)
    with index_path.open(encoding="utf-8-sig") as stream:
        index = json.load(stream)
    if not isinstance(index, dict):
        raise ValueError("Index must be an object")
    for record_id, entry in index.items():
        if not record_id.startswith("pr-") or not isinstance(entry, dict):
            raise ValueError("Invalid physical index entry")
        raw = entry["filepath"]
        if raw not in paths:
            rel = PurePosixPath(raw.replace("\\", "/"))
            if rel.parts and rel.parts[0] == "data":
                rel = PurePosixPath(*rel.parts[1:])
            path = (root / Path(str(rel))).resolve()
            if rel.is_absolute() or ".." in rel.parts or root not in path.parents:
                raise ValueError("Index path escapes data directory")
            paths[raw] = path
        line = entry["linenumber"]
        if type(line) is not int or line < 1 or line in grouped[paths[raw]]:
            raise ValueError("Invalid or duplicate record position")
        grouped[paths[raw]][line] = record_id
    return grouped


def source_type(path):
    name = path.name.casefold()
    if name.endswith(".xml"):
        return "sysmon" if "sysmon" in name else "security"
    if name == "ecar.json":
        return "ecar"
    if path.suffix.lower() == ".json":
        return "zeek_" + path.stem.lower()
    if path.suffix.lower() == ".bash_history":
        return "bash"
    if name == "web_access.log":
        return "web"
    return "syslog"


def local_tag(tag):
    return tag.rsplit("}", 1)[-1]


def xml_records(path):
    stack = []
    with path.open("rb") as stream:
        for event, node in ET.iterparse(stream, events=("start", "end")):
            if event == "start":
                stack.append(node)
                continue
            if local_tag(node.tag) == "Event":
                system = node.find("{*}System")
                data = {
                    item.get("Name", ""): item.text or ""
                    for item in node.findall("{*}EventData/{*}Data")
                }
                if system is not None:
                    for item in system:
                        tag = local_tag(item.tag)
                        data["System." + tag] = (
                            item.get("SystemTime") or item.get("Name") or item.text or ""
                        )
                yield data
                if len(stack) > 1:
                    stack[-2].remove(node)
                node.clear()
            stack.pop()


def bash_records(stream):
    timestamp = None
    lines = []
    for raw in stream:
        line = raw.rstrip("\r\n")
        if BASH_TIMESTAMP.fullmatch(line):
            if timestamp is not None:
                yield timestamp, "\n".join(lines)
                lines = []
            timestamp = int(line[1:])
        else:
            lines.append(line)
    if timestamp is None:
        for line in lines:
            if line.strip():
                yield None, line
    else:
        yield timestamp, "\n".join(lines)


def file_records(path, source):
    if source in {"sysmon", "security"}:
        yield from xml_records(path)
        return
    with path.open(encoding="utf-8-sig", errors="replace") as stream:
        if source == "bash":
            yield from bash_records(stream)
        else:
            yield from stream


def ecar(row, data):
    prop = data.get("properties") or {}
    row.host = str(data.get("hostname") or row.host)
    row.ts = float(data["timestamp_ms"]) / 1000 if data.get("timestamp_ms") is not None else None
    row.object_type = str(data.get("object", "")).upper()
    action = str(data.get("action", "")).upper()
    row.action = ECAR_ACTIONS.get((row.object_type, action), action.lower())
    if row.object_type in {"FLOW", "TASK", "SERVICE"}:
        row.action = row.object_type.lower()
    row.object_id = norm(data.get("objectID"))
    row.actor_id = norm(data.get("actorID"))
    row.process_guid = norm(first(prop, "process_guid", "processGuid"))
    row.pid = number(data.get("pid"))
    row.ppid = number(data.get("ppid"))
    row.user = str(first(data, "principal") or first(prop, "user", "username", "account"))
    row.logon_id = number(first(prop, "logon_id", "logonId"))
    row.session_id = norm(first(prop, "session_id", "sessionId"))
    row.image = str(first(prop, "image_path", "process_path", "image"))
    row.parent = str(first(prop, "parent_image_path"))
    row.command = str(first(prop, "command_line", "command"))
    row.target = str(first(prop, "file_path", "module_path", "registry_path", "target_path",
                           "target", "target_image", "query", "query_name", "dns_query"))
    row.src_ip = address(first(prop, "src_ip", "source_ip", "remote_ip", "source_address"))
    row.dst_ip = address(first(prop, "dst_ip", "destination_ip", "destination_address"))
    row.src_port = number(first(prop, "src_port", "source_port"))
    row.dst_port = number(first(prop, "dst_port", "destination_port"))
    row.protocol = norm(first(prop, "protocol", "proto", "transport"))
    row.network_uid = str(first(prop, "uid", "network_uid"))
    row.detail = str(first(prop, "details", "access_mask", "granted_access", "logon_type"))


def windows(row, data):
    row.host = str(first(data, "System.Computer") or row.host)
    row.ts = epoch(first(data, "System.TimeCreated"))
    row.event_id = str(first(data, "System.EventID"))
    row.action = XML_ACTIONS[row.source_type].get(row.event_id, "")
    if row.event_id == "104" and first(data, "System.Channel") == "System" and (
            first(data, "System.Provider") == "Microsoft-Windows-Eventlog"):
        row.action = "clear_log"
    row.object_type = "WINDOWS_EVENT"
    row.process_guid = norm(first(data, "ProcessGuid", "ProcessGUID", "SourceProcessGuid"))
    row.actor_id = norm(first(data, "ParentProcessGuid", "ParentProcessGUID"))
    row.pid = number(first(data, "NewProcessId", "ProcessId", "ProcessID", "SourceProcessId"))
    row.ppid = number(first(data, "ParentProcessId", "CreatorProcessId", "ProcessId")
                      if row.event_id == "4688" else first(data, "ParentProcessId"))
    row.logon_id = number(first(data, "TargetLogonId", "LogonId", "SubjectLogonId"))
    row.session_id = norm(first(data, "SessionId", "TerminalSessionId"))
    row.user = str(first(data, "TargetUserName", "User", "SubjectUserName"))
    row.image = str(first(data, "Image", "NewProcessName", "ProcessName", "Application", "SourceImage"))
    row.parent = str(first(data, "ParentImage", "ParentProcessName"))
    row.command = str(first(data, "CommandLine", "ProcessCommandLine", "ScriptBlockText", "ServiceFileName", "ImagePath", "TaskContent"))
    row.target = str(first(data, "TargetFilename", "ImageLoaded", "TargetObject", "TargetImage",
                           "PipeName", "RelativeTargetName", "ShareName", "QueryName", "Destination", "Consumer",
                           "ServiceName", "MemberName", "TargetSid"))
    row.src_ip = address(first(data, "SourceIp", "SourceAddress", "IpAddress", "ClientAddress"))
    row.dst_ip = address(first(data, "DestinationIp", "DestAddress", "DestinationAddress"))
    row.src_port = number(first(data, "SourcePort", "IpPort", "ClientPort"))
    row.dst_port = number(first(data, "DestinationPort", "DestPort"))
    row.protocol = norm(first(data, "Protocol"))
    row.detail = " ".join(f"{key}={data[key]}" for key in (
        "GrantedAccess", "Details", "LogonType", "ServiceName", "TaskName", "Hashes", "Hash",
        "TicketEncryptionType", "MemberName", "TargetSid", "Properties", "LogonProcessName"
    ) if data.get(key))


def zeek(row, data):
    row.ts = epoch(data.get("ts"))
    row.action = row.source_type.removeprefix("zeek_")
    row.src_ip = address(first(data, "id.orig_h", "client_addr"))
    row.dst_ip = address(first(data, "id.resp_h", "server_addr"))
    row.src_port = number(first(data, "id.orig_p"))
    row.dst_port = number(first(data, "id.resp_p"))
    row.protocol = norm(first(data, "proto"))
    if not row.protocol and row.action in {"http", "ssl", "smtp"}:
        row.protocol = "tcp"
    row.network_uid = str(first(data, "uid"))
    row.network_links = [str(uid) for uid in (data.get("conn_uids") or [])]
    row.file_uid = str(first(data, "fuid", "id"))
    row.file_links = [str(uid) for key in ("cert_chain_fuids", "orig_fuids", "resp_fuids", "fuids")
                      for uid in (data.get(key) or [])]
    if row.action == "http" and first(data, "host"):
        row.host = str(first(data, "host")).split(":", 1)[0]
    row.target = str(first(data, "uri", "query", "server_name", "filename",
                           "certificate.subject", "subject", "host"))
    row.detail = str(first(data, "method", "conn_state", "service", "source", "certificate.issuer"))
    extras = ("orig_bytes", "resp_bytes", "status_code", "user_agent", "resp_mime_types", "answers", "rcode_name")
    row.detail = " ".join([row.detail, *(f"{key}={data[key]}" for key in extras if data.get(key) is not None)]).strip()


def syslog(row, text, year_hint):
    match = RFC5424.match(text)
    if match:
        stamp, host, program, pid, message = match.groups()
        row.ts = epoch(stamp)
    else:
        match = RFC3164.match(text)
        if not match:
            row.detail = text
            return
        stamp, host, program, pid, message = match.groups()
        center = datetime.fromtimestamp(year_hint, UTC)
        alternatives = []
        for year in (center.year - 1, center.year, center.year + 1):
            try:
                alternatives.append(datetime.strptime(f"{year} {stamp}", "%Y %b %d %H:%M:%S")
                                    .replace(tzinfo=UTC).timestamp())
            except ValueError:
                continue
        row.ts = min(alternatives, key=lambda stamp: abs(stamp - year_hint), default=None)
    row.host = row.host if host == "-" else host
    row.image, row.pid, row.detail = program, number(pid), message
    ssh = SSH.search(message)
    pam = PAM.search(message)
    cron = CRON.match(message)
    session = re.match(r"New session (\S+) of user (\S+)", message) if program.lower() == "systemd-logind" else None
    if session:
        row.action, row.session_id, row.user = "session_open", session[1], session[2].rstrip(".")
    elif ssh:
        row.action, row.user, row.src_ip, row.src_port = "login", *ssh.groups()
        row.src_ip = address(row.src_ip)
        row.src_port = number(row.src_port)
    elif program.lower().startswith("sshd") and re.search(r"Failed password|Invalid user", message, re.I):
        row.action = "login_failed"
        failed = re.search(r"(?:for (?:invalid user )?|Invalid user )(\S+).*?from (\S+)", message, re.I)
        if failed:
            row.user, row.src_ip = failed[1], address(failed[2])
    elif pam:
        row.user = pam[1]
        row.action = "login" if program.lower() in {"sshd", "login"} else "session_open"
        remote = re.search(r"\brhost=(\S+)", message)
        if remote:
            row.src_ip = address(remote[1])
    elif cron:
        row.action, row.user, row.command = "scheduled_command", *cron.groups()
    elif program.lower() == "sudo" and "COMMAND=" in message:
        row.action = "privileged_command"
        row.user = message.split(":", 1)[0].strip()
        target_user = re.search(r"(?:^|;)\s*USER=([^;]+)", message)
        if target_user:
            row.detail += " target_user=" + target_user[1].strip()
        row.command = message.split("COMMAND=", 1)[1]
    elif program.lower() in {"useradd", "usermod", "passwd"}:
        row.action = "account_change"


def normalize_protocol(value):
    return {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6"}.get(value, value)


def parse(log_id, path, line, source, body, aliases, year_hint):
    folder = path.parts[0] if len(path.parts) > 1 else ""
    row = LogRecord(log_id, path.as_posix(), line, source, folder)
    if source == "bash":
        row.ts, row.command = body
        row.action, row.user = "command", path.stem
    elif source == "syslog":
        syslog(row, body.rstrip(), year_hint)
    elif source == "web":
        match = WEB.match(body)
        if match:
            ip, user, stamp, method, row.target, status, size, referer, agent = match.groups()
            row.src_ip, row.user, row.action = address(ip), user, "http"
            try:
                row.ts = datetime.strptime(stamp, "%d/%b/%Y:%H:%M:%S %z").timestamp()
            except ValueError:
                pass
            row.detail = " ".join(value for value in (method, status, size, referer, agent) if value)
        else:
            row.detail = body.rstrip()
    else:
        data = (json.loads(body) if body.strip() else {}) if isinstance(body, str) else body or {}
        if not isinstance(data, dict):
            data = {}
        if source == "ecar":
            ecar(row, data)
        elif source in XML_ACTIONS:
            windows(row, data)
        else:
            zeek(row, data)
        compact_data = data if source.startswith("zeek_") else {
            key: data[key] for key in ("System.Provider", "System.Channel", "Hashes", "Signed", "SignatureStatus",
                                        "LocalAddress", "LocalIp", "Initiated", "LogonGuid", "TargetUserSid", "IntegrityLevel", "properties") if key in data
        }
        rendered = json.dumps(compact_data, ensure_ascii=False, separators=(",", ":"))
        if len(rendered) > 2048:
            rendered = json.dumps({"preview": rendered[:1500]}, ensure_ascii=False, separators=(",", ":"))
        row.raw_msg = rendered
    row.canonical_host = aliases(row.host, folder)
    row.protocol = normalize_protocol(row.protocol)
    row.command = row.command[:4096]
    row.detail = row.detail[:1024]
    return row


def indexed_records(grouped, data_dir, deadline_check=lambda: None):
    root = data_dir.resolve()
    aliases = HostAliases(path.relative_to(root).parts[0] for path in grouped)
    # Windows and Zeek timestamps supply a collection year for yearless RFC3164.
    hint = None
    for path in grouped:
        if path.name.casefold() == "ecar.json":
            with path.open(encoding="utf-8-sig") as stream:
                try:
                    hint = float(json.loads(stream.readline())["timestamp_ms"]) / 1000
                except (ValueError, KeyError, TypeError):
                    continue
            break
    for path, positions in grouped.items():
        relative = path.relative_to(root)
        source = source_type(path)
        remaining = len(positions)
        for line, body in enumerate(file_records(path, source), 1):
            if line % 1024 == 1:
                deadline_check()
            if line in positions:
                yield parse(positions[line], relative, line, source, body, aliases,
                            hint if hint is not None else path.stat().st_mtime)
                remaining -= 1
                if not remaining:
                    break
        if remaining:
            raise ValueError(f"{relative}: {remaining} indexed records are missing")

