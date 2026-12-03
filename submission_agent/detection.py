"""Behavioral signals over defensive telemetry and host-local frequency baselines."""
from collections import Counter, defaultdict
from dataclasses import dataclass
import ipaddress
import json
import math
import re
from urllib.parse import unquote

from .log_engine import SELECT

DETECTION_COLUMNS = SELECT.removesuffix(', "raw_msg"') + ", '' AS raw_msg"
from .records import LogRecord

EXECUTION = re.compile(r"encodedcommand|frombase64string|downloadstring|invoke-expression|\biex\s*\(|"
                       r"\b(?:curl|wget)\b[^\n]{0,500}\|\s*(?:\S*/)?(?:ba)?sh\b|"
                       r"\b(?:mshta|regsvr32)(?:\.exe)?\b.*https?://|"
                       r"\bpowershell(?:\.exe)?\b.*\s-enc\s|"
                       r"\brundll32(?:\.exe)?\b.*(?:javascript:|comsvcs\.dll)|"
                       r"(?:/dev/tcp/|\b(?:nc|ncat)\s.*\s-e\s)", re.I)
DOWNLOAD = re.compile(r"invoke-webrequest|downloadfile|start-bitstransfer|"
                      r"\b(?:curl|wget|certutil|bitsadmin)(?:\.exe)?\b.*https?://", re.I)
CREDENTIAL = re.compile(r"lsass(?:\.exe)?[\s,].*(?:dump|\.dmp)|"
                        r"\b(?:ntdsutil|dcsync)\b|"
                        r"\breg(?:\.exe)?\s+save\s+\S*(?:sam|security|system)\b|"
                        r"(?:/etc/shadow|\\ntds\.dit\b|/\.ssh/id_(?:rsa|ed25519)\b)", re.I)
PERSISTENCE = re.compile(r"/\.ssh/authorized_keys|/etc/(?:cron\b|cron\.|systemd/system/|"
                         r"sudoers|passwd)|/var/spool/cron/|/currentversion/run(?:once)?(?:/|\b)|"
                         r"\bschtasks(?:\.exe)?\s+.*?/create|\b(?:sc|sc\.exe)\s+.*?\bcreate\b|"
                         r"\b(?:useradd|adduser)\s|\bsystemctl\s+enable\b", re.I)
EVASION = re.compile(r"\bwevtutil(?:\.exe)?\s+cl\b|"
                     r"set-mppreference\b.*disable|clear-eventlog|"
                     r"\bhistory\s+-c\b|\b(?:rm|truncate|shred)\b.*(?:/var/log/|[._]bash_history)", re.I)
LATERAL = re.compile(r"\b(?:winrs|wmic)(?:\.exe)?\b.*(?:/node:|\s-r:)|"
                     r"\binvoke-command\b.*-computername", re.I)
DISCOVERY = re.compile(r"(?:^|[\\/\s])(?:whoami|ipconfig|systeminfo|tasklist|nltest)(?:\.exe)?\b|"
                       r"\bnet(?:\.exe)?\s+(?:user|group|view|localgroup)\b|"
                       r"\b(?:id|uname|hostname)\b(?:\s+-[a-z]+)?\s*$", re.I)
COLLECTION = re.compile(r"\b(?:7z|rar|tar|zip|compress-archive)(?:\.exe)?\b.*"
                        r"(?:\b(?:a|create)\b|-[a-z]*c[a-z]*\b|\.(?:zip|rar|7z|tgz|tar)\b)", re.I)
RECOVERY_TAMPERING = re.compile(
    r"\b(?:vssadmin|wbadmin|diskshadow)(?:\.exe)?\b.*\bdelete\b"
    r"|\bbcdedit(?:\.exe)?\b.*\brecoveryenabled\s+no\b", re.I)
DEFENSE_TAMPERING = re.compile(
    r"\bnetsh(?:\.exe)?\b.*\bfirewall\b.*\bstate\s+off\b"
    r"|\bset-netfirewallprofile\b.*\b-enabled\s+\$?false\b"
    r"|\b(?:sc|net)(?:\.exe)?\s+stop\s+(?:windefend|mpssvc)\b", re.I)
TUNNEL = re.compile(
    r"(?:^|\s)ssh(?:\.exe)?\b[^\n]*\s-[LRD](?=\s|\d)"
    r"|\bnetsh(?:\.exe)?\b.*\bportproxy\b.*\badd\b"
    r"|/dev/tcp/|\b(?:nc|ncat)\s.*\s-e\s")
CREDENTIAL_TOOL = re.compile(
    r"\b(?:procdump(?:64)?(?:\.exe)?\b.*\blsass\b|rundll32(?:\.exe)?\b.*\bcomsvcs\.dll\b"
    r"|(?:rubeus|kekeo)(?:\.exe)?\b.*\b(?:kerberoast|asreproast|asktgs)\b)", re.I)
UNIX_EXEC_PREP = re.compile(
    r"\bchmod\s+(?:[ugoa]*\+x|[0-7]*[1357][0-7]{2})\s+"
    r"|\bbase64\s+(?:-d\b|--decode\b)|\bxxd\s+-r\b", re.I)
PRIVILEGE_MECHANISM = re.compile(
    r"\bchmod\s+(?:u\+s|[4-7][0-7]{3})\s+|\bsetcap\s+(?:['\"])?cap_(?:setuid|sys_admin)\b", re.I)
REMOTE_ADMIN = re.compile(
    r"\b(?:psexec(?:64)?|paexec)(?:\.exe)?\s+.*\\\\"
    r"|\b(?:sc|schtasks)(?:\.exe)?\s+\\\\\S+", re.I)
EXFIL = re.compile(r"\b(?:curl|wget|scp|rclone)(?:\.exe)?\b.*"
                   r"(?:--upload-file|--data-binary|\s-T\s|--post-file|\bcopy\b)", re.I)
WEB_ATTACK = re.compile(r"(?:[?&](?:cmd|command|exec|shell)=.{2,}|"
                        r"union\s+(?:all\s+)?select\s|(?:\.{2}/){2,}|"
                        r"(?:/etc/passwd|/proc/self/environ)|(?:[;&|]s*(?:whoami|id|uname)\b))", re.I)
WEB_PROBE = re.compile(r"\.(?:asp[x]?|jsp|php)(?:/|\?|$)|/(?:\.git|\.env)(?:/|\?|$)", re.I)
UNUSUAL_PATH = re.compile(r"(?:^|/)(?:temp|tmp|public|programdata|downloads|appdata|dev/shm|var/tmp)(?:/|$)", re.I)
RISKY_PARENT = re.compile(r"(?:winword|excel|outlook|powerpnt|w3wp|httpd|apache2|nginx|tomcat|php-fpm)(?:\.exe)?$", re.I)
INTERPRETER = re.compile(r"(?:cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|"
                         r"bash|dash|sh|zsh|python[\d.]*|perl)(?:\.exe)?$", re.I)
COMMAND_ACTIONS = {"create", "command", "scheduled_command", "privileged_command", "service", "task", "script_block"}
FALLBACK_SCORE = 8
CANDIDATE_LIMIT = 420


@dataclass(slots=True)
class Alert:
    row: LogRecord
    score: int
    tactics: tuple[str, ...]
    reasons: tuple[str, ...]


def path(value):
    return value.strip().strip("\"'").replace("\\", "/").casefold()


def basename(value):
    return path(value).rsplit("/", 1)[-1]


def external(value):
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


CRON_DISPATCH = re.compile(
    r"(?:^|[\s;(])(?:[\w./-]*/)?(?:run-parts\b[^;|&]*\s/etc/cron\.(?:hourly|daily|weekly|monthly)(?=[\s;)&|]|$)"
    r"|anacron(?:\s+-[a-z]+)*(?=[\s;)&|]|$))", re.I,
)
COMMAND_WRITE = re.compile(r"[<>]|\b(?:tee|cp|mv|echo|sed|chmod|crontab)\b", re.I)


def evaluate(row, count, target_count):
    score, tactics, reasons = 0, [], []

    def add(weight, tactic, reason):
        nonlocal score
        score += weight
        if tactic and tactic not in tactics:
            tactics.append(tactic)
        reasons.append(reason)

    image, parent, target = path(row.image), path(row.parent), path(row.target)
    if row.action in COMMAND_ACTIONS:
        command = row.command or image
        if row.command and EXECUTION.search(command):
            add(4, "TA0002", "encoded or indirect execution")
        if row.command and DOWNLOAD.search(command):
            add(3, "TA0011", "command-line transfer")
        if row.command and (CREDENTIAL.search(command) or CREDENTIAL_TOOL.search(command)):
            add(6, "TA0006", "credential material access")
        if row.command and EVASION.search(command):
            add(9, "TA0005", "log removal or security settings change")
        if row.command and (RECOVERY_TAMPERING.search(command) or DEFENSE_TAMPERING.search(command)):
            add(6, "TA0005", "recovery or endpoint protection settings tampering")
        if row.command and TUNNEL.search(command):
            add(5, "TA0011", "command indicates tunneling or remote shell linkage")
        if row.command and UNIX_EXEC_PREP.search(command) and UNUSUAL_PATH.search(path(command)):
            add(4, "TA0002", "script decoded or marked executable in a writable location")
        if row.command and PRIVILEGE_MECHANISM.search(command) and UNUSUAL_PATH.search(path(command)):
            add(6, "TA0004", "privileged execution capability assigned in a writable location")
        if (row.command and PERSISTENCE.search(path(command))
                and not (CRON_DISPATCH.search(command) and not COMMAND_WRITE.search(command)
                         and not PERSISTENCE.search(path(CRON_DISPATCH.sub("", command))))):
            add(6, "TA0003", "startup or account configuration modification")
        if row.command and (LATERAL.search(command) or REMOTE_ADMIN.search(command)):
            add(7, "TA0008", "remote execution command")
        if DISCOVERY.search(command):
            add(3, "TA0007", "host or account discovery")
        if row.command and COLLECTION.search(command):
            if not (re.search(r"(?i)\.log\b", command) and not CREDENTIAL.search(command)):
                add(4 if UNUSUAL_PATH.search(path(command)) else 3, "TA0009", "archive staging")
        if row.command and EXFIL.search(command):
            add(6, "TA0010", "explicit file upload")
        if row.action == "privileged_command" and score:
            add(2, "TA0004", "observed privileged command")
        if row.action == "create" and UNUSUAL_PATH.search(image):
            add(5, "TA0002", "process from writable path")
        if RISKY_PARENT.search(basename(parent)) and INTERPRETER.fullmatch(basename(image)):
            add(5, "TA0001", "document or web worker launched interpreter")
            add(1, "TA0002", "interpreter execution")
        if row.action in {"service", "task"}:
            add(4, "TA0003", "new service or scheduled task")
        if score >= 3 and count <= 3:
            add(1, None, "rare host-local process or command")
        if count > 12:
            score -= min(4, int(math.log2(count)) - 2)
    elif row.action in {"registry", "file_write", "module", "wmi", "inject", "clear_log", "access_process", "timestomp", "driver_load", "ad_access", "kerberos", "account_change", "file_delete"}:
        if row.action in {"registry", "file_write"} and PERSISTENCE.search(target):
            add(6, "TA0003", "startup target modification")
        if row.action == "module" and UNUSUAL_PATH.search(target) and count <= 4:
            add(6, "TA0005", "rare module loaded from writable path")
        if row.action == "file_write" and UNUSUAL_PATH.search(target) and re.search(r"\.(exe|dll|ps1|vbs|js|hta|dmp)$", target):
            add(4, "TA0002", "executable artifact written to writable path")
        if row.action == "wmi":
            add(7, "TA0003", "WMI event subscription")
        if row.action == "inject":
            add(5, "TA0005", "process injection or tampering event")
        if row.action == "clear_log":
            add(10, "TA0005", "audit log cleared")
        if row.action == "timestomp":
            add(5, "TA0005", "file creation timestamp changed")
        if row.action == "driver_load" and UNUSUAL_PATH.search(target):
            add(4, "TA0004", "driver loaded from writable path")
        if row.action == "kerberos" and row.event_id == "4769" and re.search(r"TicketEncryptionType=(?:0x17|23)\b", row.detail, re.I):
            add(6 if count <= 3 else 5, "TA0006", "service ticket requested with RC4 encryption")
        if row.action == "ad_access" and re.search(r"replicat|1131f6a[ad]|89e95b76", row.detail, re.I):
            add(6, "TA0006", "directory replication access")
        if row.action == "account_change" and row.event_id in {"4720", "4728", "4732", "4756"}:
            add(4, "TA0003", "account or group membership changed")
        if row.action == "access_process" and basename(target) == "lsass.exe":
            try:
                match = re.search(r"(?:GrantedAccess=)?(0x[0-9a-f]+|\d+)", row.detail, re.I)
                rights = int(match.group(1), 0) if match else 0
            except ValueError:
                rights = 0
            if rights & 0x10 and rights & 0x20:
                add(6, "TA0006", "memory read/write access to authentication process")
            if rights & 0x10 and (score or UNUSUAL_PATH.search(image)):
                add(3 if UNUSUAL_PATH.search(image) else 1, "TA0006", "authentication process memory access")
        if count > 12:
            score -= min(4, int(math.log2(count)) - 2)
    elif row.action == "http":
        uri = unquote(row.target)
        if WEB_ATTACK.search(uri):
            add(8, "TA0001", "web request containing command or traversal indicators")
        if row.detail.startswith("POST") and WEB_PROBE.search(uri) and target_count <= 3:
            add(4, "TA0001", "rare POST to script or sensitive route")
    elif row.action in {"flow", "conn", "ssl", "dns", "files", "x509", "share", "login"}:
        if row.action == "dns":
            label = max(target.split("."), key=len, default="")
            if len(label) >= 37 and len(set(label)) >= 18 and target_count <= 3:
                add(6, "TA0011", "long high-variability DNS label")
        if row.action in {"flow", "conn", "ssl"} and row.dst_port and target_count <= 4:
            if external(row.dst_ip) and row.dst_port not in {"80", "443", "53", "123", "25", "587"}:
                add(5, "TA0011", "rare external destination and unusual service port")
        if row.action in {"flow", "conn"} and external(row.dst_ip):
            outgoing = re.search(r"\borig_bytes=(\d+)", row.detail)
            incoming = re.search(r"\bresp_bytes=(\d+)", row.detail)
            if outgoing and int(outgoing[1]) >= 1_000_000 and int(outgoing[1]) > 4 * max(1, int(incoming[1]) if incoming else 0):
                add(5, "TA0010", "large asymmetric outbound transfer")
        if row.action == "x509" and target:
            try:
                issuer = json.loads(row.raw_msg or '{}').get('certificate.issuer', '')
            except (ValueError, TypeError):
                issuer = ''
            issuer = issuer or re.split(r'\s+(?:orig_bytes|resp_bytes|status_code|user_agent|resp_mime_types|answers|rcode_name)=', row.detail, maxsplit=1)[0]
            if target == path(str(issuer)):
                cn = re.search(r'(?:^|,)\s*cn\s*=\s*([^,]+)', target, re.I)
                if cn and external(cn[1].strip()):
                    add(8, "TA0011", "self-issued certificate with public IP common name")
                elif target_count <= 3:
                    add(4, "TA0011", "rare self-issued certificate")
        if row.action == "files" and target_count <= 3 and re.search(r"\.(?:zip|7z|rar|tar|exe|dll)$", target):
            add(4, None, "rare archive or executable transmitted")
        if row.action == "share" and target_count <= 3 and row.src_ip and re.search(r"(?:admin|c|ipc)\$(?:/|$)", target):
            add(4, "TA0008", "rare administrative share access")
        if row.action == "login" and row.src_ip and target_count <= 3 and re.search(r"(?:^|\bLogonType=)(?:3|10)(?:\b|$)", row.detail):
            add(4, "TA0008", "rare remote logon source")
    return Alert(row, score, tuple(tactics), tuple(reasons))


def detect(engine, deadline_check):
    # Frequency partitions retain sensor type so mirrored events do not inflate a baseline.
    behaviors = (
        "'create','command','scheduled_command','privileged_command','service','task','script_block','registry',"
        "'file_write','module','wmi','inject','clear_log','access_process','http','dns','flow','conn',"
        "'ssl','x509','files','share','login','timestomp','driver_load','ad_access','kerberos','account_change','file_delete'"
    )
    candidates = defaultdict(list)
    with engine.query(f"""
        SELECT {DETECTION_COLUMNS},
            count(*) OVER (PARTITION BY canonical_host, source_type, action,
                           lower(image), lower(parent), lower(command), lower(target)) AS frequency,
            count(*) OVER (PARTITION BY source_type, action, canonical_host,
                           CASE WHEN action = 'login' THEN src_ip ELSE dst_ip END, dst_port,
                           CASE WHEN action IN ('http','dns','files','x509','share') THEN lower(target)
                                WHEN action = 'login' THEN lower("user") ELSE '' END) AS target_frequency
        FROM logs WHERE action IN ({behaviors})
    """) as result:
        while batch := result.fetchmany(4096):
            deadline_check()
            for *record, count, target_count in batch:
                row = LogRecord(*record)
                alert = evaluate(row, count, target_count)
                if alert.score >= 4:
                    candidates[(row.canonical_host, row.action)].append(alert)
    alerts = []
    for group in candidates.values():
        group.sort(key=lambda alert: (-alert.score, alert.row.ts or 0, alert.row.log_id))
        repeated = Counter()
        for alert in group:
            row = alert.row
            fingerprint = (row.source_type, row.command or row.target or row.image, row.dst_ip)
            repeated[fingerprint] += 1
            if repeated[fingerprint] <= 4:
                alerts.append(alert)
    alerts.extend(aggregate_network_signals(engine, deadline_check))
    ordered = sorted(alerts, key=lambda alert: (-alert.score, alert.row.ts or 0, alert.row.log_id))
    buckets = defaultdict(list)
    for alert in ordered:
        buckets[(alert.row.canonical_host, alert.row.action)].append(alert)
    # Reserve a first pass for each observed behavior before filling by score.
    reserved = {a.row.log_id for bucket in buckets.values() for a in bucket[:4]}
    return sorted(ordered, key=lambda a: a.row.log_id not in reserved)[:CANDIDATE_LIMIT]


def aggregate_network_signals(engine, deadline_check):
    """Probe sequences and failed-then-successful authentication are review signals."""
    deadline_check()
    result = engine.fetch_all("""
        SELECT min(log_id) AS log_id FROM logs
        WHERE source_type = 'zeek_conn' AND split_part(detail, ' ', 1) IN ('S0','REJ','RSTOS0')
          AND src_ip <> '' AND dst_ip <> '' AND ts IS NOT NULL
        GROUP BY src_ip, dst_ip, floor(ts / 60)
        HAVING count(DISTINCT dst_port) >= 12
        ORDER BY count(DISTINCT dst_port) DESC, log_id
        LIMIT 16
    """)
    scan_ids = [row[0] for row in result]
    deadline_check()
    result = engine.fetch_all("""
        WITH failures AS (
            SELECT canonical_host, src_ip, lower("user") AS account, floor(ts / 300) AS bucket
            FROM logs
            WHERE action = 'login_failed' AND src_ip NOT IN ('','-','127.0.0.1','::1')
              AND "user" <> '' AND ts IS NOT NULL
            GROUP BY ALL HAVING count(*) >= 5
        )
        SELECT DISTINCT success.log_id
        FROM logs success JOIN failures f ON
            success.canonical_host = f.canonical_host AND success.src_ip = f.src_ip
            AND lower(success."user") = f.account
            AND floor(success.ts / 300) BETWEEN f.bucket AND f.bucket + 1
        WHERE success.action = 'login'
        ORDER BY success.log_id
        LIMIT 16
    """)
    login_ids = [row[0] for row in result]
    return [
        *(Alert(row, 6, ("TA0007",), ("burst of rejected connections to distinct ports",))
          for row in engine.by_ids(scan_ids)),
        *(Alert(row, 6, ("TA0008",), ("remote login around repeated same-account failures",))
          for row in engine.by_ids(login_ids)),
    ]
