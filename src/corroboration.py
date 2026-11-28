"""Conservative cross-channel corroboration for actions already in a report.

No judgement about maliciousness is made here. Relations require host, a short
time interval and exact process identity fields; names or proximity alone never
justify adding a citation. Benign and inconclusive reports are untouched.
"""

from __future__ import annotations

from datetime import timedelta
import ntpath
import re

from .schema import AttackChainReport, LogRecord, parse_timestamp

SYSMON = 'microsoft-windows-sysmon/operational'
WINDOW = timedelta(seconds=5)


def _kind(row: LogRecord) -> str | None:
    channel = (row.channel or '').casefold()
    if channel == SYSMON and row.event_id == '1':
        return 'sysmon_creation'
    if channel == 'security' and row.event_id == '4688':
        return 'security_creation'
    if (channel, row.event_id) in {('system', '7045'), ('security', '4697')}:
        return 'service_install'
    return None


def _pid(value: str | None) -> int | None:
    try:
        result = int(value or '', 16 if (value or '').lower().startswith('0x') else 10)
        return result if result > 0 else None
    except ValueError:
        return None


def _image(value: str | None) -> str | None:
    if not value or not ntpath.isabs(value) or '%' in value:
        return None
    return ntpath.normcase(ntpath.normpath(value))


def _account_conflict(first: str | None, second: str | None) -> bool:
    if not first or not second or first == '-' or second == '-':
        return False
    first, second = first.casefold(), second.casefold()
    if '\\' in first and '\\' in second:
        return first != second
    return first.rsplit('\\', 1)[-1] != second.rsplit('\\', 1)[-1]


def _service_command(command: str | None, image: str) -> tuple[str, str] | None:
    if not command:
        return None
    # Only expand SystemRoot when the observed image itself establishes it.
    observed = re.match(r'^([a-z]:\\windows)(?:\\|$)', image, re.IGNORECASE)
    if observed:
        command = re.sub(r'%systemroot%|%windir%', lambda _: observed[1], command, flags=re.IGNORECASE)
    match = re.match(r'^\s*(?:"([^"]+\.exe)"|(.+?\.exe))(?:\s|$)', command, re.IGNORECASE)
    if not match:
        return None
    path = _image(match[1] or match[2])
    # Arguments may contain case-sensitive encoded payloads or script values.
    return (path, command[match.end():].strip()) if path else None


def relation(first: LogRecord, second: LogRecord) -> str | None:
    if first.log_id == second.log_id or first.host.casefold() != second.host.casefold():
        return None
    if abs(parse_timestamp(first.timestamp)-parse_timestamp(second.timestamp)) > WINDOW:
        return None
    kinds = {_kind(first), _kind(second)}
    if kinds == {'sysmon_creation', 'security_creation'}:
        # Match both PID and full image and command. A reused PID/name alone is insufficient.
        image = _image(first.image)
        sysmon = first if _kind(first) == 'sysmon_creation' else second
        if (sysmon.process_guid and image and image == _image(second.image) and _pid(first.pid) is not None
                and _pid(first.pid) == _pid(second.pid) and first.command_line and second.command_line
                and not _account_conflict(first.user, second.user)
                and first.command_line.strip() == second.command_line.strip()):
            return 'same_process_creation_cross_channel'
    if 'service_install' in kinds and bool(kinds & {'sysmon_creation', 'security_creation'}):
        service, process = (first, second) if _kind(first) == 'service_install' else (second, first)
        image = _image(process.image)
        installed = _service_command(service.command_line, image) if image else None
        executed = _service_command(process.command_line, image) if image else None
        if (image and service.service_name and (process.parent_process or '').casefold() == 'services.exe'
                and installed == executed and installed is not None and installed[0] == image):
            return 'service_install_and_matching_execution'
    return None


def query_plan(report: AttackChainReport, evidence: dict[str, LogRecord], max_queries: int = 8) -> list[dict]:
    """Prioritize missing links, with complete competitor neighborhoods.

    A match is within WINDOW of an anchor; a conflicting match can be another
    WINDOW away. Fetch all four event classes in 2*WINDOW, not just one side.
    Queries contain no dataset names, gold IDs or attack-tool allowlists.
    """
    if report.verdict != 'malicious':
        return []
    proposals=[]
    seen=set()
    for node in report.timeline:
        for identity in node.supporting_log_ids:
            row = evidence.get(identity)
            if row is None or identity in seen:
                continue
            seen.add(identity)
            kind = _kind(row)
            if kind is None:
                continue
            if kind=='service_install' and (not row.service_name or not row.command_line):
                continue
            if kind in {'sysmon_creation','security_creation'} and (
                not _image(row.image) or not row.command_line or
                (_pid(row.pid) is None and (row.parent_process or '').casefold()!='services.exe')):
                continue
            priority=0 if kind=='service_install' or (row.parent_process or '').casefold()=='services.exe' else (
                1 if kind=='security_creation' else 2)
            center = parse_timestamp(row.timestamp)
            proposals.append((priority,row.host,center,identity))
    groups=[]
    for priority,host,center,identity in sorted(proposals):
        start,end=center-2*WINDOW,center+2*WINDOW
        for group in groups:
            if (group['host']==host and start<=group['end'] and end>=group['start']
                    and max(end,group['end'])-min(start,group['start'])<=8*WINDOW):
                group['start']=min(start,group['start'])
                group['end']=max(end,group['end'])
                break
        else:
            groups.append(dict(host=host,start=start,end=end))
    return [dict(host=g['host'],start_time=g['start'].isoformat(),end_time=g['end'].isoformat(),
                 event_ids=['1','4688','4697','7045'],limit=100) for g in groups[:max(max_queries,0)]]


def covered_anchor_ids(report,evidence,plans):
    """Only complete, executed query windows can establish ambiguity checks."""
    covered=set()
    for node in report.timeline:
        for key in node.supporting_log_ids:
            row=evidence.get(key)
            if row is None or _kind(row) is None:
                continue
            time=parse_timestamp(row.timestamp)
            if any(p['host']==row.host and set(p['event_ids'])>={'1','4688','4697','7045'}
                   and parse_timestamp(p['start_time'])<=time-2*WINDOW
                   and parse_timestamp(p['end_time'])>=time+2*WINDOW for p in plans):
                covered.add(key)
    return covered


def expand_evidence(report,evidence,lookup,max_queries=8):
    """Run bounded complete identity lookups; uncertainty never authorizes citations."""
    calls=[]
    eligible=set()
    errors=[]
    for plan in query_plan(report,evidence,max_queries):
        anchors=sorted(covered_anchor_ids(report,evidence,[plan]))
        if not anchors:
            continue
        args={'log_ids':anchors,'limit':100}
        calls.append(args)
        try:
            found=lookup(**args)
        except ValueError as exc:
            errors.append({'log_ids':anchors,'reason':str(exc)})
            continue
        evidence.update({r['log_id']:LogRecord.model_validate(r) for r in found})
        eligible.update(anchors)
    updated,changes=corroborate_report(report,evidence,eligible_anchor_ids=eligible)
    return updated,dict(queries=len(calls),lookup_calls=calls,abstentions=errors,additions=changes)


def corroborate_report(report: AttackChainReport, evidence: dict[str, LogRecord], *,
                       eligible_anchor_ids: set[str] | None = None) -> tuple[AttackChainReport, list[dict]]:
    if report.verdict != 'malicious':
        return report, []
    nodes, changes = [], []
    for node in report.timeline:
        anchors = [evidence[key] for key in node.supporting_log_ids if key in evidence
                   and (eligible_anchor_ids is None or key in eligible_anchor_ids)]
        added = []
        for key, candidate in evidence.items():
            if key in node.supporting_log_ids:
                continue
            reasons = [(anchor, relation(anchor, candidate)) for anchor in anchors]
            reasons = [(anchor, reason) for anchor, reason in reasons if reason]
            if not reasons:
                continue
            anchor, reason = reasons[0]
            if reason == 'service_install_and_matching_execution':
                process = candidate if _kind(candidate) != 'service_install' else anchor
                # Multiple contemporaneous service names using the same binary
                # are ambiguous; do not silently absorb unrelated deployments.
                services = {item.service_name.casefold() for item in evidence.values()
                            if item.service_name and _kind(item) == 'service_install' and relation(process, item)}
                if len(services) != 1:
                    continue
                service=candidate if _kind(candidate)=='service_install' else anchor
                executions=[item for item in evidence.values() if _kind(item) in {'sysmon_creation','security_creation'}
                            and relation(service,item)]
                sysmon=[item for item in executions if _kind(item)=='sysmon_creation' and item.process_guid]
                if len({item.process_guid.casefold() for item in sysmon})>1:
                    continue
                if sysmon:
                    if any(_kind(item)=='security_creation' and not any(relation(s,item) for s in sysmon)
                           for item in executions):
                        continue
                elif len({(_pid(item.pid),item.timestamp) for item in executions})>1:
                    continue
            if reason == 'same_process_creation_cross_channel':
                security = candidate if _kind(candidate) == 'security_creation' else anchor
                guids = {(item.process_guid or '').casefold() for item in evidence.values()
                         if _kind(item) == 'sysmon_creation' and relation(item, security)}
                if len(guids) != 1:
                    continue
            added.append(key)
            changes.append({'step_index': node.step_index, 'anchor_id': anchor.log_id, 'added_id': key, 'relation': reason})
        nodes.append(node.model_copy(update={'supporting_log_ids': node.supporting_log_ids + sorted(added)}))
    return report.model_copy(update={'timeline': nodes}), changes
