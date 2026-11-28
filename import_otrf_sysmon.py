"""Convert an OTRF host archive or extracted JSONL into standard Windows event logs."""

from __future__ import annotations

import argparse
import io
import json
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath
from tempfile import NamedTemporaryFile
from typing import TextIO
from urllib.request import urlopen
from zipfile import BadZipFile, ZipFile

from src.schema import LogRecord

DATASET = "covenant_sc_query_dcerpc_smb_svcctl"
OTRF_ROOT = "https://raw.githubusercontent.com/OTRF/Security-Datasets/"
# Anchor IDs include archive member names and line numbers. Pin new samples to the verified revision.
DATASET_REVISION = "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87"
BENCHMARK_ROOT = OTRF_ROOT + DATASET_REVISION + "/datasets/"
DATASET_URL = BENCHMARK_ROOT + f"atomic/windows/lateral_movement/host/{DATASET}.zip"
DEFAULT_DATASET = "covenant_sc_query"
DATASETS = {
    DEFAULT_DATASET: DATASET_URL,
    "empire_mimikatz_logonpasswords": (
        BENCHMARK_ROOT + "atomic/windows/credential_access/host/empire_mimikatz_logonpasswords.zip"
    ),
    "apt29_day1": BENCHMARK_ROOT + "compound/apt29/day1/apt29_evals_day1_manual.zip",
    "empire_smbexec": BENCHMARK_ROOT + "atomic/windows/lateral_movement/host/empire_smbexec_dcerpc_smb_svcctl.zip",
}
SECURITY_EVENTS = frozenset({"4624", "4625", "4648", "4688", "4697", "5140", "5145"})
POWERSHELL_CHANNEL = "Microsoft-Windows-PowerShell/Operational"
LOG_DIR = Path(__file__).resolve().parent / "data" / "logs"
DEFAULT_OUTPUT = LOG_DIR / f"otrf_{DATASET}_sysmon.jsonl"
DOWNLOAD_TIMEOUT = 120


def _utc_timestamp(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("missing UtcTime or @timestamp")
    value = value.strip()
    if len(value) < 16 or value[10] not in " T":
        raise ValueError("expected a timestamp with a date and time")
    parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).isoformat()


def _optional_text(value: object) -> str | None:
    return str(value) if value is not None and value != "" else None


def _convert(source: TextIO, member: str, output: TextIO, *, sysmon_only: bool = False) -> int:
    count = 0
    for line_number, line in enumerate(source, start=1):
        if not line.strip():
            continue
        log_id = f"otrf:{member}:{line_number}"
        try:
            entry = json.loads(line)
            if not isinstance(entry, dict):
                raise ValueError("expected a JSON object")
            channel = str(entry.get("Channel") or "").casefold()
            provider = str(entry.get("ProviderName") or entry.get("SourceName") or "").casefold()
            event_id = _optional_text(entry.get("EventID"))
            sysmon = channel == "microsoft-windows-sysmon/operational" or provider == "microsoft-windows-sysmon"
            security = (channel == "security" or provider == "microsoft-windows-security-auditing") and event_id in SECURITY_EVENTS
            system = (channel == "system" or provider == "service control manager") and event_id == "7045"
            powershell = channel == POWERSHELL_CHANNEL.casefold() and event_id == "4104"
            if not sysmon and (sysmon_only or not (security or system or powershell)):
                continue
            stamp = entry.get("UtcTime") or entry.get("@timestamp") or entry.get("EventTime")
            access = sysmon and event_id in {"8","10"}
            image = entry.get("SourceImage") if access else (
                entry.get("Image") or entry.get("NewProcessName") or entry.get("ProcessName")
            )
            parent = entry.get("ParentImage") or entry.get("ParentProcessName")
            pid = entry.get("SourceProcessId") if access else entry.get("ProcessId")
            parent_pid = entry.get("ParentProcessId")
            if security and event_id == "4688":
                pid = entry.get("NewProcessId")
                parent_pid = entry.get("ProcessId") or parent_pid
            service_path = None
            if (security or system) and event_id in {"4697", "7045"}:
                service_path = entry.get("ServiceFileName") or entry.get("ImagePath")
            record = LogRecord(
                log_id=log_id,
                timestamp=_utc_timestamp(stamp),
                host=entry.get("Hostname") or entry.get("Computer"),
                event_id=event_id,
                process_name=PureWindowsPath(image).name.casefold() if image else None,
                parent_process=PureWindowsPath(parent).name.casefold() if parent else None,
                user=_optional_text(entry.get("User") or entry.get("TargetUserName") or entry.get("SubjectUserName")),
                command_line=_optional_text(
                    (entry.get("ScriptBlockText") if powershell else None) or entry.get("CommandLine") or service_path
                ),
                src_ip=_optional_text(entry.get("SourceIp") or entry.get("IpAddress")),
                dst_ip=entry.get("DestinationIp"),
                channel=_optional_text(entry.get("Channel")) or (
                    "Microsoft-Windows-Sysmon/Operational" if sysmon else "Security" if security else "System"
                ),
                image=_optional_text(image),
                parent_image=_optional_text(parent),
                share_name=_optional_text(entry.get("ShareName")),
                relative_target_name=_optional_text(entry.get("RelativeTargetName")),
                service_name=_optional_text(entry.get("ServiceName")),
                process_guid=_optional_text((entry.get("SourceProcessGUID") or entry.get("SourceProcessGuid"))
                    if access else (entry.get("ProcessGuid") or entry.get("ProcessGUID"))),
                parent_process_guid=_optional_text(entry.get("ParentProcessGuid")),
                pid=_optional_text(pid),
                parent_pid=_optional_text(parent_pid),
                target_image=_optional_text(entry.get("TargetImage")),
                src_port=_optional_text(entry.get("SourcePort") or entry.get("IpPort")),
                dst_port=_optional_text(entry.get("DestinationPort")),
                pipe_name=_optional_text(entry.get("PipeName")),
                query_name=_optional_text(entry.get("QueryName")),
                target_filename=_optional_text(entry.get("TargetFilename") or entry.get("RelativeTargetName")),
                protocol=_optional_text(entry.get("Protocol")),
                raw_msg=line.rstrip("\r\n"),
            )
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError(f"{log_id}: {str(exc).splitlines()[0]}") from exc
        output.write(record.model_dump_json() + "\n")
        count += 1
    return count


def _convert_archive(archive: ZipFile, output: TextIO, *, sysmon_only: bool = False) -> int:
    members = [
        member for member in archive.infolist()
        if not member.is_dir() and Path(member.filename).suffix.lower() in {".json", ".jsonl", ".ndjson"}
    ]
    count = 0
    for member in members:
        with archive.open(member) as binary, io.TextIOWrapper(binary, encoding="utf-8-sig") as source:
            count += _convert(source, member.filename, output, sysmon_only=sysmon_only)
    return count


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", type=Path, help="Host ZIP or extracted JSONL; omit to download the sample")
    parser.add_argument("--dataset", choices=DATASETS, default=DEFAULT_DATASET, help="Select a published OTRF sample")
    parser.add_argument("--list-datasets", action="store_true", help="List the available sample names and URLs")
    parser.add_argument("--output", type=Path, help="Override the selected sample's JSONL path")
    parser.add_argument("--sysmon-only", action="store_true", help="Import only Sysmon events")
    args = parser.parse_args(argv)
    if args.list_datasets:
        for name, url in DATASETS.items():
            print(f"{name}\t{url}")
        return 0
    if args.output is None:
        args.output = DEFAULT_OUTPUT if args.dataset == DEFAULT_DATASET else LOG_DIR / f"otrf_{args.dataset}.jsonl"
    if args.source is not None and args.source.resolve() == args.output.resolve():
        parser.exit(1, "Source and output must be different files.\n")
    temporary: Path | None = None
    try:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=args.output.parent, delete=False
        ) as output:
            temporary = Path(output.name)
            if args.source is None:
                with urlopen(DATASETS[args.dataset], timeout=DOWNLOAD_TIMEOUT) as response:
                    downloaded = io.BytesIO(response.read())
                with ZipFile(downloaded) as archive:
                    count = _convert_archive(archive, output, sysmon_only=args.sysmon_only)
            elif args.source.suffix.lower() == ".zip":
                with ZipFile(args.source) as archive:
                    count = _convert_archive(archive, output, sysmon_only=args.sysmon_only)
            else:
                with args.source.open(encoding="utf-8-sig") as source:
                    count = _convert(source, args.source.name, output, sysmon_only=args.sysmon_only)
        if not count:
            raise ValueError("No supported Windows events found.")
        temporary.replace(args.output)
    except (OSError, ValueError, BadZipFile) as exc:
        parser.exit(1, f"Windows event import failed: {exc}\n")
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    print(f"Imported {count} Windows events into {args.output.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
