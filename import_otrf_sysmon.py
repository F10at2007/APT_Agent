"""Convert an OTRF host archive or extracted JSONL into standard Sysmon logs."""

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
DATASET_URL = (
    "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/"
    f"datasets/atomic/windows/lateral_movement/host/{DATASET}.zip"
)
DEFAULT_OUTPUT = Path(__file__).resolve().parent / "data" / "logs" / f"otrf_{DATASET}_sysmon.jsonl"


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


def _convert(source: TextIO, member: str, output: TextIO) -> int:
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
            if channel != "microsoft-windows-sysmon/operational" and provider != "microsoft-windows-sysmon":
                continue
            stamp = entry.get("UtcTime") or entry.get("@timestamp")
            event_id = entry.get("EventID")
            access = str(event_id) == "10"
            image = entry.get("SourceImage") if access else entry.get("Image")
            parent = entry.get("ParentImage")
            record = LogRecord(
                log_id=log_id,
                timestamp=_utc_timestamp(stamp),
                host=entry.get("Hostname") or entry.get("Computer"),
                event_id=str(event_id) if event_id is not None else None,
                process_name=PureWindowsPath(image).name.casefold() if image else None,
                parent_process=PureWindowsPath(parent).name.casefold() if parent else None,
                user=entry.get("User"),
                command_line=entry.get("CommandLine"),
                src_ip=entry.get("SourceIp"),
                dst_ip=entry.get("DestinationIp"),
                channel=_optional_text(entry.get("Channel")),
                process_guid=_optional_text(entry.get("SourceProcessGUID" if access else "ProcessGuid")),
                parent_process_guid=_optional_text(entry.get("ParentProcessGuid")),
                pid=_optional_text(entry.get("SourceProcessId" if access else "ProcessId")),
                parent_pid=_optional_text(entry.get("ParentProcessId")),
                target_image=_optional_text(entry.get("TargetImage")),
                src_port=_optional_text(entry.get("SourcePort")),
                dst_port=_optional_text(entry.get("DestinationPort")),
                pipe_name=_optional_text(entry.get("PipeName")),
                query_name=_optional_text(entry.get("QueryName")),
                target_filename=_optional_text(entry.get("TargetFilename")),
                raw_msg=line.rstrip("\r\n"),
            )
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError(f"{log_id}: {str(exc).splitlines()[0]}") from exc
        output.write(record.model_dump_json() + "\n")
        count += 1
    return count


def _convert_archive(archive: ZipFile, output: TextIO) -> int:
    members = [
        member for member in archive.infolist()
        if not member.is_dir() and Path(member.filename).suffix.lower() in {".json", ".jsonl", ".ndjson"}
    ]
    count = 0
    for member in members:
        with archive.open(member) as binary, io.TextIOWrapper(binary, encoding="utf-8-sig") as source:
            count += _convert(source, member.filename, output)
    return count


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", type=Path, help="Host ZIP or extracted JSONL; omit to download the sample")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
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
                with urlopen(DATASET_URL, timeout=30) as response:
                    downloaded = io.BytesIO(response.read())
                with ZipFile(downloaded) as archive:
                    count = _convert_archive(archive, output)
            elif args.source.suffix.lower() == ".zip":
                with ZipFile(args.source) as archive:
                    count = _convert_archive(archive, output)
            else:
                with args.source.open(encoding="utf-8-sig") as source:
                    count = _convert(source, args.source.name, output)
        if not count:
            raise ValueError("No Sysmon events found.")
        temporary.replace(args.output)
    except (OSError, ValueError, BadZipFile) as exc:
        parser.exit(1, f"Sysmon import failed: {exc}\n")
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    print(f"Imported {count} Sysmon events into {args.output.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
