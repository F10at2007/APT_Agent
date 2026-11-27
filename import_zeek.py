"""Convert standard Zeek JSON or TSV logs into normalized JSONL."""

from __future__ import annotations

import argparse
import json
import re
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile

from src.schema import LogRecord, parse_timestamp

LOG_TYPES = frozenset({"conn", "dns", "http", "dce_rpc", "smb_mapping", "smb_files", "kerberos", "ssl", "files"})


def _unescape(value: str) -> str:
    data = re.sub(rb"\\x([0-9a-fA-F]{2})", lambda match: bytes.fromhex(match[1].decode()), value.encode())
    return data.decode("utf-8", errors="replace")


def _text(value: object) -> str | None:
    return str(value) if type(value) in {str, int, float} and str(value).strip() else None


def _single(value: object) -> str | None:
    if isinstance(value, list):
        return _text(value[0]) if len(value) == 1 else None
    return _text(value) if isinstance(value, str) and "," not in value else None


def _normalize(data: dict, kind: str, log_id: str, raw_msg: str) -> LogRecord:
    ts = _text(data.get("ts"))
    if ts is None:
        raise ValueError("missing ts")
    try:
        epoch = float(ts)
    except ValueError:
        timestamp = parse_timestamp(ts)
    else:
        timestamp = datetime.fromtimestamp(epoch, timezone.utc)

    nested_id = data.get("id")

    def endpoint(field: str) -> str | None:
        nested = nested_id.get(field) if isinstance(nested_id, dict) else None
        return _text(data.get(f"id.{field}")) or _text(data.get(f"id_{field}")) or _text(nested)

    src_ip = endpoint("orig_h") or _single(data.get("tx_hosts"))
    dst_ip = endpoint("resp_h") or _single(data.get("rx_hosts"))
    command_fields = {"http": ("method", "host", "uri"), "dce_rpc": ("endpoint", "operation")}
    command = " ".join(value for key in command_fields.get(kind, ()) if (value := _text(data.get(key))))
    path, name = _text(data.get("path")), _text(data.get("name"))
    smb = kind in {"smb_mapping", "smb_files"}
    pipe = name if smb and path and path.rstrip("\\/").casefold().endswith("\\ipc$") else None
    return LogRecord(
        log_id=log_id, timestamp=timestamp.isoformat(), channel=f"zeek/{kind}", event_id=kind,
        host=_text(data.get("sensor")) or _text(data.get("host")) or src_ip or "zeek",
        src_ip=src_ip, dst_ip=dst_ip, src_port=endpoint("orig_p"), dst_port=endpoint("resp_p"),
        network_uid=_text(data.get("uid")) or _single(data.get("conn_uids")),
        protocol=_text(data.get("proto")) or _text(data.get("service")),
        query_name=_text(data.get("query")), command_line=command or None,
        share_name=path if smb else None, target_filename=name if smb or kind == "files" else None,
        pipe_name=pipe, user=_text(data.get("client")) if kind == "kerberos" else None,
        raw_msg=raw_msg,
    )


def iter_zeek_records(path: Path, *, skip_unknown: bool = False) -> Iterator[LogRecord]:
    filename_kind = re.split(r"[._-](?=\d)", path.name.split(".", 1)[0], maxsplit=1)[0]
    kind = filename_kind
    separator, unset, empty = "\t", "-", "(empty)"
    fields: list[str] = []
    with path.open(encoding="utf-8-sig") as source:
        for line_number, line in enumerate(source, start=1):
            raw = line.rstrip("\r\n")
            if not raw.strip():
                continue
            try:
                if raw.startswith("#separator "):
                    separator = _unescape(raw.split(" ", 1)[1])
                    if not separator:
                        raise ValueError("empty #separator")
                    continue
                if raw.startswith("#"):
                    header, _, value = raw.partition(separator)
                    if header == "#path":
                        kind = value
                    elif header == "#fields":
                        fields = value.split(separator)
                    elif header == "#unset_field":
                        unset = value
                    elif header == "#empty_field":
                        empty = value
                    continue
                if raw.lstrip().startswith("{"):
                    data = json.loads(raw)
                    record_kind = _text(data.get("_path")) or _text(data.get("log_type")) or filename_kind
                else:
                    record_kind = kind
                    if record_kind not in LOG_TYPES and skip_unknown:
                        continue
                    cells = raw.split(separator)
                    if len(cells) != len(fields):
                        raise ValueError("row does not match #fields")
                    data = {key: _unescape(value) for key, value in zip(fields, cells) if value not in {unset, empty}}
                if record_kind not in LOG_TYPES:
                    if skip_unknown:
                        continue
                    raise ValueError(f"unsupported Zeek log type {record_kind!r}")
                yield _normalize(data, record_kind, f"zeek:{path.name}:{line_number}", raw)
            except (ValueError, OverflowError, OSError) as exc:
                raise ValueError(f"{path.name}:{line_number}: {exc}") from exc


def import_zeek(source: Path, output: Path) -> int:
    directory = source.is_dir()
    paths = sorted(path for path in source.iterdir()
                   if path.is_file() and path.suffix.lower() in {".log", ".json", ".jsonl", ".tsv"}) if directory else [source]
    if not directory and source.resolve() == output.resolve():
        raise ValueError("input and output must be distinct")
    count = 0
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=output.parent, delete=False) as target:
        temporary = Path(target.name)
        try:
            with target:
                for path in paths:
                    if path.resolve() == output.resolve():
                        continue
                    for record in iter_zeek_records(path, skip_unknown=directory):
                        target.write(record.model_dump_json(exclude_none=True) + "\n")
                        count += 1
            if not count:
                raise ValueError("no supported Zeek records found")
            temporary.replace(output)
        finally:
            temporary.unlink(missing_ok=True)
    return count


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="Zeek file or directory")
    parser.add_argument("--output", "-o", type=Path, required=True, help="Normalized JSONL output")
    args = parser.parse_args(argv)
    try:
        count = import_zeek(args.source, args.output)
    except (ValueError, OSError) as exc:
        parser.exit(1, f"{exc}\n")
    print(f"Imported {count} Zeek records into {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
