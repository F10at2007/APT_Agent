"""Download a pinned OTRF sample, validate ingestion, and optionally investigate it."""

from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    sys.path.insert(0, str(ROOT))

import httpx
from pydantic import TypeAdapter

from import_otrf_sysmon import DATASETS, DATASET_REVISION, main as import_logs
from eval.run_eval import Case, resolve_alert, run_case
from src.log_engine import LogEngine
from src.sigma_scanner import SigmaScanner


def download_archive(url: str, destination: Path, proxy: str | None = None) -> None:
    """Stream into a temporary file; never cache partial or invalid ZIP files."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with NamedTemporaryFile(dir=destination.parent, delete=False) as target:
            temporary = Path(target.name)
            with httpx.Client(proxy=proxy, trust_env=proxy is None, follow_redirects=True, timeout=30) as client:
                with client.stream("GET", url) as response:
                    response.raise_for_status()
                    for chunk in response.iter_bytes(1024 * 1024):
                        target.write(chunk)
        with ZipFile(temporary) as archive:
            if archive.testzip() is not None:
                raise ValueError("Downloaded ZIP has a CRC error")
        temporary.replace(destination)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def sha256(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", choices=DATASETS, default="covenant_sc_query")
    parser.add_argument("--mode", choices=("prepare", "live", "offline"), default="prepare")
    parser.add_argument("--proxy", help="Optional HTTP proxy for dataset download only")
    parser.add_argument("--archive", type=Path, help="Import an already downloaded local archive")
    parser.add_argument("--strict", action="store_true", help="Return 2 if generated results need quality review")
    args = parser.parse_args(argv)
    cases = TypeAdapter(list[Case]).validate_json((ROOT / "eval/cases.json").read_text(encoding="utf-8"))
    case = next(item for item in cases if item.id == args.dataset)
    results = ROOT / "eval/results"
    results.mkdir(parents=True, exist_ok=True)
    summary_path = results / f"benchmark_{args.dataset}.json"
    summary = {"dataset": args.dataset, "mode": args.mode, "status": "started",
               "created_at": datetime.now(timezone.utc).isoformat(),
               "code_sha256": {name: sha256(ROOT / name) for name in (
                   "src/agent.py", "src/log_engine.py", "src/sigma_scanner.py", "src/prompts.py", "eval/run_eval.py"
               ) if (ROOT / name).exists()},
               "score_note": "Local proxy evaluation, not the official DataCon scoring implementation."}
    try:
        archive = args.archive or ROOT / "data/raw" / f"{args.dataset}-{DATASET_REVISION}.zip"
        if args.archive is None and not archive.exists():
            print(f"Downloading pinned OTRF dataset: {args.dataset}", flush=True)
            download_archive(DATASETS[args.dataset], archive, args.proxy)
        summary["source"] = {
            "url": DATASETS[args.dataset] if args.archive is None else None,
            "revision": DATASET_REVISION if args.archive is None else None,
            "archive": str(archive.resolve()), "archive_sha256": sha256(archive),
        }
        normalized = ROOT / case.log_path
        import_logs([str(archive), "--dataset", args.dataset, "--output", str(normalized)])
        with LogEngine(normalized) as engine:
            alert = resolve_alert(case, engine)
            alerts = SigmaScanner(ROOT / "data/sigma_rules").scan(engine)
            summary["ingestion"] = {
                "records": engine.record_count, "sigma_alerts": len(alerts),
                "distribution": engine.summarize_logs(limit=100),
                "anchor": alert.model_dump(mode="json"), "normalized_path": str(normalized),
                "normalized_sha256": sha256(normalized),
            }
        print(f"Ingested {summary['ingestion']['records']} records; {len(alerts)} alerts; anchor verified.", flush=True)
        summary["status"] = "prepared"
        if args.mode != "prepare":
            report_path = results / f"report_{case.id}.json"
            case = case.model_copy(update={"report_path": report_path})
            score = run_case(case, live=args.mode == "live")
            summary["score"] = asdict(score)
            summary["exact_attack_log_labels"] = case.expected_attack_log_ids is not None
            summary["status"] = "passed" if not score.issues else "needs_review"
            summary["artifacts"] = {
                "report": str(report_path), "markdown": str(report_path.with_suffix(".md")),
                "trace": str(report_path.with_suffix(".trace.json")),
            }
            print(f"Investigation {summary['status']}; local proxy score: {score.competition_score:.2f}/100", flush=True)
            for issue in score.issues:
                print(f"Quality: {issue}", flush=True)
        return 2 if args.strict and summary["status"] == "needs_review" else 0
    except Exception as exc:
        summary.update(status="failed", error_type=type(exc).__name__)
        failure_trace = results / f"report_{case.id}.trace.failure.json"
        if failure_trace.exists():
            summary['failure_trace'] = str(failure_trace)
        print(f"Benchmark failed: {type(exc).__name__}. Check dependencies, archive, and model configuration.", file=sys.stderr)
        return 1
    finally:
        summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"Benchmark manifest: {summary_path}", flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
