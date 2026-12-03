"""Offline provenance diagnostics. No model calls, target execution, or labels in inference."""
import argparse
from collections import Counter
import hashlib
import inspect
import json
from pathlib import Path
import sys
import time
import zipfile

sys.path.append(str(Path(__file__).resolve().parents[1]))
from submission_agent.log_engine import LogEngine, ROW_VALUES
from submission_agent.provenance import ProvenanceIndex, operation_cues
from submission_agent.records import LogRecord, grouped_index, norm, windows


def summarize(engine, name, graph_type=ProvenanceIndex):
    started = time.monotonic()
    graph = graph_type(engine).build()
    return dict(name=name, graph_seconds=round(time.monotonic() - started, 3), stats=graph.stats,
                candidates=[dict(id=chain.chain_id, admissible=chain.admissible, score=round(chain.score, 3),
                                 truncated=chain.truncated, nodes=len(chain.rows), actors=len(chain.actors),
                                 supported_ids=sorted(chain.supported_ids),
                                 operations={item: [cue[0] for cue in values] for item, values in chain.cues.items()})
                            for chain in graph.chains])


def external(archive, graph_type=ProvenanceIndex):
    """Translate OTRF's flat Windows event JSON to the existing Windows parser schema.

    Original endpoint events alone establish lifecycles; never invent process starts.
    No event-level gold is available here, so these counts are not precision/recall.
    """
    started = time.monotonic()
    with LogEngine(Path('.')) as engine, zipfile.ZipFile(archive) as fixture:
        rows = []
        for file_number, item in enumerate(fixture.infolist()):
            if item.is_dir():
                continue
            with fixture.open(item) as stream:
                for number, line in enumerate(stream, 1):
                    data = json.loads(line)
                    channel = data.get('Channel', '')
                    source = 'sysmon' if 'Sysmon' in channel else 'security'
                    adapted = {**data, 'System.Computer': data.get('Hostname', ''),
                               'System.TimeCreated': data.get('UtcTime') or data.get('@timestamp'),
                               'System.EventID': data.get('EventID', '')}
                    if 'SourceProcessId' in data:
                        adapted['ProcessId'] = data['SourceProcessId']
                    if 'SourceProcessGUID' in data:
                        adapted['SourceProcessGuid'] = data['SourceProcessGUID']
                    row = LogRecord(f'pr-external-{file_number}-{number}', item.filename, number, source)
                    windows(row, adapted)
                    row.canonical_host = norm(row.host)
                    rows.append(row)
        engine._insert([ROW_VALUES(row) for row in rows])
        report = summarize(engine, 'OTRF/' + archive.stem, graph_type)
        report.update(sha256=hashlib.sha256(archive.read_bytes()).hexdigest(), events=len(rows),
                      actions=dict(Counter(row.action for row in rows)),
                      sensitive_memory_or_credential_observations=sum(
                          any(cue[0] in {'credential_access', 'process_memory_read'} for cue in operation_cues(row)) for row in rows),
                      limitation='No event-level gold or live model confirmation; counts are graph coverage, not detection accuracy.')
        report['total_seconds'] = round(time.monotonic() - started, 3)
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-root', type=Path)
    parser.add_argument('--external-zip', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--baseline-image', type=Path)
    args = parser.parse_args()
    if args.baseline_image:
        from benchmark_chains import archived_graph
        graph_type, source_hash = archived_graph(args.baseline_image)
    else:
        graph_type = ProvenanceIndex
        source_hash = hashlib.sha256(Path(inspect.getfile(ProvenanceIndex)).read_bytes()).hexdigest()
    reports = []
    if args.data_root:
        for index in sorted(args.data_root.glob('*/Label_Index.json')):
            started = time.monotonic()
            with LogEngine(index.parent / 'data') as engine:
                engine.load(grouped_index(index, index.parent / 'data'), lambda: None)
                report = summarize(engine, index.parent.name, graph_type)
                report['events'] = engine.db.execute('SELECT count(*) FROM logs').fetchone()[0]
            report['total_seconds'] = round(time.monotonic() - started, 3)
            print(json.dumps({key: value for key, value in report.items() if key != 'candidates'}), flush=True)
            reports.append(report)
    if args.external_zip:
        report = external(args.external_zip, graph_type)
        print(json.dumps({key: value for key, value in report.items() if key != 'candidates'}), flush=True)
        reports.append(report)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(dict(mode='offline graph diagnostics; no model confirmation or score claims',
                                          graph_source_sha256=source_hash,
                                          reports=reports), indent=2), encoding='utf-8')


if __name__ == '__main__':
    main()
