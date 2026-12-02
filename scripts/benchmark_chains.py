"""Fixed, labelled stress fixtures for candidate retrieval (not contest scores).

No gold is passed to the graph. No model or log commands are executed. Seeds
vary identities, interleaving, and benign background; this is NOT external data.
"""
import argparse
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import random
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from submission_agent.log_engine import LogEngine, ROW_VALUES
from submission_agent.provenance import ProvenanceIndex
from submission_agent.records import LogRecord


def fixture(seed, mode, background=600):
    rng = random.Random(seed)
    rows, steps = [], []
    base = 10000 + seed * 100

    def add(key, offset, **fields):
        row = LogRecord(f'{seed}-{mode}-{key}', 'host/ecar.json', len(rows) + 1,
                        fields.pop('source_type', 'ecar'),
                        canonical_host=fields.pop('canonical_host', 'host'), ts=base + offset, **fields)
        rows.append(row)
        return row.log_id

    # Hundreds of benign operations share timestamps, images, hosts and PIDs
    # across sensors, but never identities. They are not removed before inference.
    for i in range(background // 3):
        pid = str(1000 + i)
        image = '/usr/bin/worker' + str(i % 7)
        host = 'host' if i % 2 else 'neighbor'
        for j, action in enumerate(('create', 'read', 'flow')):
            add(f'bg-{i}-{j}', rng.randint(0, 100) + j, canonical_host=host,
                pid=pid, image=image, action=action, target='/srv/data/catalog',
                src_ip='10.2.0.2', dst_ip='10.2.0.3', src_port=str(20000 + i), dst_port='443', protocol='tcp')

    for branch in range(2):
        pid = str(30 + branch)
        image = '/opt/task-' + str(rng.randrange(100000))
        guid = f'instance-{seed}-{branch}'
        fields = dict(pid=pid, image=image, process_guid=guid, user='alice' + str(branch), session_id='17')
        prefix = f'attack-{branch}-'
        if mode not in {'missing_start', 'guid_conflict', 'missing_identity'}:
            add(prefix + 'start', branch, action='create', **fields)
        # Make high-value operations occur after the old six-per-action cap.
        if mode == 'late_operation':
            for i in range(10):
                add(prefix + f'normal-read-{i}', 2 + i, action='read', target='/srv/data/catalog', **fields)
        read = add(prefix + 'read', 20 + branch, action='read', target='/etc/shadow', **fields)
        if mode == 'pid_reuse':
            add(prefix + 'stop', 22 + branch, action='terminate', **fields)
            fields['process_guid'] = guid + '-reused'
            add(prefix + 'restart', 23 + branch, action='create', **fields)
        if mode == 'guid_conflict':
            fields['session_id'] = 'different'
        if mode == 'missing_identity':
            rows[-1].process_guid = ''
            fields['process_guid'] = ''
        stage = add(prefix + 'stage', 30 + branch, action='file_write', target='/tmp/package-' + str(branch), **fields)
        send = add(prefix + 'send', 40 + branch, action='flow', src_ip='10.1.1.2', dst_ip='203.0.113.9',
                   src_port=str(41000 + branch), dst_port='443', protocol='tcp', **fields)
        if mode == 'handoff':
            # Only the remote host has the final material operation. A chain
            # requires a flow, login and matching remote execution session.
            rows[-3].target = '/srv/data/catalog'
            remote = dict(canonical_host='remote', pid=str(80 + branch), image='/opt/remote',
                          user='alice' + str(branch), session_id=str(21 + branch))
            add(prefix + 'peer', 40 + branch, canonical_host='remote', action='flow', src_ip='10.1.1.2',
                dst_ip='203.0.113.9', src_port=str(41000 + branch), dst_port='443', protocol='tcp')
            add(prefix + 'login', 42 + branch, canonical_host='remote', action='login', user='alice' + str(branch),
                session_id=str(21 + branch), src_ip='10.1.1.2')
            add(prefix + 'remote-start', 44 + branch, action='create', **remote)
            secret = add(prefix + 'secret', 46 + branch, action='read', target='/etc/shadow', **remote)
            add(prefix + 'remote-write', 47 + branch, action='file_write', target='/tmp/dump', **remote)
            remote_send = add(prefix + 'remote-send', 48 + branch, action='flow', src_ip='203.0.113.9',
                              dst_ip='198.51.100.2', src_port='49000', dst_port='443', protocol='tcp', **remote)
            steps.append({stage, send, secret, remote_send})
        elif mode not in {'pid_reuse', 'guid_conflict', 'missing_identity'}:
            steps.append({read, stage, send})
    rng.shuffle(rows)
    return rows, steps


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--seeds', type=int, default=3)
    args = parser.parse_args()
    reports = []
    for seed in range(args.seeds):
        for mode in ('complete', 'missing_start', 'late_operation', 'pid_reuse', 'guid_conflict', 'missing_identity', 'handoff'):
            rows, gold_steps = fixture(seed, mode)
            fingerprint = hashlib.sha256(json.dumps([asdict(r) for r in rows], sort_keys=True).encode()).hexdigest()
            started = time.monotonic()
            with LogEngine(ROOT) as engine:
                engine._insert([ROW_VALUES(r) for r in rows])
                graph = ProvenanceIndex(engine).build()
                candidates = [c for c in graph.chains if c.admissible]
                retrieved = set().union(*(c.supported_ids for c in candidates))
                gold = set().union(*gold_steps)
                report = dict(seed=seed, mode=mode, events=len(rows), sha256=fingerprint,
                              seconds=round(time.monotonic() - started, 4), candidates=len(candidates),
                              gold_operations=len(gold), retrieved_gold=len(retrieved & gold),
                              complete_chains=sum(any(step <= c.supported_ids for c in candidates) for step in gold_steps),
                              gold_chains=len(gold_steps), negative_candidate_count=len(candidates) if not gold else 0,
                              context_operations=sum(len(c.rows) for c in candidates), stats=graph.stats)
            reports.append(report)
            print(json.dumps({k: v for k, v in report.items() if k not in {'stats', 'sha256'}}), flush=True)
    result = dict(kind='synthetic candidate-retrieval stress benchmark; no model or contest score',
                  reports=reports, total_gold_operations=sum(r['gold_operations'] for r in reports),
                  retrieved_gold=sum(r['retrieved_gold'] for r in reports),
                  complete_chains=sum(r['complete_chains'] for r in reports),
                  gold_chains=sum(r['gold_chains'] for r in reports),
                  negative_candidate_count=sum(r['negative_candidate_count'] for r in reports))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2), encoding='utf-8')


if __name__ == '__main__':
    main()
