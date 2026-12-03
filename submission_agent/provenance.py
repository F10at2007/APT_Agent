"""Bounded attack subgraphs over a full, source-local process lifecycle index.

Edges describe observations, not verdicts. Model confirmation and multiple
supporting operations are required before a previously unknown chain is admitted.
"""
from collections import defaultdict, deque
from dataclasses import dataclass, field
import ipaddress
import json
import math
import re

from .corroboration import account, expand, flow_key
from .detection import Alert, INTERPRETER, RISKY_PARENT, basename, evaluate
from .log_engine import compact
from .signals import PACKAGE_CHILD

MAX_SEEDS = 192
MAX_CHAINS = 32
MAX_ACTORS = 12
MAX_NODES = 96
MATERIAL = frozenset({'credential_access', 'injection', 'persistence', 'defense_impairment'})
SENSITIVE = re.compile(r'(?:^|/)(?:etc/(?:shadow|gshadow)|[^/]*ntds\.dit|sam|security)$|/\.ssh/id_(?:rsa|ed25519)$', re.I)
STARTUP = re.compile(r'/etc/(?:cron|systemd/system|init\.d)/|/currentversion/run(?:once)?(?:/|$)|'
                     r'/control/session manager/bootexecute$|/lsa/authentication packages$|'
                     r'/services/[^/]+/(?:imagepath|servicedll)$', re.I)


def resource_key(value):
    value = value.replace('\\', '/').strip('"')
    return value.casefold() if re.match(r'^[a-zA-Z]:/', value) or value.lower().startswith(('hklm/', 'hku/')) else value


def same_account(first, second):
    if not account(first) or account(first) != account(second):
        return False
    qualified = lambda value: '\\' in value or '@' in value
    return first.casefold() == second.casefold() or not (qualified(first) and qualified(second))


def _key_sql(column):
    normal = f"replace(trim({column}, '\"'), chr(92), '/')"
    return f"CASE WHEN regexp_matches({normal}, '^[a-zA-Z]:/') THEN lower({normal}) ELSE {normal} END"


def script_execution(start, target):
    if not INTERPRETER.fullmatch(basename(start.image)):
        return False
    command = start.command.replace('\\', '/').strip()
    if re.match(r'^[a-zA-Z]:/', start.image):
        command, target = command.casefold(), target.casefold()
    executable = r'(?:"[^"]+"|[^\s"]+)'
    prefix = (r'(?:/[dsq]\s+)*/[ck]\s+' if basename(start.image) in {'cmd', 'cmd.exe'}
              else r'(?:(?:-file|-f|--file)\s+)?')
    return bool(re.match(rf'^{executable}\s+{prefix}"*{re.escape(target)}(?=$|["\s])', command))


@dataclass(frozen=True)
class Relation:
    source: str
    target: str
    kind: str


@dataclass
class AttackChain:
    chain_id: str
    rows: dict
    relations: list
    cues: dict
    actors: dict
    score: float
    admissible: bool
    truncated: bool = False
    supported_ids: set = field(default_factory=set)

    @property
    def evidence_ids(self):
        return set(self.rows)

    def anchors(self):
        selected = sorted(self.cues, key=lambda item: (-sum(cue[2] for cue in self.cues[item]), item))[:8]
        return [Alert(self.rows[item], max(6, int(self.score)),
                      tuple(sorted({cue[1] for cue in self.cues[item] if cue[1]})),
                      tuple('observed chain operation: ' + cue[0] for cue in self.cues[item])) for item in selected]

    def context(self, max_chars=14000):
        ordered = sorted(self.rows, key=lambda item: (item not in self.cues, self.rows[item].ts or 0, item))
        result = {'chain_id': self.chain_id, 'candidate_only': True, 'truncated': self.truncated,
                  'operations': [], 'relations': [],
                  'identity_note': 'A non-create identity anchor is a real observed operation; process creation was not observed.'}
        if len(json.dumps(result)) > max_chars:
            return None
        for record_id in ordered:
            row = {**compact(self.rows[record_id]), 'cues': [cue[0] for cue in self.cues.get(record_id, [])]}
            result['operations'].append(row)
            if len(json.dumps(result)) > max_chars * .8:
                result['operations'].pop()
                result['truncated'] = True
                break
        shown = {row['log_id'] for row in result['operations']}
        for edge in self.relations:
            if edge.source in shown and edge.target in shown:
                result['relations'].append({'source': edge.source, 'target': edge.target, 'kind': edge.kind})
                if len(json.dumps(result)) > max_chars:
                    result['relations'].pop()
                    result['truncated'] = True
                    break
        return result


def operation_cues(row):
    """Describe observable behavior, never a verdict from an executable's name."""
    result = []
    target = resource_key(row.target)
    if row.action == 'read' and SENSITIVE.search(target):
        result.append(('credential_access', 'TA0006', 4))
    if row.action == 'access_process' and basename(target) == 'lsass.exe':
        try:
            rights = int(row.detail, 0)
        except ValueError:
            rights = 0
        if rights & 0x10:
            result.append(('credential_access' if rights & 0x20 else 'process_memory_read', 'TA0006', 4 if rights & 0x20 else 2))
    if row.action == 'inject':
        result.append(('injection', 'TA0005', 5))
    if row.action in {'registry', 'file_write'} and STARTUP.search(target):
        result.append(('persistence', 'TA0003', 4))
    if row.action in {'task', 'service', 'wmi'}:
        result.append(('persistence', 'TA0003', 3))
    if row.action == 'clear_log':
        result.append(('defense_impairment', 'TA0112', 5))
    if row.action == 'file_write' and target and not re.search(r'/var/(?:log|run)/|\.log$', target, re.I):
        result.append(('file_output', '', 1))
    if row.action in {'flow', 'conn', 'ssl'}:
        try:
            address = ipaddress.ip_address(row.dst_ip)
            remote = not (address.is_loopback or address.is_link_local or address.is_unspecified) and row.src_ip != row.dst_ip
        except ValueError:
            remote = False
        if remote:
            result.append(('remote_contact', '', 1))
    if row.action == 'create' and RISKY_PARENT.fullmatch(basename(row.parent)) and INTERPRETER.fullmatch(basename(row.image)):
        result.append(('execution_boundary', 'TA0002', 3))
    if row.action in {'create', 'command', 'privileged_command'}:
        alert = evaluate(row, 1, 1)
        if 'encoded or indirect execution' in alert.reasons:
            result.append(('indirect_execution', 'TA0002', 2))
        if 'log removal or security settings change' in alert.reasons:
            result.append(('defense_impairment', 'TA0112' if 'TA0112' in alert.tactics else 'TA0005', 4))
    return result


class ProvenanceIndex:
    def __init__(self, engine):
        self.engine = engine
        self.chains = []
        self.stats = {}
        self._instance = {}

    def build(self, check_deadline=lambda: None):
        db = self.engine.db
        check_deadline()
        db.execute(f"""CREATE TEMP TABLE pg_lifecycle AS
            SELECT log_id, canonical_host, source_type, pid, ppid, ts, action, image, parent, command,
                   "user", session_id, logon_id, process_guid, {_key_sql('image')} AS image_key,
                   {_key_sql('parent')} AS parent_key,
                   lead(ts, 1, 'Infinity'::DOUBLE) OVER (
                       PARTITION BY canonical_host, source_type, pid ORDER BY ts, log_id) AS end_ts,
                   count(*) OVER (PARTITION BY canonical_host, source_type, pid, ts) AS simultaneous
            FROM logs WHERE action IN ('create','terminate') AND pid <> '' AND image <> ''
               AND canonical_host <> '' AND ts IS NOT NULL""")
        # A missing CREATE is not a reason to discard an explicitly identified
        # process. Use its first *observed operation*, never fabricate a start.
        # Only source-local, stable GUID groups with no lifecycle/session conflict
        # qualify; PID/image/time alone never recover an unobserved instance.
        db.execute(f"""CREATE TEMP TABLE pg_observed AS
            WITH groups AS (
                SELECT canonical_host, source_type, process_guid, min(ts) AS first_ts,
                       max(ts) AS last_ts
                FROM logs WHERE process_guid NOT IN ('','0','-','{{00000000-0000-0000-0000-000000000000}}')
                    AND pid <> '' AND image <> '' AND canonical_host <> '' AND ts IS NOT NULL
                    AND action NOT IN ('create','terminate','')
                GROUP BY canonical_host, source_type, process_guid
                HAVING count(DISTINCT pid) = 1 AND count(DISTINCT {_key_sql('image')}) = 1
                    AND count(DISTINCT nullif(session_id, '')) <= 1
                    AND count(DISTINCT nullif(logon_id, '')) <= 1
                    AND count(DISTINCT nullif(lower("user"), '')) <= 1
                    AND max(ts) - min(ts) <= 7200
            ) SELECT l.log_id, l.canonical_host, l.source_type, l.pid, l.ppid, l.ts, l.action,
                     l.image, l.parent, l.command, l."user", l.session_id, l.logon_id, l.process_guid,
                     {_key_sql('l.image')} AS image_key, {_key_sql('l.parent')} AS parent_key,
                     g.last_ts + 0.001 AS end_ts, 1::BIGINT AS simultaneous
            FROM groups g JOIN logs l ON l.canonical_host = g.canonical_host
                 AND l.source_type = g.source_type AND l.process_guid = g.process_guid AND l.ts = g.first_ts
            WHERE NOT EXISTS (SELECT 1 FROM pg_lifecycle p WHERE p.canonical_host = l.canonical_host
                AND p.source_type = l.source_type AND p.pid = l.pid
                AND ((p.ts BETWEEN g.first_ts AND g.last_ts)
                     OR (p.action = 'create' AND p.ts <= g.first_ts AND p.end_ts > g.first_ts)))
              AND NOT EXISTS (SELECT 1 FROM logs other WHERE other.canonical_host = l.canonical_host
                AND other.source_type = l.source_type AND other.pid = l.pid
                AND other.ts BETWEEN g.first_ts AND g.last_ts
                AND other.process_guid <> '' AND other.process_guid <> l.process_guid)
            QUALIFY count(*) OVER (PARTITION BY l.canonical_host, l.source_type, l.process_guid) = 1""")
        check_deadline()
        db.execute("""CREATE TEMP TABLE pg_instances AS
            SELECT *, count(*) OVER (PARTITION BY canonical_host, source_type, image_key, parent_key, command) AS frequency
            FROM (SELECT * FROM pg_lifecycle WHERE action = 'create' AND simultaneous = 1 AND ts < end_ts
                  UNION ALL SELECT * FROM pg_observed)""")
        db.execute(f"""CREATE TEMP TABLE pg_members AS
            SELECT l.log_id, p.log_id AS instance_id, l.ts, l.action, {_key_sql('l.target')} AS resource,
                   p.canonical_host, p.source_type
            FROM logs l ASOF JOIN pg_instances p ON l.canonical_host = p.canonical_host
                 AND l.source_type = p.source_type AND l.pid = p.pid AND l.ts >= p.ts
            WHERE l.ts < p.end_ts AND l.action <> 'terminate' AND {_key_sql('l.image')} = p.image_key
              AND (l.process_guid = '' OR p.process_guid = '' OR l.process_guid = p.process_guid)
              AND (l.session_id = '' OR p.session_id = '' OR l.session_id = p.session_id)
              AND (l.logon_id = '' OR p.logon_id = '' OR l.logon_id = p.logon_id)""")
        # Recovered intervals require the GUID on every member, including when
        # an intervening record omitted its identity.
        db.execute("""DELETE FROM pg_members WHERE instance_id IN (SELECT log_id FROM pg_observed)
            AND log_id IN (SELECT l.log_id FROM logs l JOIN pg_observed p ON l.canonical_host = p.canonical_host
                AND l.source_type = p.source_type AND l.pid = p.pid
                WHERE l.process_guid <> p.process_guid)""")
        check_deadline()
        db.execute("""CREATE TEMP TABLE pg_spawn AS
            SELECT c.log_id AS child, p.log_id AS parent
            FROM pg_instances c ASOF JOIN pg_instances p ON c.canonical_host = p.canonical_host
                 AND c.source_type = p.source_type AND c.ppid = p.pid AND c.ts >= p.ts
            WHERE c.ppid NOT IN ('','0','1') AND c.ts > p.ts AND c.ts < p.end_ts
                 AND c.parent_key = p.image_key AND c.log_id <> p.log_id AND c.action = 'create'
                 AND (c.session_id = '' OR p.session_id = '' OR c.session_id = p.session_id)
                 AND (c.logon_id = '' OR p.logon_id = '' OR c.logon_id = p.logon_id)""")
        db.execute("""CREATE TEMP TABLE pg_writes AS
            SELECT *, count(*) OVER (PARTITION BY canonical_host, source_type, resource, ts) AS competing
            FROM pg_members WHERE action = 'file_write' AND resource <> ''""")
        db.execute("""CREATE TEMP TABLE pg_consumers AS
            SELECT m.log_id, m.instance_id, m.ts, m.canonical_host, m.source_type,
                   CASE WHEN m.action = 'create' THEN p.image_key ELSE m.resource END AS resource,
                   CASE WHEN m.action = 'create' THEN 'write_exec'
                        WHEN m.action = 'module' THEN 'write_load' ELSE 'write_read' END AS kind
            FROM pg_members m JOIN pg_instances p ON m.instance_id = p.log_id
            WHERE m.action IN ('create','module','read')""")
        db.execute("""CREATE TEMP TABLE pg_artifacts AS
            SELECT w.log_id AS writer, c.log_id AS consumer, w.instance_id AS writer_instance,
                   c.instance_id AS consumer_instance, c.kind
            FROM pg_consumers c ASOF JOIN pg_writes w ON c.canonical_host = w.canonical_host
                 AND c.source_type = w.source_type AND c.resource = w.resource AND c.ts >= w.ts
            WHERE w.competing = 1 AND c.ts > w.ts AND c.ts <= w.ts + 1800 AND c.resource <> ''""")
        check_deadline()
        self.stats = dict(instances=db.execute('SELECT count(*) FROM pg_instances').fetchone()[0],
                          observed_instances=db.execute('SELECT count(*) FROM pg_observed').fetchone()[0],
                          assigned_events=db.execute('SELECT count(*) FROM pg_members').fetchone()[0],
                          spawn_edges=db.execute('SELECT count(*) FROM pg_spawn').fetchone()[0],
                          artifact_edges=db.execute('SELECT count(*) FROM pg_artifacts').fetchone()[0])
        self.stats['unbound_process_events'] = db.execute("""SELECT count(*) FROM logs l
            WHERE l.pid <> '' AND l.image <> '' AND l.action NOT IN ('create','terminate','')
              AND NOT EXISTS (SELECT 1 FROM pg_members m WHERE m.log_id = l.log_id)""").fetchone()[0]
        # Rank concrete operations before routine reads, then enforce bounded
        # per-action retrieval. The former first-six rule hid late operations.
        db.execute("""CREATE TEMP TABLE pg_operations AS
            SELECT m.*, CASE
                WHEN l.action IN ('inject','clear_log','access_process','task','service','wmi') THEN 4
                WHEN l.action = 'read' AND regexp_matches(lower(l.target), 'shadow|ntds\\.dit|/sam$|/security$|/\\.ssh/id_') THEN 4
                WHEN l.action IN ('registry','file_write') AND regexp_matches(lower(l.target),
                    'bootexecute|authentication packages|currentversion[\\\\/]run|systemd/system|/etc/cron|servicedll') THEN 4
                WHEN l.action = 'registry' THEN 3
                WHEN l.action IN ('file_write','flow','create') THEN 2 ELSE 0 END AS priority
            FROM pg_members m JOIN logs l ON m.log_id = l.log_id""")
        self.chains = self.discover(check_deadline)
        self.stats['chains'] = len(self.chains)
        self.stats['independent_candidates'] = sum(chain.admissible for chain in self.chains)
        return self

    def instance_for(self, record_id):
        if record_id not in self._instance:
            rows = self.engine.db.execute('SELECT instance_id FROM pg_members WHERE log_id = ?', [record_id]).fetchall()
            self._instance[record_id] = rows[0][0] if len(rows) == 1 else None
        return self._instance[record_id]

    def discover(self, check_deadline):
        # Multi-channel retrieval over the full index; not the old top-420 alert list.
        candidates = self.engine.db.execute("""WITH possible AS (
            SELECT m.instance_id, l.log_id, p.canonical_host, p.source_type, p.frequency, l.action, l.ts
            FROM pg_members m JOIN logs l ON m.log_id = l.log_id JOIN pg_instances p ON m.instance_id = p.log_id
            WHERE l.action IN ('inject','clear_log','task','service','wmi')
               OR (l.action = 'access_process' AND lower(l.target) LIKE '%lsass.exe')
               OR (l.action = 'read' AND regexp_matches(lower(l.target), 'shadow|ntds\\.dit|/sam$|/security$|/\\.ssh/id_'))
               OR (l.action IN ('registry','file_write') AND regexp_matches(lower(l.target),
                   'bootexecute|authentication packages|currentversion[\\\\/]run|systemd/system|/etc/cron|servicedll'))
            UNION ALL
            SELECT a.consumer_instance, a.consumer, p.canonical_host, p.source_type, p.frequency, 'artifact', p.ts
            FROM pg_artifacts a JOIN pg_instances p ON a.consumer_instance = p.log_id
            WHERE a.kind IN ('write_exec','write_load')
        ), ranked AS (
            SELECT *, row_number() OVER (PARTITION BY canonical_host, source_type, action
                ORDER BY frequency, ts, log_id) AS channel_rank,
                count(*) OVER (PARTITION BY canonical_host, source_type, action) AS channel_total FROM possible
        ) SELECT instance_id, log_id, channel_total FROM ranked WHERE channel_rank <= 12
          ORDER BY channel_rank, frequency, canonical_host, source_type, action, ts, log_id LIMIT ?""", [MAX_SEEDS + 1]).fetchall()
        self.stats['seed_limit_reached'] = len(candidates) > MAX_SEEDS
        self.stats['seed_events'] = min(len(candidates), MAX_SEEDS)
        self.stats['channel_limit_reached'] = any(item[2] > 12 for item in candidates)
        result = {}
        seeds = defaultdict(set)
        for instance_id, record_id, _ in candidates[:MAX_SEEDS]:
            seeds[instance_id].add(record_id)
        for instance_id, record_ids in seeds.items():
            check_deadline()
            chain = self.neighborhood(instance_id, record_ids, check_deadline)
            if not chain.cues:
                continue
            signature = tuple(sorted(chain.cues))
            if signature not in result or chain.score > result[signature].score:
                result[signature] = chain
        ordered = sorted(result.values(), key=lambda chain: (-chain.admissible, -chain.score, chain.chain_id))
        self.stats['chain_limit_reached'] = len(ordered) > MAX_CHAINS
        return ordered[:MAX_CHAINS]

    def neighborhood(self, instance_id, seed_id, check_deadline):
        actors = {instance_id}
        frontier = {instance_id}
        links = []
        truncated = False
        for _ in range(3):
            check_deadline()
            if not frontier:
                break
            additions = set()
            spawned = self.engine.db.execute(
                'SELECT parent, child FROM pg_spawn WHERE parent IN (SELECT unnest(?::VARCHAR[])) LIMIT 33',
                [sorted(frontier)]).fetchall()
            if len(spawned) <= 32:
                for parent, child in spawned:
                    if len(actors | additions) < MAX_ACTORS:
                        links.append(Relation(parent, child, 'spawn'))
                        additions.add(child)
                    else:
                        truncated = True
            else:
                truncated = True
            artifacts = self.engine.db.execute("""SELECT writer, consumer, writer_instance, consumer_instance, kind
                FROM pg_artifacts WHERE writer_instance IN (SELECT unnest(?::VARCHAR[]))
                  OR consumer_instance IN (SELECT unnest(?::VARCHAR[])) LIMIT 33""",
                [sorted(frontier), sorted(frontier)]).fetchall()
            if len(artifacts) <= 32:
                for writer, consumer, first, second, kind in artifacts:
                    if len(actors | additions | {first, second}) <= MAX_ACTORS:
                        additions.update((first, second))
                        links.append(Relation(writer, consumer, kind))
                    else:
                        truncated = True
            else:
                truncated = True
            frontier = additions - actors
            actors.update(additions)
        # Verified creation mirrors are the only cross-sensor process bridge.
        starts = self.engine.by_ids(actors)
        for start in starts:
            if start.action == 'create':
                self._incoming_handoff(start, actors, links, check_deadline)
        for start in starts:
            check_deadline()
            for mirror in expand(self.engine, start):
                if mirror.action == 'create' and self.instance_for(mirror.log_id) and len(actors) < MAX_ACTORS:
                    actors.add(mirror.log_id)
                    links.append(Relation(start.log_id, mirror.log_id, 'same_instance'))
        check_deadline()
        # Parents explain a spawn; they do not open all their unrelated siblings.
        parents = self.engine.db.execute(
            'SELECT parent, child FROM pg_spawn WHERE child IN (SELECT unnest(?::VARCHAR[])) LIMIT 24',
            [sorted(actors)]).fetchall()
        for parent, child in parents:
            links.append(Relation(parent, child, 'spawn'))
        seed_ids = {seed_id} if isinstance(seed_id, str) else set(seed_id)
        required = {*seed_ids, *actors, *(edge.source for edge in links), *(edge.target for edge in links)}
        rows = {row.log_id: row for row in self.engine.by_ids(required)}
        selected = self.engine.db.execute("""SELECT m.log_id FROM pg_operations m JOIN logs l ON m.log_id = l.log_id
            WHERE m.instance_id IN (SELECT unnest(?::VARCHAR[]))
              AND l.action IN ('create','read','file_write','registry','inject','access_process','flow','task','service','wmi','clear_log')
            QUALIFY row_number() OVER (PARTITION BY m.instance_id, l.action ORDER BY m.priority DESC, l.ts, l.log_id) <= 6
            ORDER BY m.priority DESC, l.ts, l.log_id LIMIT ?""", [sorted(actors), MAX_NODES + 1]).fetchall()
        if len(selected) > MAX_NODES:
            truncated = True
        rows.update((row.log_id, row) for row in self.engine.by_ids([item[0] for item in selected[:MAX_NODES]]))
        for write in list(rows.values()):
            if write.action != 'file_write' or not re.search(r'\.(?:ps1|cmd|bat|vbs|js|sh|py|pl)$', write.target, re.I):
                continue
            check_deadline()
            candidates = self.engine.select(
                """action = 'create' AND canonical_host = ? AND source_type = ? AND ts > ? AND ts <= ?
                   AND contains(replace(lower(command), chr(92), '/'), ?)""",
                [write.canonical_host, write.source_type, write.ts, write.ts + 1800, resource_key(write.target).casefold()], 9)
            if len(candidates) == 9:
                truncated = True
                continue
            for consumer in candidates:
                if (script_execution(consumer, resource_key(write.target))
                        and self.instance_for(consumer.log_id) and len(rows) < MAX_NODES
                        and len(actors | {consumer.log_id}) <= MAX_ACTORS):
                    version = self.engine.db.execute("""SELECT log_id FROM pg_writes WHERE canonical_host = ?
                        AND source_type = ? AND resource = ? AND ts >= ? AND ts < ? LIMIT 2""",
                        [write.canonical_host, write.source_type, resource_key(write.target), write.ts, consumer.ts]).fetchall()
                    if len(version) != 1 or version[0][0] != write.log_id:
                        continue
                    rows[consumer.log_id] = consumer
                    actors.add(consumer.log_id)
                    links.append(Relation(write.log_id, consumer.log_id, 'write_exec'))
                    effects = self.engine.db.execute("""SELECT log_id FROM pg_members WHERE instance_id = ?
                        AND action IN ('read','flow','file_write','inject','clear_log','registry') ORDER BY ts, log_id LIMIT 12""",
                        [consumer.log_id]).fetchall()
                    rows.update((row.log_id, row) for row in self.engine.by_ids([item[0] for item in effects]))
        for flow in [row for row in list(rows.values()) if row.action == 'flow'][:6]:
            check_deadline()
            for observed in expand(self.engine, flow):
                if len(rows) < MAX_NODES:
                    rows[observed.log_id] = observed
                    links.append(Relation(flow.log_id, observed.log_id, 'same_flow'))
            targets = self._remote_handoff(flow, rows, links, check_deadline)
            for target in targets:
                if len(actors) >= MAX_ACTORS and target.log_id not in actors:
                    truncated = True
                    continue
                actors.add(target.log_id)
                effects = self.engine.db.execute("""SELECT log_id FROM pg_operations WHERE instance_id = ?
                    QUALIFY row_number() OVER (PARTITION BY action ORDER BY priority DESC, ts, log_id) <= 6
                    ORDER BY priority DESC, ts, log_id LIMIT 25""", [target.log_id]).fetchall()
                for effect in self.engine.by_ids([item[0] for item in effects]):
                    if len(rows) < MAX_NODES:
                        rows[effect.log_id] = effect
                    else:
                        truncated = True
        if len(rows) > MAX_NODES:
            keep = sorted(rows, key=lambda key: (key not in required, rows[key].ts or 0, key))[:MAX_NODES]
            rows = {key: rows[key] for key in keep}
            truncated = True
        links = [edge for edge in links if edge.source in rows and edge.target in rows]
        cues = {key: operation_cues(row) for key, row in rows.items()}
        for edge in links:
            if edge.kind in {'write_exec', 'write_load'} and edge.source in rows and edge.target in rows:
                tactic = 'TA0002' if edge.kind == 'write_exec' else 'TA0005'
                cues[edge.target].append(('staged_execution', tactic, 3))
        cues = {key: value for key, value in cues.items() if value}
        actor_alias = {key: key for key in actors}
        def canonical(key):
            while actor_alias.get(key, key) != key:
                key = actor_alias[key]
            return key
        for edge in links:
            if edge.kind == 'same_instance':
                a, b = canonical(edge.source), canonical(edge.target)
                actor_alias[max(a, b)] = min(a, b)
        timelines = defaultdict(set)
        for record_id in rows:
            actor = self.instance_for(record_id)
            if actor and actor in rows and actor != record_id:
                links.append(Relation(actor, record_id, 'instance_operation'))
            if actor:
                timelines[canonical(actor)].add(record_id)
        for edge in list(links):
            if edge.kind == 'spawn' and edge.source in actors:
                preceding = [item for item in timelines[canonical(edge.source)]
                             if rows[item].ts is not None and rows[item].ts < rows[edge.target].ts]
                if preceding:
                    before = max(preceding, key=lambda item: (rows[item].ts, item))
                    links.append(Relation(before, edge.target, 'operation_spawn'))
        for timeline in timelines.values():
            ordered = sorted(timeline, key=lambda item: (rows[item].ts or 0, rows[item].action != 'create', item))
            for before, after in zip(ordered, ordered[1:]):
                if rows[before].ts < rows[after].ts:
                    links.append(Relation(before, after, 'instance_sequence'))
        links = list(dict.fromkeys(edge for edge in links if edge.source in rows and edge.target in rows))
        frequencies = dict(self.engine.db.execute(
            'SELECT log_id, frequency FROM pg_instances WHERE log_id IN (SELECT unnest(?::VARCHAR[]))',
            [sorted(actors)]).fetchall())
        rare = any(value <= 3 for value in frequencies.values())
        installer = any(PACKAGE_CHILD.fullmatch(basename(rows[key].image)) for key in actors if key in rows)
        adjacency = defaultdict(set)
        for edge in links:
            if edge.kind not in {'same_instance', 'same_flow'}:
                adjacency[edge.source].add(edge.target)
        supported = set()
        qualified = False
        closure = {}
        for root in rows:
            reached, queue = {root}, deque([root])
            while queue:
                for target in adjacency[queue.popleft()]:
                    if target not in reached:
                        reached.add(target)
                        queue.append(target)
            closure[root] = reached
        for root in cues:
            reached = {item for item in closure[root]
                       if rows[root].ts <= rows[item].ts <= rows[root].ts + 7200}
            observed = reached & cues.keys()
            families = {cue[0] for item in observed for cue in cues[item]}
            material = {item for item in observed if any(cue[0] in MATERIAL for cue in cues[item])}
            material_families = families & MATERIAL
            types = {rows[item].action for item in observed}
            outputs = {item for item in observed if any(cue[0] == 'file_output' for cue in cues[item])}
            contacts = {item for item in observed if any(cue[0] == 'remote_contact' for cue in cues[item])}
            access_stage_send = any(out in closure[secret] and contact in closure[out]
                                    for secret in material for out in outputs for contact in contacts)
            related_bridge = any(edge.kind in {'write_exec','write_load'} and edge.source in reached
                                 and any(secret in closure[edge.target] or edge.source in closure[secret] for secret in material)
                                 for edge in links)
            stage_contact = any(edge.kind == 'write_exec' and edge.source in reached
                                and any(contact in closure[edge.target] for contact in contacts)
                                for edge in links)
            valid = (
                (len(material) >= 2 and len(material_families) >= 2 and len(types) >= 2)
                or (bool(material) and len(types) >= 3 and (access_stage_send or related_bridge))
                or (stage_contact and len(types) >= 3 and
                    ('execution_boundary' in families or (rare and 'file_output' in families))))
            if valid:
                qualified = True
                supported.update(reached)
        # Creation anchors identify reached instances but do not open unrelated siblings.
        supported.update(self.instance_for(item) for item in list(supported) if self.instance_for(item) in rows)
        supported.update(edge.target for edge in links if edge.kind == 'same_flow' and edge.source in supported)
        families = {cue[0] for values in cues.values() for cue in values}
        score = sum(max(cue[2] for values in cues.values() for cue in values if cue[0] == family) for family in families)
        score += min(2, math.log1p(len(links))) + int(rare) - 2 * int(installer)
        chain_id = 'graph-' + min(actors)
        return AttackChain(chain_id, rows, links, cues, frequencies, score, qualified, truncated, supported)

    def _incoming_handoff(self, start, actors, links, check_deadline):
        """Follow an authenticated remote execution back to its sending instance.

        Session identity is only a search key; _remote_handoff rechecks the full
        five-tuple, unique login and account before accepting any relation.
        """
        if not start.session_id and not start.logon_id:
            return
        logins = self.engine.select("""action = 'login' AND canonical_host = ? AND ts BETWEEN ? AND ?
            AND ((? <> '' AND session_id = ?) OR (? <> '' AND logon_id = ?))""",
            [start.canonical_host, start.ts - 120, start.ts, start.session_id, start.session_id,
             start.logon_id, start.logon_id], 9)
        if len(logins) != 1 or not same_account(start.user, logins[0].user):
            return
        login = logins[0]
        peers = self.engine.select("""action = 'flow' AND canonical_host = ? AND src_ip = ?
            AND ts BETWEEN ? AND ?""", [start.canonical_host, login.src_ip, login.ts - 30, login.ts + 5], 9)
        if len(peers) == 9:
            return
        for peer in peers:
            network = flow_key(peer)
            if not network:
                continue
            flows = self.engine.select("""action = 'flow' AND canonical_host <> ? AND src_ip = ?
                AND src_port = ? AND dst_ip = ? AND dst_port = ? AND protocol = ? AND ts BETWEEN ? AND ?""",
                [start.canonical_host, *network, peer.ts - 5, peer.ts + 5], 3)
            if len(flows) != 1:
                continue
            flow = flows[0]
            evidence, edges = {}, []
            targets = self._remote_handoff(flow, evidence, edges, check_deadline)
            actor = self.instance_for(flow.log_id)
            if actor and any(target.log_id == start.log_id for target in targets) and len(actors) < MAX_ACTORS:
                actors.add(actor)
                links.extend(edges)

    def _remote_handoff(self, flow, rows, links, check_deadline):
        network = flow_key(flow)
        if not network or not account(flow.user):
            return []
        peers = self.engine.select(
            """action = 'flow' AND canonical_host <> ? AND source_type IN ('ecar','sysmon')
               AND src_ip = ? AND src_port = ? AND dst_ip = ? AND dst_port = ? AND protocol = ?
               AND ts BETWEEN ? AND ?""",
            [flow.canonical_host, *network, flow.ts - 5, flow.ts + 5], 3)
        hosts = {peer.canonical_host for peer in peers}
        if len(hosts) != 1 or len(peers) == 3:
            return []
        host = next(iter(hosts))
        logins = self.engine.select(
            """action = 'login' AND canonical_host = ? AND src_ip = ? AND ts BETWEEN ? AND ?""",
            [host, flow.src_ip, flow.ts - 5, flow.ts + 30], 9)
        logins = [login for login in logins if same_account(login.user, flow.user)
                  and any(value not in {'','0','997','998','999','-'} for value in (login.session_id, login.logon_id))]
        if len(logins) != 1:
            return []
        login = logins[0]
        check_deadline()
        targets = self.engine.select(
            """action = 'create' AND canonical_host = ? AND ts >= ? AND ts <= ?
               AND ((? NOT IN ('','0','997','998','999','-') AND session_id = ?)
                 OR (? NOT IN ('','0','997','998','999','-') AND logon_id = ?))""",
            [host, login.ts, login.ts + 120, login.session_id, login.session_id, login.logon_id, login.logon_id], 9)
        if len(targets) == 9:
            return []
        targets = [target for target in targets if same_account(target.user, login.user)
                   and all(not (getattr(target, key) and getattr(login, key)
                                and getattr(target, key) != getattr(login, key))
                           for key in ('session_id', 'logon_id'))]
        for item in [*peers, login, *targets]:
            if len(rows) < MAX_NODES:
                rows[item.log_id] = item
        if login.log_id in rows:
            links.append(Relation(flow.log_id, login.log_id, 'authenticated_handoff'))
        for target in targets:
            if target.log_id in rows and login.log_id in rows:
                links.append(Relation(login.log_id, target.log_id, 'logon_execution'))
        return [target for target in targets if self.instance_for(target.log_id) == target.log_id]

    def confirmed_ids(self, nodes):
        proposed = {item for node in nodes if node.confidence == 'high' for item in node.supporting_log_ids}
        admitted = set()
        for chain in self.chains:
            if not chain.admissible:
                continue
            cited = proposed & chain.cues.keys() & chain.supported_ids
            # Two different observed operations, not two copies of a sensor record.
            actions = {chain.rows[item].action for item in cited}
            families = {cue[0] for item in cited for cue in chain.cues[item]}
            decisive = bool(families & (MATERIAL | {'staged_execution'}))
            if decisive and len(cited) >= 2 and len(actions) >= 2 and len(families) >= 2:
                admitted.update(chain.supported_ids)
        return admitted

    def tactics_for(self, record_id):
        result = set()
        for chain in self.chains:
            if not chain.admissible or record_id not in chain.supported_ids:
                continue
            result.update(cue[1] for cue in chain.cues.get(record_id, []) if cue[1])
            row = chain.rows[record_id]
            if row.action == 'create':
                result.add('TA0002')
            if row.action == 'file_write':
                owner = self.instance_for(record_id)
                if any(self.instance_for(item) == owner and chain.rows[item].ts <= row.ts
                       and any(cue[0] == 'credential_access' for cue in chain.cues[item])
                       for item in chain.cues.keys() & chain.supported_ids):
                    result.update(('TA0006', 'TA0009'))
        return result
