"""Bounded causal evidence graph built from scene-local indexed observations."""
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
import re
import json
from ipaddress import ip_address
from math import sqrt
from itertools import zip_longest

from .corroboration import lookup
from .log_engine import INVALID_LOGON_IDS

from .detection import COMMAND_ACTIONS, INTERPRETER, UNUSUAL_PATH, basename, external, path
from .log_engine import compact, ROUTINE_DEV_BINS


STRONG_EDGES = {'write_exec', 'cross_pid_write_load', 'writable_sideload'}
ENTRY = {'login', 'explicit_login', 'session_open'}
COPY = re.compile(r"""(?:^|[\s;&|"'])(?:copy|move|xcopy|cp|mv|copy-item|move-item)\s+(.+)""", re.I)


def command_paths(command):
    match = COPY.search(command)
    if not match:
        return ()
    tokens = re.findall(r"""("[^"]+"|'[^']+'|[^\s;&|]+)""", match[1].strip().rstrip('"') if command.endswith('""') else match[1])
    return [path(t) for t in tokens if not t.startswith('-') and ('/' in t or chr(92) in t)
            and not re.fullmatch(r'/\w', t)]


@dataclass
class StorylineSubgraph:
    ids: list[str]
    edges: list[tuple[str, str, str]]
    score: float
    tactics: tuple[str, ...]
    category: str = "overall"


class ProvenanceGraph:
    def __init__(self, engine, alerts, check=lambda: None):
        self.engine = engine
        self.rows = {}
        self.edges = defaultdict(list)
        self._edge_set = set()
        self.rarity = {}
        self.alerts = {a.row.log_id: a for a in alerts}
        # Include the full timeline; cutting off the earliest rows systematically
        # loses incidents occurring later in a scene.
        actions = (
            "'create','terminate','login','login_failed','explicit_login','session_open','command',"
            "'privileged_command','file_write','module','driver_load','flow','conn','http','dns','ssl',"
            "'files','x509','share','pipe','service','task','registry','inject','access_process','read',"
            "'script_block','clear_log','wmi','timestomp','ad_access','kerberos','account_change',"
            "'file_delete','scheduled_command','file_stream','priv_login'"
        )
        total = engine.fetch_all(f"SELECT count(*) FROM logs WHERE ts IS NOT NULL AND action IN ({actions})")[0][0]
        rows = engine.select(f"ts IS NOT NULL AND action IN ({actions})", [], total)
        rows.extend(a.row for a in alerts if a.row.ts is not None)
        rows = sorted({r.log_id: r for r in rows}.values(), key=lambda r: (r.ts, r.log_id))
        self.rows = {r.log_id: r for r in rows}
        counts = Counter()
        sessions_by_image, hosts_by_image = defaultdict(set), defaultdict(set)
        for row in rows:
            image = path(row.image)
            if row.action == 'create' and image:
                counts[image] += 1
                sessions_by_image[image].add((row.canonical_host, row.session_id or row.logon_id or row.user))
                hosts_by_image[image].add(row.canonical_host)
        self._mirrors = {}
        self.session_keys = {}
        last_seen = {}
        refs = {}
        login_counts = {(host, ip, user): count for host, ip, user, count in engine.fetch_all('''
            SELECT canonical_host, src_ip, lower("user"), count(*) FROM logs
            WHERE action IN ('login','explicit_login') GROUP BY 1,2,3''')}
        share_counts = {(host, ip, path(target)): count for host, ip, target, count in engine.fetch_all('''
            SELECT canonical_host, src_ip, lower(target), count(*) FROM logs
            WHERE action='share' GROUP BY 1,2,3''')}
        from .signals import PACKAGE_CHILD, executes
        process, identity, writes, sessions, flows, last_command = {}, {}, {}, {}, {}, {}
        failures = defaultdict(lambda: deque(maxlen=5))
        observations = defaultdict(lambda: deque(maxlen=4))
        host_ips = defaultdict(set)
        for row in rows:
            if not row.canonical_host:
                continue
            if row.action == 'flow' and row.source_type == 'ecar' and row.src_ip:
                host_ips[row.canonical_host].add(row.src_ip)
            if row.source_type in {'security','sysmon'}:
                raw = json.loads(row.raw_msg) if row.raw_msg.startswith('{') else {}
                local = raw.get('LocalAddress') or raw.get('LocalIp')
                if row.action=='flow':
                    initiated = str(raw.get('Initiated','')).casefold()
                    if initiated in {'true','false'}:
                        local = row.src_ip if initiated=='true' else row.dst_ip
                    elif row.source_type=='sysmon' and not raw and row.src_ip:
                        local = row.src_ip
                if local:
                    host_ips[row.canonical_host].add(local)
            elif row.source_type=='zeek_http' and row.dst_ip:
                raw = json.loads(row.raw_msg) if row.raw_msg.startswith('{') else {}
                if raw.get('host'):
                    host_ips[row.canonical_host].add(row.dst_ip)
            elif row.source_type=='zeek_dns' and row.target:
                raw = json.loads(row.raw_msg) if row.raw_msg.startswith('{') else {}
                for address in raw.get('answers',[]):
                    try:
                        host_ips[row.target.casefold().rstrip('.')].add(str(ip_address(address)))
                    except ValueError:
                        continue
        for n, row in enumerate(rows):
            if n % 1024 == 0:
                check()
            host, ts = row.canonical_host, row.ts
            relation_keys = []
            for uid in [row.network_uid, *(row.network_links or [])]:
                if uid:
                    relation_keys.append(('network_uid', uid))
            for uid in [row.file_uid, *(row.file_links or [])]:
                if uid:
                    relation_keys.append(('file_uid', uid))
            if row.action in {'flow', 'conn', 'ssl', 'http'} and all((row.src_ip, row.dst_ip, row.src_port, row.dst_port)):
                relation_keys.append(('endpoint', row.src_ip, row.src_port, row.dst_ip, row.dst_port))
            for key in dict.fromkeys(relation_keys):
                previous = next((prior for prior in reversed(observations[key])
                                 if prior.source_type != row.source_type and ts - prior.ts <= 600), None)
                if previous:
                    self.add(previous, row, 'observation')
                observations[key].append(row)
            image = path(row.image)
            pkey = (host, row.source_type, row.pid)
            self.rarity[row.log_id] = (0, 0, 0, 0)
            if row.action == 'create' and image:
                ns = len(sessions_by_image[image])
                self.rarity[row.log_id] = (1/ns, ns, len(hosts_by_image[image]), counts[image])
            elif host and row.pid and (start := process.get(pkey)) and ts - start.ts <= 86400:
                if not image or image == path(start.image):
                    self.rarity[row.log_id] = self.rarity[start.log_id]
            if not host:
                continue
            session = next((v for v in (row.session_id, row.logon_id) if v and v not in INVALID_LOGON_IDS), '')
            user = row.user.casefold()
            if session:
                self.session_keys[row.log_id] = (host, 'explicit', session)
            elif user and user not in {'-', 'system', 'local system'}:
                last, group = last_seen.get((host,user), (ts,0))
                group += ts-last > 1800 or row.action in ENTRY
                self.session_keys[row.log_id] = (host, user, group)
                last_seen[host,user] = ts, group
            if row.action == 'create':
                parent = process.get((host, row.source_type, row.ppid)) if row.ppid else None
                if parent and ts - parent.ts <= 86400 and (not row.parent or path(parent.image) == path(row.parent)):
                    self.add(parent, row, 'process')
                for key in (row.actor_id,):
                    parent = identity.get((host, row.source_type, key)) if key else None
                    if parent and ts - parent.ts <= 86400:
                        self.add(parent, row, 'process')
                if row.pid:
                    process[pkey] = row
                for key in (row.object_id, row.process_guid):
                    if key:
                        identity[(host, row.source_type, key)] = row
            elif row.action == 'terminate':
                start = process.pop(pkey, None)
                if start and ts - start.ts <= 86400 and (not row.image or path(start.image) == path(row.image)):
                    self.add(start, row, 'termination')
                    for identifier in (start.object_id, start.process_guid):
                        if identifier and identity.get((host, row.source_type, identifier)) is start:
                            identity.pop((host, row.source_type, identifier), None)
            else:
                parent = process.get(pkey) if row.pid else None
                if parent and ts - parent.ts <= 86400 and (not row.image or path(parent.image) == path(row.image)):
                    self.add(parent, row, 'effect')
            target = path(row.target)
            if row.action in {'command','privileged_command','script_block'} or (row.action=='create' and INTERPRETER.fullmatch(basename(row.image))):
                for name in command_paths(row.command):
                    refs[host,name] = row
            if row.action == 'file_write' and (ref := refs.get((host,target))) and ts-ref.ts <= 300:
                self.add(ref,row,'command_file_ref')
            if row.action == 'file_write' and target and not target.endswith(('.log', '.tmp', '.cache')) and not PACKAGE_CHILD.fullmatch(basename(row.image)):
                writes[(host, target)] = row
            elif row.action=='read' and (write := writes.get((host,target))) and ts-write.ts <= 3600:
                self.add(write,row,'write_read')
            elif row.action in {'create', 'module', 'driver_load'}:
                target = path(row.image if row.action == 'create' else row.target)
                write = writes.get((host, target))
                if write and 0 <= ts - write.ts <= 3600:
                    kind = 'cross_pid_write_load' if row.action in {'module','driver_load'} and write.pid and row.pid and write.pid != row.pid else 'write_exec'
                    self.add(write, row, kind)
                if row.action == 'create' and INTERPRETER.fullmatch(basename(row.image)) and row.command:
                    for token in row.command.replace('\\', '/').replace('"', ' ').replace("'", ' ').split():
                        script = writes.get((host, path(token)))
                        if script and ts - script.ts <= 3600 and executes(row, path(token)):
                            self.add(script, row, 'write_exec')
            keys = [(host, 'session', session)] if session else []
            user_key = (host, 'user', user) if user and user not in {'-', 'system', 'local system'} else None
            if user_key and (not session or row.action in ENTRY):
                keys.append(user_key)
            for key in keys:
                if row.action in ENTRY:
                    sessions[key] = row
                    last_command.pop(key, None)
                    continue
                is_command = row.action in COMMAND_ACTIONS - {'create', 'service', 'task'}
                entry = sessions.get(key)
                if key[1] == 'session':
                    if entry and ts - entry.ts <= 7200:
                        self.add(entry, row, 'session')
                elif entry and ts - entry.ts <= (1200 if is_command else 120):
                    if sum(e[2] == 'session_user_window' for e in self.edges[entry.log_id]) < 25:
                        self.add(entry, row, 'session_user_window')
                if is_command:
                    previous = last_command.get(key)
                    if previous and ts - previous.ts <= 600:
                        self.add(previous, row, 'session_command')
                    last_command[key] = row
            if row.action in {'flow','conn','http'} and row.src_ip and row.dst_ip:
                # Keep the latest observation per endpoint pair and sensor host.
                pair = flows.setdefault((row.src_ip, row.dst_ip), {})
                pair[row.canonical_host] = row
            if row.action == 'login_failed' and row.src_ip:
                failures[(host, row.src_ip, row.user.casefold())].append(ts)
            if row.action in {'login','explicit_login','share','pipe','service','task'} and row.src_ip:
                # Source IP must be an observed destination or source endpoint; never infer host ownership from names.
                risky = (row.action in {'service','task','pipe'} or
                         (row.action == 'share' and basename(row.target) in {'admin$', 'c$', 'ipc$'} and share_counts.get((host,row.src_ip,path(row.target)), 0) <= 4) or
                         (row.action in {'login','explicit_login'} and (external(row.src_ip) or login_counts.get((host,row.src_ip,row.user.lower()), 0) <= 3
                            or (len(failures[(host,row.src_ip,row.user.casefold())]) >= 5
                                and ts - failures[(host,row.src_ip,row.user.casefold())][0] <= 300))))
                if not risky:
                    continue
                matches = [flow for dst in host_ips[host] for sensor, flow in flows.get((row.src_ip, dst), {}).items()
                           if sensor != host and 0 <= ts - flow.ts <= 60]
                for flow in sorted(matches, key=lambda flow: (-flow.ts, flow.log_id))[:3]:
                    self.add(flow, row, 'lateral')
        for row in rows:
            if row.action != 'create' or not UNUSUAL_PATH.search(path(row.image)) or PACKAGE_CHILD.fullmatch(basename(row.parent)):
                continue
            related = self.edges.get(row.log_id, ())
            children = [self.rows[b] for a, b, kind in related if a == row.log_id and kind == 'process'
                        and INTERPRETER.fullmatch(basename(self.rows[b].image))]
            modules = [self.rows[b] for a, b, kind in related if a == row.log_id and kind == 'effect'
                       and self.rows[b].action == 'module'
                       and path(self.rows[b].target).rpartition('/')[0] == path(row.image).rpartition('/')[0]]
            if children:
                for module in modules:
                    self.add(row, module, 'writable_sideload')

    def add(self, a, b, kind):
        if a.log_id != b.log_id and a.ts <= b.ts:
            edge = (a.log_id, b.log_id, kind)
            if edge not in self._edge_set:
                self._edge_set.add(edge)
                self.edges[a.log_id].append(edge)
                self.edges[b.log_id].append(edge)

    def expand(self, ids, direction='both', hops=2, limit=60):
        visited = {i for i in ids if i in self.rows}
        frontier = set(visited)
        selected = set()
        for _ in range(max(0, min(4, hops))):
            nxt = set()
            for node in sorted(frontier):
                def priority(edge):
                    other = edge[0] if edge[1] == node else edge[1]
                    return (edge[2] in {'observation','termination'}, edge[2] not in STRONG_EDGES | {'command_file_ref','write_read'}, -(self.alerts[other].score if other in self.alerts else 0),
                            -self.rarity.get(other, (0,))[0], other)
                observations = terminations = 0
                for edge in sorted(self.edges[node], key=priority):
                    a, b, _ = edge
                    if edge[2] == 'termination':
                        terminations += 1
                        if terminations > 1:
                            continue
                    if edge[2] == 'observation':
                        observations += 1
                        if observations > 2:
                            continue
                    if (direction == 'up' and node != b) or (direction == 'down' and node != a):
                        continue
                    other = a if node == b else b
                    if len(visited) < limit or other in visited:
                        selected.add(edge)
                        if other not in visited:
                            nxt.add(other)
                            visited.add(other)
            frontier = nxt
        return sorted(visited, key=lambda i: (self.rows[i].ts, i)), sorted(selected)

    def novel_images(self, ids):
        groups = defaultdict(set)
        for i in ids:
            row = self.rows[i]
            if (row.action == 'create' and self.rarity[i][1] == 1 and i in self.session_keys
                    and basename(row.image) not in ROUTINE_DEV_BINS):
                groups[self.session_keys[i]].add(path(row.image))
        return max(map(len, groups.values()), default=0)

    def _ordered_nodes(self, ids, edges):
        endpoints = {i for a,b,k in edges if k in STRONG_EDGES or k == 'command_file_ref' for i in (a,b)}
        # Include the producing/consuming processes and their directly observed effects.
        processes = {i for i in endpoints if self.rows[i].action=='create'}
        processes.update(a for a,b,k in edges if b in endpoints and k=='effect')
        processes.update({b for a,b,k in edges if a in processes and k=='process'})
        causal = processes | {b for a,b,k in edges if a in processes and k in {'termination','effect'}}
        def priority(i):
            row = self.rows[i]
            novel = row.action=='create' and self.rarity[i][1]==1
            return (i not in endpoints, i not in causal, not novel, row.action not in ENTRY,
                    -(self.alerts[i].score if i in self.alerts else 0), row.ts, i)
        # Keep physical endpoints intact when truncating the incident. Within each
        # tier, a new action/process is more informative than another module load.
        groups = defaultdict(list)
        for i in sorted(ids,key=priority):
            row = self.rows[i]
            tier = (i not in endpoints, i not in causal,
                    i not in self.alerts and row.action not in ENTRY and
                    not (row.action=='create' and self.rarity[i][1]==1))
            groups[tier].append(i)
        ordered = []
        for tier in sorted(groups):
            group = groups[tier]
            steps = defaultdict(list)
            for i in group:
                row = self.rows[i]
                steps[row.action,path(row.image),row.pid].append(i)
            ordered.extend(i for level in zip_longest(*steps.values()) for i in level if i)
        return ordered

    def storylines(self, limit=10):
        if not self.rows or not limit:
            return []
        edge_counts = Counter(k for _,_,k in self._edge_set)
        strong = sorted((e for e in self._edge_set if e[2] in STRONG_EDGES or e[2]=='command_file_ref'),
                        key=lambda e: (edge_counts[e[2]], e))
        target_counts = Counter((r.canonical_host,r.action,path(r.target)) for r in self.rows.values()
                                if r.action in {'service','task','pipe'})
        self.high_lateral = {b for _,b,k in self._edge_set if k=='lateral'
                             and self.rows[b].action in {'service','task','pipe'}
                             and target_counts[(self.rows[b].canonical_host,self.rows[b].action,path(self.rows[b].target))] <= 3}
        rare = defaultdict(list)
        for i,key in self.session_keys.items():
            if self.novel_images([i]):
                rare[key].append(i)
        entries = {key:i for i,key in self.session_keys.items() if self.rows[i].action in ENTRY}
        seed_groups = [([entries[key]] if key in entries else []) + ids for key,ids in rare.items()]
        semantic = sorted(self.alerts,key=lambda i:(-self.alerts[i].score,i))
        seeds = list(dict.fromkeys([i for e in strong[:150] for i in e[:2]] + [b for a,b,k in sorted(self._edge_set) if k=="lateral"] + semantic[:150]
                                   + sorted(self.rows,key=lambda i:(-self.rarity[i][0],i))[:150]))
        incidents = []
        for group in seed_groups + [[i] for i in seeds]:
            group = list(dict.fromkeys(group))[:80]
            ids, edges = self.expand(group,hops=4,limit=80)
            if len(ids) < 2 and not any(i in self.alerts and self.alerts[i].score >= 6 for i in ids):
                continue
            nodes = set(ids)
            # Seed coordinates define the incident; a high-degree neighbor cannot join unrelated sessions.
            host = self.rows[group[0]].canonical_host
            keys = {self.session_keys[i] for i in group if i in self.session_keys}
            ts = self.rows[group[0]].ts
            neighbors = {j for i in group for a,b,k in self.edges[i] if k not in {'observation','termination'}
                         for j in (a,b)}
            matches = [item for item in incidents if host and item[0]==host and
                       (keys & item[1] or (item[2]-1800 <= ts <= item[3]+1800 and neighbors & item[4])
                        or len(nodes & item[4]) >= .7*min(len(nodes),len(item[4])))]
            lo = hi = ts
            for incident in matches:
                _, prior_keys, first, last, prior = incident
                keys.update(prior_keys)
                lo,hi = min(lo,first),max(hi,last)
                nodes.update(prior)
                incidents.remove(incident)
            incidents.append((host,keys,lo,hi,nodes))
        ranked = []
        for _,_,_,_,nodes in incidents:
            edges = {e for i in nodes for e in self.edges[i] if e[0] in nodes and e[1] in nodes}
            ids = self._ordered_nodes(nodes,edges)[:80]
            kept = set(ids)
            edges = sorted(e for e in edges if e[0] in kept and e[1] in kept)
            tactics = tuple(sorted({t for i in ids if i in self.alerts for t in self.alerts[i].tactics}))
            kinds = {e[2] for e in edges}
            structure = sum(18/sqrt(edge_counts[k]) for k in kinds & (STRONG_EDGES|{'lateral','command_file_ref'}))
            novel = self.novel_images(ids)
            novelty = (min(5,novel)*3 + 4*any(self.rows[i].action in ENTRY for i in ids)) if novel>=2 else 0
            semantic = max((self.alerts[i].score for i in ids if i in self.alerts),default=0)
            ranked.append(StorylineSubgraph(ids,edges,round(2*len(tactics)+structure+novelty+semantic,2),tactics))
        ranked.sort(key=lambda s:(-s.score,s.ids[0]))
        pools = {'overall':ranked,'network':[s for s in ranked if 'TA0011' in s.tactics or any(
            e[2]=='lateral' for e in s.edges)],'novel_session':sorted((s for s in ranked if self.novel_images(s.ids)),key=lambda s:(self.novel_images(s.ids)<2,-s.score))}
        chosen,used = [],set()
        # Assign scarce specialist candidates first, then emit each round in presentation order.
        while len(chosen)<limit:
            batch = {}
            for category in ('novel_session','network','overall'):
                story = next((s for s in pools[category] if id(s) not in used),None)
                if story:
                    used.add(id(story))
                    story.category = category
                    batch[category] = story
            if not batch:
                break
            chosen.extend(batch[k] for k in ('overall','network','novel_session') if k in batch)
        return chosen[:limit]

    def describe(self, story):
        nodes, owners = [], {}
        for i in self._ordered_nodes(story.ids,story.edges):
            if i in owners:
                continue
            row = self.rows[i]
            if i not in self._mirrors:
                self._mirrors[i] = [m.log_id for m in lookup(self.engine,row) if m.log_id in self.rows]
            mirrors = [m for m in self._mirrors[i] if m not in owners]
            for physical in [i,*mirrors]:
                owners[physical] = i
            node = {'log_id':i, 'ts':row.ts, 'host':row.canonical_host, 'action':row.action}
            for key in ('source_type','user','image','command','target','src_ip','dst_ip'):
                if value := getattr(row,key):
                    node[key] = value[:100]
            if mirrors:
                node['mirror_ids'] = mirrors
            if self.rarity[i][1]:
                node['image_sessions'] = self.rarity[i][1]
            nodes.append(node)
            if len(nodes)==12:
                break
        edges = sorted({(owners[a],owners[b],k) for a,b,k in story.edges
                        if a in owners and b in owners and owners[a]!=owners[b]},
                       key=lambda e:(e[2] not in STRONG_EDGES,e))[:16]
        return {'category':story.category,'score':story.score,'tactics':story.tactics,'nodes':nodes,'edges':edges}
