"""Coverage-oriented investigation planning and a shared, bounded task budget."""
from dataclasses import dataclass


@dataclass
class Investigation:
    kind: str
    payload: object


def plan_investigations(rule_clusters, chains, strong_ids, budget):
    maximum = min(12, max(4, int(budget.cap / 0.08)))
    # A fraction of a 21-scene deadline cannot fund twelve multi-round tasks.
    # Keep useful time per task; an exhausted scene should schedule nothing.
    maximum = min(maximum, max(0, int(budget.remaining_time(True) / 20)))
    graph, covered, per_host = [], set(strong_ids), {}
    remaining = [chain for chain in chains if chain.admissible
                 and len((chain.cues.keys() & chain.supported_ids) - strong_ids) >= 2]
    while remaining and len(graph) < maximum - min(2, len(rule_clusters)):
        remaining.sort(key=lambda chain: (
            per_host.get(chain.rows[next(iter(chain.cues))].canonical_host, 0), -chain.score, chain.chain_id))
        chain = remaining.pop(0)
        if len(set(chain.cues) - covered) < 2:
            continue
        graph.append(Investigation('causal_chain', chain))
        covered.update(chain.cues)
        host = chain.rows[next(iter(chain.cues))].canonical_host
        per_host[host] = per_host.get(host, 0) + 1
    rules = [Investigation('rule_cluster', cluster) for cluster in rule_clusters]
    tasks = []
    while (graph or rules) and len(tasks) < maximum:
        if graph:
            tasks.append(graph.pop(0))
        if rules and len(tasks) < maximum:
            tasks.append(rules.pop(0))
    return tasks


class InvestigationBudget:
    def __init__(self, parent, remaining):
        self.parent, self.pool, self.counters = parent, parent.pool, parent.counters
        self.cap = max(0, parent.cap - parent.spent) / remaining
        self.spent = 0
        self.deadline = self.pool.clock() + parent.remaining_time(True) / remaining

    def remaining_time(self, model=False):
        return max(0, min(self.parent.remaining_time(model), self.deadline - self.pool.clock()))

    def check(self):
        self.parent.check()
        if not self.remaining_time():
            raise TimeoutError('Investigation budget expired')

    def admits(self, cost):
        return self.parent.admits(cost) and cost <= self.cap - self.spent and self.remaining_time(True) > 1

    def charge(self, model, prompt, completion, measured):
        self.parent.charge(model, prompt, completion, measured)
        self.spent += model.cost(prompt, completion)
