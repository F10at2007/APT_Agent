"""DataCon contest entry point. All user data is read from the mounted index."""
import json
import os
from pathlib import Path
import sys
import time

from .agent import APTHunterAgent
from .detection import FALLBACK_SCORE, detect
from .gateway import BudgetPool, Gateway, contest_budget, env_float
from .log_engine import LogEngine
from .investigation import InvestigationBudget, plan_investigations
from .merging import merge_prediction
from .orchestrator import cluster_alerts
from .prediction import EvidenceNode, build_prediction, empty_prediction, validate_prediction
from .provenance import ProvenanceIndex
from .records import grouped_index
from .signals import PRECEDING_LOGIN, strong_signals
from .semantic import SemanticDiscovery, merge_direct
from .tactic_review import TacticReviewer


def analyze(index_path, data_dir, gateway, budget, checkpoint=lambda prediction: None):
    grouped = grouped_index(index_path, data_dir)
    index_ids = {item for positions in grouped.values() for item in positions.values()}
    with LogEngine(data_dir) as engine:
        engine.load(grouped, budget.check)
        count = sum(map(len, grouped.values()))
        del grouped
        alerts = detect(engine, budget.check)
        strong = strong_signals(engine, alerts, budget.check)
        by_id = {alert.row.log_id: alert for alert in alerts}
        by_id.update((alert.row.log_id, alert) for alert in strong)
        alerts = sorted(by_id.values(), key=lambda alert: (-alert.score, alert.row.log_id))
        scores = {alert.row.log_id: alert.score for alert in alerts}
        strong_ids = {alert.row.log_id for alert in strong}
        prediction_options = {
            "c2_signal_ids": {alert.row.log_id for alert in strong if alert.tactics == ("TA0011",)},
            "preceding_login_ids": {alert.row.log_id for alert in strong if PRECEDING_LOGIN in alert.reasons},
        }
        fallback = [
            EvidenceNode([alert.row.log_id], list(alert.tactics), "high")
            for alert in alerts
            if alert.row.log_id in strong_ids or (
                alert.score >= FALLBACK_SCORE and any(
                    reason in alert.reasons for reason in (
                        "audit log cleared", "log removal or security settings change",
                        "web request containing command or traversal indicators",
                    )
                )
            )
        ][:48]
        prediction = build_prediction(engine, fallback, scores, index_ids, budget.check, **prediction_options)
        baseline = prediction
        checkpoint(prediction)
        provenance = None
        try:
            provenance = ProvenanceIndex(engine).build(budget.check)
            print('[provenance] ' + json.dumps(provenance.stats, sort_keys=True), file=sys.stderr)
        except Exception as error:
            print(f'[runner] provenance_error={type(error).__name__}', file=sys.stderr)
        if gateway.models:
            nodes = []
            direct_nodes = []
            if os.environ.get('AGENT_TRACK', 'A').upper() == 'B':
                # Reserve half the remaining scene time/cost for independent
                # discovery. Accepted events do not become legacy trusted roots.
                discovery = SemanticDiscovery(engine, gateway, InvestigationBudget(budget, 2))
                try:
                    direct_nodes = discovery.discover(set(baseline['physical_id_set']))
                    prediction = merge_direct(prediction, direct_nodes, index_ids)
                    checkpoint(prediction)
                except Exception as error:
                    print(f'[semantic] error={type(error).__name__}', file=sys.stderr)
                print('[semantic] ' + json.dumps(discovery.stats, sort_keys=True), file=sys.stderr)
            all_clusters = cluster_alerts(alerts, max_clusters=4)
            strong_clusters = [c for c in all_clusters if any(a.row.log_id in strong_ids for a in c)]
            selected_clusters = (strong_clusters + [c for c in all_clusters if c not in strong_clusters and c[0].score >= 6])[:4]
            tasks = plan_investigations(selected_clusters, provenance.chains if provenance is not None else [], strong_ids, budget)
            print(f"[investigations] rule={sum(task.kind == 'rule_cluster' for task in tasks)} "
                  f"graph={sum(task.kind == 'causal_chain' for task in tasks)}", file=sys.stderr)
            for task_number, task in enumerate(tasks):
                if budget.remaining_time(True) <= 1:
                    break
                task_budget = InvestigationBudget(budget, len(tasks) - task_number)
                agent = APTHunterAgent(engine, gateway, task_budget)
                if os.environ.get('AGENT_TRACK', 'A').upper() == 'B':
                    agent.max_steps = 3
                agent.provenance = provenance
                try:
                    if task.kind == 'causal_chain':
                        nodes.extend(agent.investigate_chain(task.payload))
                    else:
                        nodes.extend(agent.investigate(task.payload))
                except TimeoutError:
                    continue
                except Exception as error:
                    # One malformed model response must not erase rule evidence
                    # or prevent a different cluster from being investigated.
                    print(f"[runner] investigation_error={type(error).__name__}", file=sys.stderr)
                    continue
                if nodes and budget.remaining_time():
                    try:
                        updated = merge_prediction(
                            engine, nodes, baseline, scores, index_ids, budget.check, provenance=provenance, **prediction_options,
                        )
                    except (TimeoutError, ValueError):
                        break
                    prediction = merge_direct(updated, direct_nodes, index_ids)
                    checkpoint(prediction)
            if (os.environ.get('AGENT_TACTIC_REVIEW', '0').strip().lower() in {'1', 'true', 'yes'}
                    and nodes and set(prediction['physical_id_set']) - set(baseline['physical_id_set'])):
                try:
                    reviewed = TacticReviewer(engine, gateway, budget).review(prediction, baseline, index_ids)
                    if reviewed is not prediction:
                        prediction = reviewed
                        checkpoint(prediction)
                except Exception as error:
                    # An optional tactic review cannot discard the accepted evidence checkpoint.
                    print(f'[runner] tactic_review_error={type(error).__name__}', file=sys.stderr)
    validate_prediction(prediction, index_ids)
    return prediction, count


def write_prediction(path, prediction):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".json.tmp")
    try:
        temporary.write_text(json.dumps(prediction, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def main():
    raw_answer = os.environ.get("ANSWER_PATH", "").strip()
    raw_data = os.environ.get("DATA_PATH", "").strip()
    if not raw_answer or not raw_data:
        print("[runner] ANSWER_PATH and DATA_PATH are required", file=sys.stderr)
        return 1
    answer_root, data_root = Path(raw_answer).resolve(), Path(raw_data).resolve()
    if data_root == answer_root or data_root in answer_root.parents or answer_root in data_root.parents:
        print("[runner] DATA_PATH and ANSWER_PATH must be disjoint", file=sys.stderr)
        return 1
    answer_root.mkdir(parents=True, exist_ok=True)
    done = answer_root / "done.txt"
    done.unlink(missing_ok=True)
    indexes = sorted(data_root.glob("*/Label_Index.json"))
    if not indexes:
        print("[runner] No indexed scenarios", file=sys.stderr)
        return 1
    try:
        cap = contest_budget()
    except ValueError as error:
        print(f"[runner] {error}", file=sys.stderr)
        return 1
    pool = BudgetPool(cap, env_float("AGENT_TIME_SECONDS", 3300, 3300))
    gateway = Gateway.from_env()
    failures = 0
    for number, index in enumerate(indexes):
        name = index.parent.name
        budget = pool.allocate(len(indexes) - number)
        started = time.monotonic()
        target = answer_root / name / "predict.json"
        saved = [empty_prediction()]

        def checkpoint(result):
            write_prediction(target, result)
            saved[0] = result

        try:
            # Replace any stale output before analysis. Save the rule result
            # before model calls so a platform timeout still leaves an answer.
            checkpoint(empty_prediction())
            budget.check()
            prediction, count = analyze(index, index.parent / "data", gateway, budget, checkpoint)
        except Exception as error:
            failures += 1
            print(f"[runner] scenario={name} error={type(error).__name__}", file=sys.stderr)
            prediction, count = saved[0], 0
        try:
            write_prediction(target, prediction)
        except OSError as error:
            failures += 1
            print(f"[runner] scenario={name} write_error={type(error).__name__}", file=sys.stderr)
        usage = budget.counters
        print(
            f"[runner] scenario={name} indexed={count} predicted={len(prediction['physical_id_set'])} "
            f"seconds={time.monotonic() - started:.2f} calls={usage.calls} failed_calls={usage.failed_requests} "
            f"prompt_tokens={usage.prompt} completion_tokens={usage.completion} "
            f"estimated_prompt_tokens={usage.estimated_prompt} estimated_completion_tokens={usage.estimated_completion} "
            f"truncated_responses={usage.truncated_responses} "
            f"cost_cny={budget.spent:.6f}",
            file=sys.stderr,
        )
    done.write_bytes(b"")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
