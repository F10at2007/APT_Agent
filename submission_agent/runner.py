"""DataCon contest entry point. All user data is read from the mounted index."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
import errno
import json
import os
from pathlib import Path
import sys
import tempfile
import time

from .agent import APTHunterAgent
from .detection import FALLBACK_SCORE, detect
from .gateway import BudgetPool, Gateway, env_float
from .log_engine import LogEngine
from .prediction import EvidenceNode, build_prediction, empty_prediction, validate_prediction
from .provenance import ProvenanceGraph
from .records import grouped_index
from .signals import PRECEDING_LOGIN, strong_signals


def contest_budget(scenario_count):
    default = min(19.0, max(1.0, round(scenario_count * 0.90, 2)))
    return env_float("AGENT_BUDGET_CNY", default, 20.0)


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
            if alert.row.log_id in strong_ids or (alert.score >= FALLBACK_SCORE and any(
                reason in alert.reasons for reason in ('audit log cleared', 'log removal or security settings change',
                    'web request containing command or traversal indicators')))
        ][:48]
        prediction_options["confirmed_tactics"] = {node.supporting_log_ids[0]: node.tactic_ids for node in fallback}
        prediction = build_prediction(engine, fallback, scores, index_ids, budget.check, **prediction_options)
        checkpoint(prediction)
        if gateway.models:
            agent = None
            try:
                graph = ProvenanceGraph(engine, alerts, budget.check)
                agent = APTHunterAgent(engine, gateway, budget, graph=graph, storylines=graph.storylines())
                nodes = agent.run(alerts, strong, retained=fallback,
                                  preceding_login_ids=prediction_options["preceding_login_ids"])
                if (nodes or agent.verifier_succeeded) and budget.remaining_time():
                    updated = build_prediction(
                        engine, nodes, scores, index_ids, budget.check, closed=True, **prediction_options,
                    )
                    checkpoint(updated)
                    prediction = updated
            except Exception as error:
                print(f"[runner] investigation_error={type(error).__name__}", file=sys.stderr)
            # A late timeout can leave the rule checkpoint as the final answer.
            if agent and agent.excluded_ids.intersection(prediction["physical_id_set"]):
                excluded = agent.excluded_ids
                prediction = {
                    "physical_id_set": [i for i in prediction["physical_id_set"] if i not in excluded],
                    "ta_physical_ids": {ta: kept for ta, ids in prediction["ta_physical_ids"].items()
                                        if (kept := [i for i in ids if i not in excluded])},
                }
                checkpoint(prediction)
    validate_prediction(prediction, index_ids)
    return prediction, count


def write_prediction(path, prediction):
    path.parent.mkdir(parents=True, exist_ok=True)
    content = json.dumps(prediction, ensure_ascii=False, indent=2) + "\n"
    temporary = None
    try:
        # Stage outside ANSWER_PATH. A standalone answer mount may cross filesystems.
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix=".apt-predict-",
                                         dir=path.parents[2], delete=False) as staged:
            temporary = Path(staged.name)
            staged.write(content)
        temporary.replace(path)
    except OSError as error:
        if error.errno not in {errno.EXDEV, errno.EACCES, errno.EPERM, errno.EROFS}:
            raise
        path.write_text(content, encoding="utf-8")
    finally:
        if temporary is not None:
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
    pool = BudgetPool(contest_budget(len(indexes)), env_float("AGENT_TIME_SECONDS", 3300, 3300),
                      scene_count=len(indexes))
    gateway = Gateway.from_env()
    try:
        concurrency = max(1, min(2, int(os.environ.get("AGENT_CONCURRENCY", "2"))))
    except ValueError:
        concurrency = 2
    concurrency = min(concurrency, len(indexes))

    def run_scenario(number, index):
        failures = 0
        name = index.parent.name
        budget = pool.allocate(len(indexes) - number, concurrency)
        started = time.monotonic()
        target = answer_root / name / "predict.json"
        saved = None

        def checkpoint(result):
            nonlocal saved
            write_prediction(target, result)
            saved = result

        try:
            # Replace any stale output before analysis. Save the rule result
            # before model calls so a platform timeout still leaves an answer.
            checkpoint(empty_prediction())
            budget.check()
            prediction, count = analyze(index, index.parent / "data", gateway, budget, checkpoint)
        except Exception as error:
            failures += 1
            print(f"[runner] scenario={name} error={type(error).__name__}", file=sys.stderr)
            prediction, count = saved or empty_prediction(), 0
        try:
            if prediction != saved:
                checkpoint(prediction)
        except OSError as error:
            failures += 1
            print(f"[runner] scenario={name} write_error={type(error).__name__}", file=sys.stderr)
        try:
            ready = saved is not None and json.loads(target.read_text(encoding="utf-8")) == saved
        except (OSError, ValueError):
            ready = False
        if not ready:
            failures += 1
            print(f"[runner] scenario={name} incomplete_output", file=sys.stderr)
        usage = budget.counters
        stages = {
            stage: {**(asdict(budget.stages[stage]) if stage in budget.stages else {}),
                    "seconds": round(seconds, 3), "errors": budget.stage_errors.get(stage, 0)}
            for stage, seconds in budget.stage_seconds.items()
        }
        model_tokens = {f"{stage}/{model}": [
            counts.prompt + counts.estimated_prompt,
            counts.completion + counts.estimated_completion,
        ] for (stage, model), counts in budget.model_usage.items()}
        print(
            f"[runner] scenario={name} indexed={count} predicted={len(prediction['physical_id_set'])} "
            f"seconds={time.monotonic() - started:.2f} calls={usage.calls} failed_calls={usage.failed_requests} "
            f"prompt_tokens={usage.prompt} completion_tokens={usage.completion} "
            f"estimated_prompt_tokens={usage.estimated_prompt} estimated_completion_tokens={usage.estimated_completion} "
            f"cost_cny={budget.spent:.6f} stages={json.dumps(stages, separators=(',', ':'))} "
            f"model_tokens={json.dumps(model_tokens, separators=(',', ':'))}",
            file=sys.stderr,
        )
        return failures, ready

    with ThreadPoolExecutor(max_workers=concurrency) as workers:
        jobs = [workers.submit(run_scenario, number, index) for number, index in enumerate(indexes)]
        outcomes = [job.result() for job in jobs]
    failures = sum(count for count, _ in outcomes)
    if all(ready for _, ready in outcomes):
        done.write_bytes(b"")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
