"""Explicit event-set metrics, with unknown labels exposed rather than assumed benign."""

from __future__ import annotations

from dataclasses import asdict, dataclass

from pydantic import Field, model_validator

from src.schema import AttackChainReport, LogRecord, NonEmptyStr, StrictModel, parse_timestamp


class EvidenceStep(StrictModel):
    name: NonEmptyStr
    log_ids: list[NonEmptyStr] = Field(min_length=1)


class EvidenceLabels(StrictModel):
    policy: NonEmptyStr
    provenance: NonEmptyStr
    positive_ids: list[NonEmptyStr]
    negative_ids: list[NonEmptyStr]
    unknown_ids: list[NonEmptyStr]
    steps: list[EvidenceStep]

    @model_validator(mode='after')
    def disjoint(self):
        partitions = [set(self.positive_ids), set(self.negative_ids), set(self.unknown_ids)]
        if any(len(values) != len(set(values)) for values in (self.positive_ids, self.negative_ids, self.unknown_ids)):
            raise ValueError('duplicate label IDs')
        if any(partitions[i] & partitions[j] for i in range(3) for j in range(i)):
            raise ValueError('label partitions overlap')
        if any(set(step.log_ids) - partitions[0] for step in self.steps):
            raise ValueError('steps must reference positive labels')
        return self


@dataclass
class EvidenceScore:
    true_positive: int
    false_positive: int
    false_negative: int
    unknown_predictions: int
    fabricated_predictions: int
    precision_known: float
    precision_lower_bound: float
    recall_labelled: float
    f1_known: float
    labelled_fraction: float
    step_coverage: float
    exact_labels: bool
    incorrect_coordinate_nodes: int


def score_evidence(report: AttackChainReport, records: dict[str, LogRecord], labels: EvidenceLabels) -> dict:
    positive, negative, unknown = map(set, (labels.positive_ids, labels.negative_ids, labels.unknown_ids))
    if positive | negative | unknown != records.keys():
        raise ValueError('Every input record must be explicitly positive, negative, or unknown')
    predicted = {key for node in report.timeline for key in node.supporting_log_ids}
    valid = set()
    invalid_nodes = 0
    for node in report.timeline:
        anchored = any(key in records and records[key].host == node.host
                       and parse_timestamp(records[key].timestamp) == parse_timestamp(node.timestamp)
                       for key in node.supporting_log_ids)
        if anchored:
            valid.update(node.supporting_log_ids)
        else:
            invalid_nodes += 1
    tp = len(valid & positive)
    fabricated = len(predicted - records.keys())
    fp = len(predicted & negative) + fabricated + len((predicted & positive) - valid)
    fn = len(positive) - tp
    uncertain = len(predicted & unknown)
    precision = tp / (tp + fp) if tp + fp else float(not positive)
    lower = tp / len(predicted) if predicted else float(not positive)
    recall = tp / len(positive) if positive else 1.0
    return asdict(EvidenceScore(
        tp, fp, fn, uncertain, fabricated, precision, lower, recall,
        2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else 1.0,
        len(positive | negative) / max(len(records), 1),
        sum(bool(valid & set(step.log_ids)) for step in labels.steps) / len(labels.steps) if labels.steps else 1.0,
        not unknown, invalid_nodes,
    ))
