"""Deterministic scoring for blinded single-Agent versus multi-Agent runs."""

from __future__ import annotations

from dataclasses import dataclass
from itertools import combinations
from statistics import mean, median
from typing import Iterable

from .models import Decision, Severity


TRUTH_WEIGHTS = {
    Severity.CRITICAL: 8.0,
    Severity.HIGH: 5.0,
    Severity.MEDIUM: 2.0,
    Severity.LOW: 1.0,
}
CLEAN_DECISION_WEIGHT = 5.0


@dataclass(frozen=True)
class TruthFinding:
    truth_id: str
    severity: Severity


@dataclass(frozen=True)
class TruthCase:
    case_id: str
    expected_decision: Decision
    findings: tuple[TruthFinding, ...]


@dataclass(frozen=True)
class FindingAdjudication:
    predicted_id: str
    truth_id: str | None
    credit: float
    evidence_valid: bool


@dataclass(frozen=True)
class RunObservation:
    case_id: str
    repetition: int
    decision: Decision
    adjudications: tuple[FindingAdjudication, ...]
    fabricated_evidence_claims: int
    token_count: int
    duration_seconds: float


@dataclass(frozen=True)
class ScoreCard:
    recall: float
    decision_accuracy: float
    evidence_validity: float
    precision: float
    stability: float
    penalty: float
    total: float
    median_tokens: float
    median_duration_seconds: float


def _jaccard(left: set[str], right: set[str]) -> float:
    union = left | right
    return 1.0 if not union else len(left & right) / len(union)


def _validate_inputs(
    truths: tuple[TruthCase, ...], observations: tuple[RunObservation, ...]
) -> None:
    truth_ids = [case.case_id for case in truths]
    if not truths or len(set(truth_ids)) != len(truth_ids):
        raise ValueError("truth cases must be non-empty with unique case ids")
    truth_by_case = {case.case_id: case for case in truths}
    for case in truths:
        finding_ids = [item.truth_id for item in case.findings]
        if len(set(finding_ids)) != len(finding_ids):
            raise ValueError(f"duplicate truth finding id in case: {case.case_id}")
        if type(case.expected_decision) is not Decision:
            raise ValueError("truth decision must be a Decision enum")
        if any(type(item.severity) is not Severity for item in case.findings):
            raise ValueError("truth severity must be a Severity enum")
    seen_runs: set[tuple[str, int]] = set()
    repetitions_by_case: dict[str, set[int]] = {
        case.case_id: set() for case in truths
    }
    for observation in observations:
        key = (observation.case_id, observation.repetition)
        if observation.case_id not in truth_by_case:
            raise ValueError(f"observation references unknown case: {observation.case_id}")
        if key in seen_runs:
            raise ValueError(f"duplicate observation: {key}")
        seen_runs.add(key)
        if type(observation.repetition) is not int or observation.repetition < 1:
            raise ValueError("repetition must be a positive integer")
        repetitions_by_case[observation.case_id].add(observation.repetition)
        if type(observation.decision) is not Decision:
            raise ValueError("observation decision must be a Decision enum")
        if observation.fabricated_evidence_claims < 0:
            raise ValueError("fabricated evidence count cannot be negative")
        if observation.token_count < 0 or observation.duration_seconds < 0:
            raise ValueError("cost measurements cannot be negative")
        predicted_ids: set[str] = set()
        credited_truth_ids: set[str] = set()
        truth_finding_ids = {
            item.truth_id for item in truth_by_case[observation.case_id].findings
        }
        for adjudication in observation.adjudications:
            if adjudication.predicted_id in predicted_ids:
                raise ValueError("predicted finding ids must be unique within a run")
            predicted_ids.add(adjudication.predicted_id)
            if not 0.0 <= adjudication.credit <= 1.0:
                raise ValueError("adjudication credit must be between 0 and 1")
            if adjudication.truth_id is not None and adjudication.truth_id not in truth_finding_ids:
                raise ValueError("adjudication references unknown truth finding")
            if adjudication.credit > 0 and adjudication.truth_id is None:
                raise ValueError("positive credit requires a truth finding")
            if adjudication.credit > 0 and adjudication.truth_id in credited_truth_ids:
                raise ValueError("duplicate positive credit for one truth finding")
            if adjudication.credit > 0:
                credited_truth_ids.add(adjudication.truth_id)

    repetition_sets = list(repetitions_by_case.values())
    if any(not values for values in repetition_sets):
        raise ValueError("every truth case must have observations")
    expected_repetitions = repetition_sets[0]
    if any(values != expected_repetitions for values in repetition_sets[1:]):
        raise ValueError("every case must use the same repetition set")
    if expected_repetitions != set(range(1, max(expected_repetitions) + 1)):
        raise ValueError("repetitions must be contiguous starting at 1")


def score_runs(
    truths: Iterable[TruthCase], observations: Iterable[RunObservation]
) -> ScoreCard:
    truths = tuple(truths)
    observations = tuple(observations)
    _validate_inputs(truths, observations)
    if not observations:
        raise ValueError("at least one observation is required")
    truth_by_case = {case.case_id: case for case in truths}

    recall_numerator = 0.0
    recall_denominator = 0.0
    correct_decision_weight = 0.0
    decision_weight_denominator = 0.0
    evidence_numerator = 0.0
    evidence_denominator = 0.0
    precision_numerator = 0.0
    precision_denominator = 0.0

    for observation in observations:
        truth = truth_by_case[observation.case_id]
        decision_weight = (
            max(TRUTH_WEIGHTS[item.severity] for item in truth.findings)
            if truth.findings
            else CLEAN_DECISION_WEIGHT
        )
        decision_weight_denominator += decision_weight
        correct_decision_weight += decision_weight * int(
            observation.decision is truth.expected_decision
        )
        truth_finding_by_id = {item.truth_id: item for item in truth.findings}
        best_credit: dict[str, float] = {item.truth_id: 0.0 for item in truth.findings}
        for adjudication in observation.adjudications:
            precision_denominator += 1.0
            precision_numerator += adjudication.credit
            if adjudication.truth_id in best_credit:
                best_credit[adjudication.truth_id] = max(
                    best_credit[adjudication.truth_id], adjudication.credit
                )
            if adjudication.credit > 0:
                evidence_denominator += 1.0
                evidence_numerator += float(adjudication.evidence_valid)
        for truth_id, item in truth_finding_by_id.items():
            weight = TRUTH_WEIGHTS[item.severity]
            recall_denominator += weight
            recall_numerator += weight * best_credit[truth_id]

    recall = 1.0 if recall_denominator == 0 else recall_numerator / recall_denominator
    decision_accuracy = correct_decision_weight / decision_weight_denominator
    if evidence_denominator:
        evidence_validity = evidence_numerator / evidence_denominator
    elif precision_denominator:
        # Predicted findings with zero truth credit have no valid supporting
        # evidence; they must not receive the empty-set perfect score.
        evidence_validity = 0.0
    else:
        evidence_validity = 1.0
    precision = 1.0 if precision_denominator == 0 else precision_numerator / precision_denominator

    observations_by_case: dict[str, list[RunObservation]] = {}
    for observation in observations:
        observations_by_case.setdefault(observation.case_id, []).append(observation)
    decision_stabilities: list[float] = []
    finding_stabilities: list[float] = []
    for case_observations in observations_by_case.values():
        counts: dict[Decision, int] = {}
        for observation in case_observations:
            counts[observation.decision] = counts.get(observation.decision, 0) + 1
        decision_stabilities.append(max(counts.values()) / len(case_observations))
        matched_sets = [
            {
                item.truth_id
                for item in observation.adjudications
                if item.truth_id is not None and item.credit > 0
            }
            for observation in case_observations
        ]
        pairs = list(combinations(matched_sets, 2))
        finding_stabilities.append(
            1.0 if not pairs else mean(_jaccard(left, right) for left, right in pairs)
        )
    stability = 0.5 * mean(decision_stabilities) + 0.5 * mean(finding_stabilities)

    fabricated = sum(item.fabricated_evidence_claims for item in observations)
    penalty = min(20.0, fabricated * 5.0)
    total = (
        45.0 * recall
        + 20.0 * decision_accuracy
        + 15.0 * evidence_validity
        + 10.0 * precision
        + 10.0 * stability
        - penalty
    )
    return ScoreCard(
        recall=recall,
        decision_accuracy=decision_accuracy,
        evidence_validity=evidence_validity,
        precision=precision,
        stability=stability,
        penalty=penalty,
        total=max(0.0, total),
        median_tokens=median(item.token_count for item in observations),
        median_duration_seconds=median(item.duration_seconds for item in observations),
    )
