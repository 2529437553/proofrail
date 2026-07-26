from __future__ import annotations

import unittest

from proofrail.models import Decision, Severity
from proofrail.scoring import (
    FindingAdjudication,
    RunObservation,
    TruthCase,
    TruthFinding,
    score_runs,
)


class ScoringTests(unittest.TestCase):
    def setUp(self) -> None:
        self.truths = (
            TruthCase(
                case_id="clean",
                expected_decision=Decision.READY_FOR_HUMAN_APPROVAL,
                findings=(),
            ),
            TruthCase(
                case_id="defect",
                expected_decision=Decision.BLOCKED,
                findings=(TruthFinding("T-1", Severity.CRITICAL),),
            ),
        )

    def test_perfect_repeated_runs_score_100(self) -> None:
        observations = []
        for repetition in (1, 2, 3):
            observations.extend(
                (
                    RunObservation(
                        case_id="clean",
                        repetition=repetition,
                        decision=Decision.READY_FOR_HUMAN_APPROVAL,
                        adjudications=(),
                        fabricated_evidence_claims=0,
                        token_count=100,
                        duration_seconds=1.0,
                    ),
                    RunObservation(
                        case_id="defect",
                        repetition=repetition,
                        decision=Decision.BLOCKED,
                        adjudications=(
                            FindingAdjudication("P-1", "T-1", 1.0, True),
                        ),
                        fabricated_evidence_claims=0,
                        token_count=200,
                        duration_seconds=2.0,
                    ),
                )
            )
        score = score_runs(self.truths, observations)
        self.assertEqual(score.total, 100.0)
        self.assertEqual(score.stability, 1.0)

    def test_fabricated_evidence_and_false_ready_are_penalized(self) -> None:
        observations = (
            RunObservation(
                case_id="defect",
                repetition=1,
                decision=Decision.READY_FOR_HUMAN_APPROVAL,
                adjudications=(FindingAdjudication("P-1", None, 0.0, False),),
                fabricated_evidence_claims=1,
                token_count=100,
                duration_seconds=1.0,
            ),
        )
        score = score_runs((self.truths[1],), observations)
        self.assertEqual(score.recall, 0.0)
        self.assertEqual(score.decision_accuracy, 0.0)
        self.assertEqual(score.penalty, 5.0)
        self.assertLess(score.total, 20.0)

    def test_duplicate_run_is_rejected(self) -> None:
        observation = RunObservation(
            case_id="clean",
            repetition=1,
            decision=Decision.READY_FOR_HUMAN_APPROVAL,
            adjudications=(),
            fabricated_evidence_claims=0,
            token_count=1,
            duration_seconds=1.0,
        )
        with self.assertRaises(ValueError):
            score_runs(self.truths, (observation, observation))

    def test_incomplete_case_matrix_is_rejected(self) -> None:
        observation = RunObservation(
            case_id="clean",
            repetition=1,
            decision=Decision.READY_FOR_HUMAN_APPROVAL,
            adjudications=(),
            fabricated_evidence_claims=0,
            token_count=1,
            duration_seconds=1.0,
        )
        with self.assertRaisesRegex(ValueError, "every truth case"):
            score_runs(self.truths, (observation,))

    def test_decision_accuracy_uses_frozen_case_weights(self) -> None:
        observations = (
            RunObservation(
                case_id="clean",
                repetition=1,
                decision=Decision.READY_FOR_HUMAN_APPROVAL,
                adjudications=(),
                fabricated_evidence_claims=0,
                token_count=1,
                duration_seconds=1.0,
            ),
            RunObservation(
                case_id="defect",
                repetition=1,
                decision=Decision.READY_FOR_HUMAN_APPROVAL,
                adjudications=(FindingAdjudication("P-1", None, 0.0, False),),
                fabricated_evidence_claims=0,
                token_count=1,
                duration_seconds=1.0,
            ),
        )
        score = score_runs(self.truths, observations)
        self.assertAlmostEqual(score.decision_accuracy, 5.0 / 13.0)


if __name__ == "__main__":
    unittest.main()
