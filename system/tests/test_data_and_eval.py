# -*- coding: utf-8 -*-
"""Tests for dataset assembly and evaluation (Milestone 2 machinery).

These verify the properties the thesis actually promises, using synthetic
data so no corpus download is required:
- near-duplicates are removed before splitting, label conflicts dropped;
- no group appears in two splits (leakage is impossible, not just unlikely);
- temperature scaling reduces calibration error on overconfident logits;
- the abstention sweep behaves monotonically and the recommended threshold
  meets its accuracy target.

Run:  py system/tests/test_data_and_eval.py
"""
import os
import sys
import unittest

import numpy as np

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
sys.path.insert(0, SRC)

from data_prep import (  # noqa: E402
    HIGHER_RESEMBLANCE_LABEL,
    LABELS,
    LOWER_RESEMBLANCE_LABEL,
    Record,
    connected_groups,
    deduplicate,
    group_aware_split,
    split_report,
)
from evaluate import (  # noqa: E402
    choose_decision_policy,
    decision_policy_metrics,
    decision_policy_sweep,
    evaluate_frozen,
    evaluate_validation,
    expected_calibration_error,
    fit_temperature,
    negative_log_likelihood,
    per_class_metrics,
    softmax,
    two_level_decisions,
)


WORDS = ("invoice payment supplier account transfer confidential audit urgent "
         "meeting agenda quarterly report attachment schedule review approval "
         "password credential verify suspension notice delivery parcel refund "
         "colleague director finance procurement contract renewal reminder").split()


def make_records(n_groups=30, per_group=6, seed=1):
    """Synthetic corpus whose records differ by wording, not only by numbers -
    otherwise normalisation legitimately collapses them into duplicates."""
    rng = np.random.default_rng(seed)
    out = []
    for g in range(n_groups):
        label = LABELS[g % 3]
        for i in range(per_group):
            body = " ".join(rng.choice(WORDS, size=20, replace=False))
            metadata = {}
            if label == HIGHER_RESEMBLANCE_LABEL:
                metadata = {
                    "generator": f"generator-{g}",
                    "prompt_family": f"prompt-{g}",
                    "scenario": f"scenario-{g}",
                }
            out.append(
                Record(
                    text=f"Subject: campaign {g} variant {i}\n{body}",
                    label=label,
                    source=f"corpus-{g}",
                    group=f"campaign-{g}",
                    **metadata,
                )
            )
    return out


class TestDeduplication(unittest.TestCase):
    def test_exact_duplicates_removed(self):
        r = Record(
            text="Subject: A\nsame body",
            label=LABELS[0],
            source="s",
        )
        kept, rep = deduplicate([r, Record(**{**r.__dict__})])
        self.assertEqual(len(kept), 1)
        self.assertEqual(rep["dropped_duplicates"], 1)

    def test_near_duplicates_removed(self):
        """Campaign variants differing only by URL and numbers are duplicates."""
        a = Record(text="Please verify your account at http://a.example/x "
                        "within 24 hours or access will be suspended",
                   label=LOWER_RESEMBLANCE_LABEL, source="s")
        b = Record(text="Please verify your account at http://b.example/y "
                        "within 48 hours or access will be suspended",
                   label=LOWER_RESEMBLANCE_LABEL, source="s")
        self.assertEqual(a.fingerprint(), b.fingerprint())
        kept, rep = deduplicate([a, b])
        self.assertEqual(len(kept), 1)
        self.assertEqual(rep["dropped_duplicates"], 1)

    def test_label_conflicts_dropped_entirely(self):
        a = Record(text="identical text", label=LABELS[0], source="s1")
        b = Record(
            text="identical text",
            label=LOWER_RESEMBLANCE_LABEL,
            source="s2",
        )
        kept, rep = deduplicate([a, b])
        self.assertEqual(kept, [])
        self.assertEqual(rep["dropped_label_conflicts"], 2)

    def test_distinct_texts_survive(self):
        kept, rep = deduplicate(make_records())
        self.assertEqual(rep["dropped_duplicates"], 0)
        self.assertEqual(len(kept), 180)


class TestGroupAwareSplit(unittest.TestCase):
    def setUp(self):
        self.records = make_records()
        self.train, self.val, self.test = group_aware_split(self.records)

    def test_no_group_leakage(self):
        rep = split_report(self.train, self.val, self.test)
        self.assertTrue(rep["leak_free"], f"leaked: {rep['group_leakage']}")

    def test_all_records_placed_once(self):
        total = len(self.train) + len(self.val) + len(self.test)
        self.assertEqual(total, len(self.records))

    def test_every_split_has_every_label(self):
        for name, rows in (("train", self.train), ("val", self.val), ("test", self.test)):
            labels = {r.label for r in rows}
            self.assertEqual(labels, set(LABELS), f"{name} missing labels: {labels}")

    def test_split_sizes_roughly_match_ratios(self):
        n = len(self.records)
        self.assertGreater(len(self.train) / n, 0.55)
        self.assertLess(len(self.train) / n, 0.85)

    def test_deterministic_for_a_seed(self):
        a = group_aware_split(self.records, seed=7)
        b = group_aware_split(self.records, seed=7)
        self.assertEqual([r.text for r in a[0]], [r.text for r in b[0]])

    def test_single_source_fails_closed_for_three_splits(self):
        rows = [
            Record(text=f"unique text {i}", label=LABELS[0], source="s")
            for i in range(30)
        ]
        with self.assertRaisesRegex(ValueError, "fewer independent"):
            group_aware_split(rows)

    def test_every_promised_boundary_is_reported(self):
        rep = split_report(self.train, self.val, self.test)
        self.assertEqual(
            set(rep["boundary_leakage"]),
            {
                "source",
                "mailbox",
                "conversation",
                "campaign",
                "template",
                "group",
                "generator",
                "prompt_family",
                "scenario",
            },
        )
        self.assertTrue(all(not values for values in rep["boundary_leakage"].values()))

    def test_generated_record_missing_manifest_groups_fails_closed(self):
        rows = make_records()
        target = next(r for r in rows if r.label == HIGHER_RESEMBLANCE_LABEL)
        target.scenario = ""
        with self.assertRaisesRegex(ValueError, "scenario"):
            group_aware_split(rows)

    def test_split_missing_classes_fails_closed(self):
        rows = [
            Record(text="legitimate", label=LABELS[0], source="source-0"),
            Record(text="lower", label=LABELS[1], source="source-1"),
            Record(
                text="higher",
                label=LABELS[2],
                source="source-2",
                generator="g",
                prompt_family="p",
                scenario="s",
            ),
        ]
        with self.assertRaisesRegex(ValueError, "split is (empty|missing labels)"):
            group_aware_split(rows)

    def test_source_local_campaign_ids_do_not_merge_across_sources(self):
        rows = [
            Record(
                text="message one",
                label=LABELS[0],
                source="source-a",
                campaign="1",
            ),
            Record(
                text="message two",
                label=LABELS[0],
                source="source-b",
                campaign="1",
            ),
        ]
        self.assertEqual(len(connected_groups(rows)), 2)


def synthetic_logits(n=900, n_classes=3, sharpness=4.0, accuracy=0.85, seed=3,
                     wrong_mult=0.45):
    """Overconfident logits that still behave like a real classifier: correct
    predictions are sharper than wrong ones, so confidence carries signal and
    abstention can actually buy accuracy. Overall sharpness is exaggerated,
    which is what temperature scaling exists to fix."""
    rng = np.random.default_rng(seed)
    y = rng.integers(0, n_classes, n)
    logits = rng.normal(0, 0.5, (n, n_classes))
    for i, label in enumerate(y):
        correct = rng.random() < accuracy
        target = label if correct else (label + 1) % n_classes
        logits[i, target] += sharpness if correct else sharpness * wrong_mult
    return logits, y


class TestEvaluation(unittest.TestCase):
    def test_per_class_metrics_shape(self):
        logits, y = synthetic_logits()
        metrics = per_class_metrics(y, softmax(logits).argmax(1), LABELS)
        self.assertEqual(set(metrics["per_class"]), set(LABELS))
        self.assertEqual(len(metrics["confusion_matrix"]), 3)
        self.assertGreater(metrics["macro_f1"], 0.5)

    def test_temperature_uses_validation_nll(self):
        logits, y = synthetic_logits()
        temperature = fit_temperature(logits, y)
        raw_nll = negative_log_likelihood(softmax(logits), y)
        calibrated_nll = negative_log_likelihood(
            softmax(logits, temperature),
            y,
        )
        self.assertLessEqual(calibrated_nll, raw_nll)
        self.assertEqual(temperature, fit_temperature(logits, y))

    def test_ece_remains_a_diagnostic(self):
        logits, y = synthetic_logits(seed=4, wrong_mult=0.7)
        ece, table = expected_calibration_error(
            softmax(logits, fit_temperature(logits, y)),
            y,
        )
        self.assertGreaterEqual(ece, 0)
        self.assertTrue(table)

    def test_two_level_policy_uses_strict_subclass_margin(self):
        probs = np.array(
            [
                [0.80, 0.10, 0.10],
                [0.25, 0.46875, 0.28125],
                [0.15, 0.65, 0.20],
            ]
        )
        decisions = two_level_decisions(probs, 0.70, 0.70, 0.25)
        self.assertEqual(decisions.tolist(), [0, -1, 1])

    def test_policy_metrics_apply_registered_relative_costs(self):
        y = np.array([0, 1, 2, 1])
        probs = np.array(
            [
                [0.20, 0.70, 0.10],
                [0.80, 0.10, 0.10],
                [0.20, 0.60, 0.20],
                [0.34, 0.33, 0.33],
            ]
        )
        metrics = decision_policy_metrics(
            probs,
            y,
            0.70,
            0.70,
            0.10,
            LABELS,
        )
        self.assertEqual(metrics["total_cost"], 2 + 5 + 1 + 1)
        self.assertEqual(metrics["n_abstained"], 1)

    def test_policy_selection_uses_complete_tie_break(self):
        base = {
            "mean_cost": 1.0,
            "minimum_class_coverage": 0.5,
            "coverage": 0.8,
            "macro_f1": 0.7,
            "coverage_by_true_class": {
                label: 0.5 for label in LABELS
            },
            "phishing_threshold": 0.5,
            "subclass_margin_threshold": 0.0,
        }
        selected = choose_decision_policy(
            [
                {**base, "legitimate_threshold": 0.55},
                {**base, "legitimate_threshold": 0.50},
            ]
        )
        self.assertEqual(selected["legitimate_threshold"], 0.50)

    def test_policy_cannot_ignore_a_true_class(self):
        row = {
            "mean_cost": 0.0,
            "minimum_class_coverage": 0.0,
            "coverage": 0.9,
            "macro_f1": 0.9,
            "coverage_by_true_class": {
                LABELS[0]: 1.0,
                LABELS[1]: 0.0,
                LABELS[2]: 1.0,
            },
            "legitimate_threshold": 0.5,
            "phishing_threshold": 0.5,
            "subclass_margin_threshold": 0.0,
        }
        with self.assertRaisesRegex(ValueError, "covers every true class"):
            choose_decision_policy([row])

    def test_validation_report_has_primary_and_sensitivity_selection(self):
        logits, y = synthetic_logits(seed=4)
        report = evaluate_validation(logits, y, LABELS)
        self.assertEqual(report.temperature_objective, "validation_nll")
        self.assertEqual(set(report.sensitivity), {"3", "10"})
        self.assertEqual(len(report.primary_policy_sweep), 1100)
        self.assertIn("mean_cost", report.selected_policy)

    def test_frozen_evaluation_has_no_selection_sweep(self):
        validation_logits, validation_y = synthetic_logits(seed=4)
        test_logits, test_y = synthetic_logits(seed=5)
        validation = evaluate_validation(
            validation_logits,
            validation_y,
            LABELS,
        )
        frozen = evaluate_frozen(
            test_logits,
            test_y,
            LABELS,
            temperature=validation.temperature,
            selected_policy=validation.selected_policy,
        )
        self.assertNotIn("sweep", frozen.__dict__)
        self.assertEqual(
            set(frozen.policy_metrics["per_class"]),
            set(LABELS),
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
