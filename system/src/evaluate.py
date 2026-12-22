# -*- coding: utf-8 -*-
"""Validation selection and frozen evaluation for the three-class protocol."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass

import numpy as np
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support


PRIMARY_COSTS = {
    "missed_phishing": 5.0,
    "false_phishing": 2.0,
    "phishing_subclass_confusion": 1.0,
    "abstention": 1.0,
}
SENSITIVITY_MISSED_PHISHING_COSTS = (3.0, 10.0)
OPERATING_THRESHOLD_GRID = tuple(
    round(value / 100, 2) for value in range(50, 96, 5)
)
SUBCLASS_MARGIN_THRESHOLD_GRID = tuple(
    round(value / 100, 2) for value in range(0, 51, 5)
)
POLICY_THRESHOLD_FIELDS = (
    "legitimate_threshold",
    "phishing_threshold",
    "subclass_margin_threshold",
)


def validate_selected_policy(selected_policy: dict) -> dict[str, float]:
    """Return a validated threshold triple from a selected policy record."""
    if not isinstance(selected_policy, dict):
        raise ValueError("selected policy must be an object")
    missing = set(POLICY_THRESHOLD_FIELDS) - set(selected_policy)
    if missing:
        raise ValueError("selected policy requires the complete threshold triple")
    grids = {
        "legitimate_threshold": OPERATING_THRESHOLD_GRID,
        "phishing_threshold": OPERATING_THRESHOLD_GRID,
        "subclass_margin_threshold": SUBCLASS_MARGIN_THRESHOLD_GRID,
    }
    resolved = {}
    for field_name in POLICY_THRESHOLD_FIELDS:
        value = selected_policy[field_name]
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not np.isfinite(value)
            or float(value) not in grids[field_name]
        ):
            raise ValueError(
                f"selected policy {field_name} is outside the registered grid"
            )
        resolved[field_name] = float(value)
    return resolved


def softmax(logits: np.ndarray, temperature: float = 1.0) -> np.ndarray:
    if not np.isfinite(temperature) or temperature <= 0:
        raise ValueError("temperature must be a positive finite number")
    if logits.ndim != 2 or logits.shape[0] == 0:
        raise ValueError("logits must be a non-empty two-dimensional array")
    shifted = logits / temperature
    shifted = shifted - shifted.max(axis=1, keepdims=True)
    exponentiated = np.exp(shifted)
    return exponentiated / exponentiated.sum(axis=1, keepdims=True)


def negative_log_likelihood(probs: np.ndarray, y_true: np.ndarray) -> float:
    if len(probs) != len(y_true) or len(y_true) == 0:
        raise ValueError("probabilities and labels must have the same non-zero length")
    return float(
        -np.log(
            np.clip(probs[np.arange(len(y_true)), y_true], 1e-12, 1.0)
        ).mean()
    )


def per_class_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    labels: list[str],
) -> dict:
    indices = list(range(len(labels)))
    precision, recall, f1, support = precision_recall_fscore_support(
        y_true,
        y_pred,
        labels=indices,
        zero_division=0,
    )
    return {
        "per_class": {
            labels[index]: {
                "precision": float(precision[index]),
                "recall": float(recall[index]),
                "f1": float(f1[index]),
                "support": int(support[index]),
            }
            for index in indices
        },
        "macro_f1": float(np.mean(f1)),
        "accuracy": float((y_true == y_pred).mean()),
        "confusion_matrix": confusion_matrix(
            y_true,
            y_pred,
            labels=indices,
        ).tolist(),
        "confusion_matrix_labels": list(labels),
    }


def expected_calibration_error(
    probs: np.ndarray,
    y_true: np.ndarray,
    n_bins: int = 10,
) -> tuple[float, list[dict]]:
    if n_bins <= 0:
        raise ValueError("n_bins must be positive")
    confidence = probs.max(axis=1)
    predicted = probs.argmax(axis=1)
    correct = (predicted == y_true).astype(float)
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    table = []
    for lower, upper in zip(edges[:-1], edges[1:]):
        mask = (
            (confidence >= lower) & (confidence <= upper)
            if lower == 0
            else (confidence > lower) & (confidence <= upper)
        )
        count = int(mask.sum())
        if count == 0:
            continue
        accuracy = float(correct[mask].mean())
        average_confidence = float(confidence[mask].mean())
        ece += (count / len(confidence)) * abs(accuracy - average_confidence)
        table.append(
            {
                "lower": float(lower),
                "upper": float(upper),
                "count": count,
                "average_confidence": average_confidence,
                "accuracy": accuracy,
                "gap": accuracy - average_confidence,
            }
        )
    return float(ece), table


def fit_temperature(
    validation_logits: np.ndarray,
    validation_y: np.ndarray,
    grid: np.ndarray | None = None,
) -> float:
    """Select scalar temperature by validation NLL only."""
    if grid is None:
        grid = np.concatenate(
            [
                np.arange(0.05, 1.0, 0.01),
                np.arange(1.0, 10.01, 0.05),
            ]
        )
    if grid.ndim != 1 or len(grid) == 0:
        raise ValueError("temperature grid must be a non-empty vector")
    candidates = []
    for temperature in grid:
        value = float(temperature)
        nll = negative_log_likelihood(
            softmax(validation_logits, value),
            validation_y,
        )
        candidates.append((nll, value))
    return float(min(candidates, key=lambda row: (row[0], row[1]))[1])


def two_level_decisions(
    probs: np.ndarray,
    legitimate_threshold: float,
    phishing_threshold: float,
    subclass_margin_threshold: float,
) -> np.ndarray:
    """Return class indices or -1 under the approved abstention policy."""
    if probs.ndim != 2 or probs.shape[1] != 3:
        raise ValueError("two-level decisions require an n-by-3 probability array")
    if not 0.5 <= legitimate_threshold <= 0.95:
        raise ValueError("legitimate threshold is outside the registered grid")
    if not 0.5 <= phishing_threshold <= 0.95:
        raise ValueError("phishing threshold is outside the registered grid")
    if not 0.0 <= subclass_margin_threshold <= 0.5:
        raise ValueError("subclass margin threshold is outside the registered grid")

    legitimate = probs[:, 0]
    overall_phishing = probs[:, 1] + probs[:, 2]
    subclass_margin = np.divide(
        np.abs(probs[:, 1] - probs[:, 2]),
        overall_phishing,
        out=np.zeros_like(overall_phishing),
        where=overall_phishing > 0,
    )

    decisions = np.full(len(probs), -1, dtype=int)
    legitimate_met = legitimate >= legitimate_threshold
    phishing_met = overall_phishing >= phishing_threshold
    choose_legitimate = legitimate_met & (
        ~phishing_met
        | (
            legitimate / legitimate_threshold
            >= overall_phishing / phishing_threshold
        )
    )
    decisions[choose_legitimate] = 0
    choose_phishing = (
        phishing_met
        & ~choose_legitimate
        & (subclass_margin > subclass_margin_threshold)
    )
    decisions[choose_phishing] = (
        probs[choose_phishing, 1:3].argmax(axis=1) + 1
    )
    return decisions


def _metrics_with_abstentions(
    y_true: np.ndarray,
    decisions: np.ndarray,
    labels: list[str],
) -> dict:
    per_class = {}
    f1_values = []
    for index, label in enumerate(labels):
        true_positive = int(((y_true == index) & (decisions == index)).sum())
        false_positive = int(((y_true != index) & (decisions == index)).sum())
        false_negative = int(((y_true == index) & (decisions != index)).sum())
        support = int((y_true == index).sum())
        precision = (
            true_positive / (true_positive + false_positive)
            if true_positive + false_positive
            else 0.0
        )
        recall = true_positive / support if support else 0.0
        f1 = (
            2 * precision * recall / (precision + recall)
            if precision + recall
            else 0.0
        )
        f1_values.append(f1)
        per_class[label] = {
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "support": support,
            "false_negatives_including_abstentions": false_negative,
        }
    return {
        "per_class": per_class,
        "macro_f1": float(np.mean(f1_values)),
    }


def _cost_for_decision(
    true_label: int,
    displayed: int,
    costs: dict[str, float],
) -> float:
    if displayed < 0:
        return costs["abstention"]
    if displayed == true_label:
        return 0.0
    if true_label in (1, 2) and displayed == 0:
        return costs["missed_phishing"]
    if true_label == 0 and displayed in (1, 2):
        return costs["false_phishing"]
    return costs["phishing_subclass_confusion"]


def decision_policy_metrics(
    probs: np.ndarray,
    y_true: np.ndarray,
    legitimate_threshold: float,
    phishing_threshold: float,
    subclass_margin_threshold: float,
    labels: list[str] | None = None,
    *,
    missed_phishing_cost: float = PRIMARY_COSTS["missed_phishing"],
) -> dict:
    if len(probs) != len(y_true) or len(y_true) == 0:
        raise ValueError("probabilities and labels must have the same non-zero length")
    label_names = labels or [str(index) for index in range(probs.shape[1])]
    if len(label_names) != probs.shape[1]:
        raise ValueError("label names must match probability columns")
    costs = {
        **PRIMARY_COSTS,
        "missed_phishing": float(missed_phishing_cost),
    }
    decisions = two_level_decisions(
        probs,
        legitimate_threshold,
        phishing_threshold,
        subclass_margin_threshold,
    )
    covered = decisions >= 0
    coverage_by_true_class = {}
    support_by_true_class = {}
    for index, label in enumerate(label_names):
        class_rows = y_true == index
        support = int(class_rows.sum())
        if support == 0:
            raise ValueError(f"evaluation labels contain no samples for {label}")
        support_by_true_class[label] = support
        coverage_by_true_class[label] = float(
            (class_rows & covered).sum() / support
        )

    transition_counts = {}
    for true_label, displayed in zip(y_true.tolist(), decisions.tolist()):
        if displayed >= 0 and displayed != true_label:
            key = f"{label_names[true_label]} -> {label_names[displayed]}"
            transition_counts[key] = transition_counts.get(key, 0) + 1
    sample_costs = [
        _cost_for_decision(int(true_label), int(displayed), costs)
        for true_label, displayed in zip(y_true, decisions)
    ]
    classification_metrics = _metrics_with_abstentions(
        y_true,
        decisions,
        label_names,
    )
    return {
        "legitimate_threshold": float(legitimate_threshold),
        "phishing_threshold": float(phishing_threshold),
        "subclass_margin_threshold": float(subclass_margin_threshold),
        "relative_costs": costs,
        "mean_cost": float(np.mean(sample_costs)),
        "total_cost": float(np.sum(sample_costs)),
        "coverage": float(covered.mean()),
        "n_covered": int(covered.sum()),
        "n_abstained": int((~covered).sum()),
        "minimum_class_coverage": min(coverage_by_true_class.values()),
        "support_by_true_class": support_by_true_class,
        "coverage_by_true_class": coverage_by_true_class,
        "retained_error_count": int((covered & (decisions != y_true)).sum()),
        "retained_errors": transition_counts,
        **classification_metrics,
    }


def decision_policy_sweep(
    probs: np.ndarray,
    y_true: np.ndarray,
    legitimate_thresholds: np.ndarray | None = None,
    phishing_thresholds: np.ndarray | None = None,
    subclass_margin_thresholds: np.ndarray | None = None,
    labels: list[str] | None = None,
    *,
    missed_phishing_cost: float = PRIMARY_COSTS["missed_phishing"],
) -> list[dict]:
    if legitimate_thresholds is None:
        legitimate_thresholds = np.asarray(OPERATING_THRESHOLD_GRID)
    if phishing_thresholds is None:
        phishing_thresholds = np.asarray(OPERATING_THRESHOLD_GRID)
    if subclass_margin_thresholds is None:
        subclass_margin_thresholds = np.asarray(
            SUBCLASS_MARGIN_THRESHOLD_GRID
        )

    rows = []
    for legitimate_threshold in legitimate_thresholds:
        for phishing_threshold in phishing_thresholds:
            for margin_threshold in subclass_margin_thresholds:
                rows.append(
                    decision_policy_metrics(
                        probs,
                        y_true,
                        float(legitimate_threshold),
                        float(phishing_threshold),
                        float(margin_threshold),
                        labels,
                        missed_phishing_cost=missed_phishing_cost,
                    )
                )
    return rows


def choose_decision_policy(sweep: list[dict]) -> dict:
    valid = [
        row
        for row in sweep
        if row.get("coverage_by_true_class")
        and all(
            coverage > 0
            for coverage in row["coverage_by_true_class"].values()
        )
    ]
    if not valid:
        raise ValueError("no policy covers every true class")
    return min(
        valid,
        key=lambda row: (
            row["mean_cost"],
            -row["minimum_class_coverage"],
            -row["coverage"],
            -row["macro_f1"],
            row["legitimate_threshold"],
            row["phishing_threshold"],
            row["subclass_margin_threshold"],
        ),
    )


@dataclass
class ValidationReport:
    labels: list[str]
    temperature: float
    temperature_objective: str
    validation_nll_uncalibrated: float
    validation_nll_calibrated: float
    validation_ece_uncalibrated: float
    validation_ece_calibrated: float
    reliability_uncalibrated: list[dict]
    reliability_calibrated: list[dict]
    metrics_uncalibrated: dict
    metrics_calibrated: dict
    primary_policy_sweep: list[dict]
    selected_policy: dict
    sensitivity: dict
    selection_trace: list[str]

    def to_json(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as output:
            json.dump(asdict(self), output, ensure_ascii=False, indent=2)
            output.write("\n")

    def summary_lines(self) -> list[str]:
        return [
            "validation macro-F1 "
            f"{self.metrics_calibrated['macro_f1']:.4f}",
            "validation NLL "
            f"{self.validation_nll_uncalibrated:.4f} -> "
            f"{self.validation_nll_calibrated:.4f}",
            "validation ECE "
            f"{self.validation_ece_uncalibrated:.4f} -> "
            f"{self.validation_ece_calibrated:.4f}",
            "selected validation policy mean cost "
            f"{self.selected_policy['mean_cost']:.4f}",
        ]


def evaluate_validation(
    validation_logits: np.ndarray,
    validation_y: np.ndarray,
    labels: list[str],
) -> ValidationReport:
    temperature = fit_temperature(validation_logits, validation_y)
    raw = softmax(validation_logits)
    calibrated = softmax(validation_logits, temperature)
    ece_raw, reliability_raw = expected_calibration_error(raw, validation_y)
    ece_calibrated, reliability_calibrated = expected_calibration_error(
        calibrated,
        validation_y,
    )
    primary_sweep = decision_policy_sweep(
        calibrated,
        validation_y,
        labels=labels,
    )
    selected = choose_decision_policy(primary_sweep)
    sensitivity = {}
    for missed_cost in SENSITIVITY_MISSED_PHISHING_COSTS:
        sensitivity_sweep = decision_policy_sweep(
            calibrated,
            validation_y,
            labels=labels,
            missed_phishing_cost=missed_cost,
        )
        sensitivity[str(int(missed_cost))] = {
            "missed_phishing_cost": missed_cost,
            "selected_policy": choose_decision_policy(sensitivity_sweep),
        }
    return ValidationReport(
        labels=list(labels),
        temperature=temperature,
        temperature_objective="validation_nll",
        validation_nll_uncalibrated=negative_log_likelihood(raw, validation_y),
        validation_nll_calibrated=negative_log_likelihood(
            calibrated,
            validation_y,
        ),
        validation_ece_uncalibrated=ece_raw,
        validation_ece_calibrated=ece_calibrated,
        reliability_uncalibrated=reliability_raw,
        reliability_calibrated=reliability_calibrated,
        metrics_uncalibrated=per_class_metrics(
            validation_y,
            raw.argmax(axis=1),
            labels,
        ),
        metrics_calibrated=per_class_metrics(
            validation_y,
            calibrated.argmax(axis=1),
            labels,
        ),
        primary_policy_sweep=primary_sweep,
        selected_policy=selected,
        sensitivity=sensitivity,
        selection_trace=[
            "minimum mean cost",
            "higher minimum per-class coverage",
            "higher overall coverage",
            "higher macro-F1",
            "lexicographically smallest threshold triple",
        ],
    )


@dataclass
class FrozenEvaluationReport:
    labels: list[str]
    temperature: float
    selected_policy: dict
    test_nll_uncalibrated: float
    test_nll_calibrated: float
    test_ece_uncalibrated: float
    test_ece_calibrated: float
    reliability_uncalibrated: list[dict]
    reliability_calibrated: list[dict]
    metrics_uncalibrated: dict
    metrics_calibrated: dict
    policy_metrics: dict

    def to_json(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as output:
            json.dump(asdict(self), output, ensure_ascii=False, indent=2)
            output.write("\n")


def evaluate_frozen(
    test_logits: np.ndarray,
    test_y: np.ndarray,
    labels: list[str],
    *,
    temperature: float,
    selected_policy: dict,
) -> FrozenEvaluationReport:
    policy = validate_selected_policy(selected_policy)
    raw = softmax(test_logits)
    calibrated = softmax(test_logits, temperature)
    ece_raw, reliability_raw = expected_calibration_error(raw, test_y)
    ece_calibrated, reliability_calibrated = expected_calibration_error(
        calibrated,
        test_y,
    )
    return FrozenEvaluationReport(
        labels=list(labels),
        temperature=float(temperature),
        selected_policy=policy,
        test_nll_uncalibrated=negative_log_likelihood(raw, test_y),
        test_nll_calibrated=negative_log_likelihood(calibrated, test_y),
        test_ece_uncalibrated=ece_raw,
        test_ece_calibrated=ece_calibrated,
        reliability_uncalibrated=reliability_raw,
        reliability_calibrated=reliability_calibrated,
        metrics_uncalibrated=per_class_metrics(
            test_y,
            raw.argmax(axis=1),
            labels,
        ),
        metrics_calibrated=per_class_metrics(
            test_y,
            calibrated.argmax(axis=1),
            labels,
        ),
        policy_metrics=decision_policy_metrics(
            calibrated,
            test_y,
            policy["legitimate_threshold"],
            policy["phishing_threshold"],
            policy["subclass_margin_threshold"],
            labels,
        ),
    )
