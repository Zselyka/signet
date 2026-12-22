# -*- coding: utf-8 -*-
"""Three-class DistilBERT classifier with calibration and abstention.

Thesis commitments enforced here:
- direct probabilities for the exact three research labels, always returned;
- temperature scaling hook (fit on validation data in Milestone 2, stored in
  calibration.json next to the model weights);
- separate legitimate and overall-phishing operating thresholds, followed by
  a conditional phishing-subclass margin;
- any unmet decision condition produces "uncertain/manual review", never an
  additional model class or a forced verdict;
- AI-resemblance wording is similarity to training groups, not authorship.

Until fine-tuning (Milestone 2) the classification head is randomly
initialised: `trained` is False and every caller must surface that.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import time
from dataclasses import dataclass
from pathlib import Path

# The deployed analysis path may use only an installed model directory or the
# existing local Hugging Face cache. Training and installation remain explicit
# preparation steps outside message analysis.
os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"
os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

from classifier_input import (
    MODEL_TEXT_POLICY,
    TokenAllocation,
    encode_with_token_allocation,
)

LEGITIMATE_LABEL = "legitimate email"
LOWER_RESEMBLANCE_LABEL = "phishing with lower AI-text resemblance"
HIGHER_RESEMBLANCE_LABEL = "phishing with higher AI-text resemblance"
UNCERTAIN_OUTCOME = "uncertain/manual review"

LABELS = [
    LEGITIMATE_LABEL,
    LOWER_RESEMBLANCE_LABEL,
    HIGHER_RESEMBLANCE_LABEL,
]
DISPLAY = {
    LEGITIMATE_LABEL: LEGITIMATE_LABEL,
    LOWER_RESEMBLANCE_LABEL: LOWER_RESEMBLANCE_LABEL,
    HIGHER_RESEMBLANCE_LABEL: HIGHER_RESEMBLANCE_LABEL,
    UNCERTAIN_OUTCOME: UNCERTAIN_OUTCOME,
}
BASE_MODEL = "distilbert-base-uncased"
MAX_LENGTH = 512
DEFAULT_LEGITIMATE_THRESHOLD = 0.70
DEFAULT_PHISHING_THRESHOLD = 0.70
DEFAULT_SUBCLASS_MARGIN_THRESHOLD = 0.15
REQUIRED_MODEL_FILES = {
    "config.json",
    "calibration.json",
    "evaluation.json",
    "run_config.json",
}

@dataclass
class Classification:
    probabilities: dict[str, float]   # always all three classes
    verdict: str                      # exact label or abstention outcome
    confidence: float                 # probability used by the operating decision
    overall_phishing_probability: float
    phishing_subclass_margin: float
    trained: bool                     # False => untrained head, demo only
    temperature: float
    legitimate_threshold: float
    phishing_threshold: float
    subclass_margin_threshold: float
    decision_reason: str
    latency_ms: float

    def display_verdict(self) -> str:
        return DISPLAY[self.verdict]


def decide_from_probabilities(
    probabilities: list[float],
    legitimate_threshold: float,
    phishing_threshold: float,
    subclass_margin_threshold: float,
) -> tuple[str, float, float, float, str]:
    """Apply the thesis decision policy to calibrated class probabilities."""
    if len(probabilities) != 3:
        raise ValueError("exactly three class probabilities are required")
    if not 0.5 <= legitimate_threshold <= 1.0:
        raise ValueError("legitimate_threshold must be between 0.5 and 1.0")
    if not 0.5 <= phishing_threshold <= 1.0:
        raise ValueError("phishing_threshold must be between 0.5 and 1.0")
    if not 0.0 <= subclass_margin_threshold <= 1.0:
        raise ValueError("subclass_margin_threshold must be between 0.0 and 1.0")

    legitimate, lower, higher = probabilities
    overall_phishing = lower + higher
    conditional_margin = (
        abs(lower - higher) / overall_phishing if overall_phishing else 0.0
    )

    legitimate_met = legitimate >= legitimate_threshold
    phishing_met = overall_phishing >= phishing_threshold

    if legitimate_met and (
        not phishing_met
        or legitimate / legitimate_threshold
        >= overall_phishing / phishing_threshold
    ):
        return (
            LEGITIMATE_LABEL,
            legitimate,
            overall_phishing,
            conditional_margin,
            "legitimate_threshold_met",
        )

    if phishing_met:
        if conditional_margin <= subclass_margin_threshold:
            return (
                UNCERTAIN_OUTCOME,
                overall_phishing,
                overall_phishing,
                conditional_margin,
                "phishing_subclass_margin_not_met",
            )
        verdict = (
            LOWER_RESEMBLANCE_LABEL if lower > higher else HIGHER_RESEMBLANCE_LABEL
        )
        return (
            verdict,
            overall_phishing,
            overall_phishing,
            conditional_margin,
            "phishing_threshold_and_subclass_margin_met",
        )

    return (
        UNCERTAIN_OUTCOME,
        max(legitimate, overall_phishing),
        overall_phishing,
        conditional_margin,
        "no_operating_threshold_met",
    )


def validate_decision_parameters(
    temperature: float,
    legitimate_threshold: float,
    phishing_threshold: float,
    subclass_margin_threshold: float,
) -> None:
    if not math.isfinite(temperature) or temperature <= 0:
        raise ValueError("temperature must be a positive finite number")
    if not 0.5 <= legitimate_threshold <= 1.0:
        raise ValueError("legitimate_threshold must be between 0.5 and 1.0")
    if not 0.5 <= phishing_threshold <= 1.0:
        raise ValueError("phishing_threshold must be between 0.5 and 1.0")
    if not 0.0 <= subclass_margin_threshold <= 1.0:
        raise ValueError("subclass_margin_threshold must be between 0.0 and 1.0")


def validate_model_artifact(model_dir: str) -> TokenAllocation | None:
    missing = sorted(
        name
        for name in REQUIRED_MODEL_FILES
        if not os.path.isfile(os.path.join(model_dir, name))
    )
    if not any(
        os.path.isfile(os.path.join(model_dir, name))
        for name in ("model.safetensors", "pytorch_model.bin")
    ):
        missing.append("model.safetensors or pytorch_model.bin")
    if missing:
        raise ValueError(
            "Local classifier artifact is incomplete: " + ", ".join(missing)
        )
    with open(os.path.join(model_dir, "config.json"), encoding="utf-8") as source:
        config = json.load(source)
    id2label = config.get("id2label", {})
    configured_labels = [
        id2label.get(str(index), id2label.get(index))
        for index in range(len(LABELS))
    ]
    if configured_labels != LABELS:
        raise ValueError(
            "Local classifier artifact label map does not match the research labels"
        )
    with open(os.path.join(model_dir, "run_config.json"), encoding="utf-8") as source:
        run_config = json.load(source)
    if "model_text_policy" not in run_config:
        return None
    if run_config["model_text_policy"] != MODEL_TEXT_POLICY:
        raise ValueError("Local classifier artifact has an unsupported model text policy")
    return _load_token_allocation(Path(model_dir) / "token_allocation.json", run_config)


def _load_token_allocation(path: Path, run_config: dict) -> TokenAllocation:
    allocation_bytes = path.read_bytes()
    allocation_hash = hashlib.sha256(allocation_bytes).hexdigest()
    if allocation_hash != run_config.get("token_allocation_sha256"):
        raise ValueError("Local classifier token allocation hash mismatch")
    return TokenAllocation(**json.loads(allocation_bytes))


def _load_frozen_artifact(manifest_path: Path) -> tuple[str, TokenAllocation, dict]:
    from experiment_runner import validate_freeze_manifest

    frozen, _ = validate_freeze_manifest(manifest_path)
    root = manifest_path.resolve().parent
    links = frozen["artifact_links"]
    model_files = (
        "model:config.json", "model:model.safetensors", "model:token_allocation.json",
        "tokenizer:tokenizer.json", "tokenizer:tokenizer_config.json",
    )
    if any(name not in links for name in model_files):
        raise ValueError("Frozen classifier is missing required model or tokenizer files")
    model_dir = (root / links["model:model.safetensors"]["path"]).parent
    if any(
        root / links[name]["path"] != model_dir / name.split(":", 1)[1]
        for name in model_files
    ):
        raise ValueError("Frozen classifier files must share a model directory")
    run_config = json.loads((root / links["run_config"]["path"]).read_bytes())
    if run_config.get("model_text_policy") != MODEL_TEXT_POLICY:
        raise ValueError("Frozen classifier input policy mismatch")
    calibration = json.loads((root / links["calibration"]["path"]).read_bytes())
    policy = frozen["selected_policy"]
    if (calibration["temperature"], calibration["selected_policy"]) != (frozen["temperature"], policy):
        raise ValueError("Frozen classifier policy differs from its calibration")
    allocation = _load_token_allocation(model_dir / "token_allocation.json", run_config)
    return str(model_dir), allocation, {"temperature": frozen["temperature"], **policy}


class DistilBertClassifier:
    def __init__(
        self,
        model_dir: str | None = None,
        threshold: float | None = None,
        legitimate_threshold: float = DEFAULT_LEGITIMATE_THRESHOLD,
        phishing_threshold: float = DEFAULT_PHISHING_THRESHOLD,
        subclass_margin_threshold: float = DEFAULT_SUBCLASS_MARGIN_THRESHOLD,
    ):
        configured_model = model_dir or os.environ.get("PHISHING_MODEL_DIR")
        freeze_manifest = os.environ.get("PHISHING_FREEZE_MANIFEST") if not model_dir else None
        if freeze_manifest and configured_model:
            raise ValueError("Configure either PHISHING_FREEZE_MANIFEST or PHISHING_MODEL_DIR")
        self.token_allocation = None
        saved = {}
        if freeze_manifest:
            configured_model, self.token_allocation, saved = _load_frozen_artifact(Path(freeze_manifest))
        elif configured_model:
            if not os.path.isdir(configured_model):
                raise FileNotFoundError(
                    f"Local classifier model directory not found: {configured_model}"
                )
            self.token_allocation = validate_model_artifact(configured_model)
            saved = json.loads(Path(configured_model, "calibration.json").read_bytes())
        if threshold is not None:
            legitimate_threshold = threshold
            phishing_threshold = threshold
        validate_decision_parameters(
            1.0,
            legitimate_threshold,
            phishing_threshold,
            subclass_margin_threshold,
        )
        legacy_threshold = saved.get("threshold")
        if legacy_threshold is not None:
            legitimate_threshold = phishing_threshold = legacy_threshold
        self.temperature = float(saved.get("temperature", 1.0))
        self.legitimate_threshold = float(saved.get("legitimate_threshold", legitimate_threshold))
        self.phishing_threshold = float(saved.get("phishing_threshold", phishing_threshold))
        self.subclass_margin_threshold = float(saved.get("subclass_margin_threshold", subclass_margin_threshold))
        validate_decision_parameters(
            self.temperature,
            self.legitimate_threshold,
            self.phishing_threshold,
            self.subclass_margin_threshold,
        )
        source = configured_model or BASE_MODEL
        self.trained = configured_model is not None
        self.tokenizer = AutoTokenizer.from_pretrained(
            source,
            local_files_only=True,
        )
        self.model = AutoModelForSequenceClassification.from_pretrained(
            source,
            num_labels=len(LABELS),
            id2label={i: label for i, label in enumerate(LABELS)},
            label2id={label: i for i, label in enumerate(LABELS)},
            local_files_only=True,
            **({"use_safetensors": True} if freeze_manifest else {}),
        )
        self.model.eval()

    def classify(self, text: str) -> Classification:
        t0 = time.perf_counter()
        if self.token_allocation is None:
            enc = self.tokenizer(text, truncation=True, max_length=MAX_LENGTH,
                                 return_tensors="pt")
        else:
            tokens = encode_with_token_allocation(
                text, self.tokenizer, self.token_allocation,
            )
            enc = {key: torch.tensor([values]) for key, values in tokens.items()}
        with torch.inference_mode():
            logits = self.model(**enc).logits[0]
        probs = torch.softmax(logits / self.temperature, dim=-1).tolist()
        latency = (time.perf_counter() - t0) * 1000

        probabilities = dict(zip(LABELS, (round(p, 4) for p in probs)))
        (
            verdict,
            confidence,
            overall_phishing,
            subclass_margin,
            decision_reason,
        ) = decide_from_probabilities(
            probs,
            self.legitimate_threshold,
            self.phishing_threshold,
            self.subclass_margin_threshold,
        )
        return Classification(
            probabilities=probabilities,
            verdict=verdict,
            confidence=round(confidence, 4),
            overall_phishing_probability=round(overall_phishing, 4),
            phishing_subclass_margin=round(subclass_margin, 4),
            trained=self.trained,
            temperature=self.temperature,
            legitimate_threshold=self.legitimate_threshold,
            phishing_threshold=self.phishing_threshold,
            subclass_margin_threshold=self.subclass_margin_threshold,
            decision_reason=decision_reason,
            latency_ms=round(latency, 1),
        )
