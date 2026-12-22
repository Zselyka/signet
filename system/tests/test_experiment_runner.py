# -*- coding: utf-8 -*-
"""Focused tests for the approved development runner and final-test seal."""
from __future__ import annotations

import builtins
import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from zipfile import ZipFile

import numpy as np
import torch
import torch.nn.functional as torch_functional
from tokenizers import Tokenizer
from tokenizers.models import WordPiece
from tokenizers.pre_tokenizers import Whitespace
from tokenizers.processors import TemplateProcessing
from transformers import (
    DistilBertConfig,
    DistilBertForSequenceClassification,
    PreTrainedTokenizerFast,
)

SRC = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "src",
)
sys.path.insert(0, SRC)

from classifier_input import (  # noqa: E402
    DEFAULT_HEADER_EVIDENCE,
    derive_token_allocation,
    encode_with_token_allocation,
    serialise_classifier_input,
    serialise_model_text,
)
from classifier import DistilBertClassifier  # noqa: E402
from experiment_runner import (  # noqa: E402
    FREEZE_MANIFEST_VERSION,
    LABELS,
    TRAINING_CONFIGS,
    TRAINING_SEEDS,
    authorise_final_test_load,
    canonical_json_bytes,
    load_development_records,
    prepare_development_run,
    select_epoch,
    select_experiment,
    sha256_file,
    training_class_balance,
    validate_freeze_manifest,
    write_json_exclusive,
)
from evaluate import per_class_metrics  # noqa: E402
from final_evaluation import OUTER_FREEZE_SCHEMA, freeze, materialise_test, run_outer  # noqa: E402
from prepare_freeze_candidate import finalise  # noqa: E402
import train  # noqa: E402
import training_package  # noqa: E402


FULL_HASH_FIELDS = (
    "source_registry_sha256",
    "public_candidates_sha256",
    "generated_candidates_sha256",
    "records_sha256",
    "deduplication_report_sha256",
    "pooled_partition_manifest_sha256",
    "outer_public_manifest_sha256",
    "outer_gpt_manifest_sha256",
    "outer_deepseek_manifest_sha256",
    "outer_llama_manifest_sha256",
)


class FakeTokenizer:
    cls_token_id = 101
    sep_token_id = 102
    pad_token_id = 0
    padding_side = "right"

    def __init__(self):
        self.token_to_id = {}
        self.id_to_token = {}

    def encode(self, text, add_special_tokens=False):
        token_ids = []
        for token in text.split():
            if token not in self.token_to_id:
                token_id = len(self.token_to_id) + 1000
                self.token_to_id[token] = token_id
                self.id_to_token[token_id] = token
            token_ids.append(self.token_to_id[token])
        return token_ids

    def num_special_tokens_to_add(self, pair=False):
        return 2

    def tokens(self, token_ids):
        return [
            self.id_to_token[token_id]
            for token_id in token_ids
            if token_id in self.id_to_token
        ]

    def save_pretrained(self, path):
        Path(path).mkdir(parents=True, exist_ok=True)
        (Path(path) / "tokenizer.json").write_text(
            '{"fake": true}\n',
            encoding="utf-8",
        )


class FakeModel(torch.nn.Module):
    def __init__(self):
        super().__init__()
        self.class_bias = torch.nn.Parameter(
            torch.tensor([0.15, 0.05, -0.10], dtype=torch.float32)
        )

    def forward(self, input_ids, attention_mask=None, labels=None):
        del attention_mask
        logits = self.class_bias.unsqueeze(0).expand(input_ids.shape[0], -1)
        loss = (
            torch_functional.cross_entropy(logits, labels)
            if labels is not None
            else None
        )
        return SimpleNamespace(logits=logits, loss=loss)

    def save_pretrained(self, path):
        Path(path).mkdir(parents=True, exist_ok=True)
        torch.save(self.state_dict(), Path(path) / "model.safetensors")


def full_hash(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def record_row(identity, label, body=None):
    subject = f"subject {identity}"
    body_text = body or f"body {identity}"
    serialised = serialise_classifier_input(
        subject,
        body_text,
        DEFAULT_HEADER_EVIDENCE,
    )
    return {
        "record_schema_version": "fyp-corpus-record-v1",
        "record_id": full_hash(f"record:{identity}"),
        "research_label": label,
        "subject": subject,
        "body_text": body_text,
        "header_evidence": dict(DEFAULT_HEADER_EVIDENCE),
        "privacy_transform": {"review_status": "approved"},
        "inclusion_status": "accepted",
        "exact_content_key": hashlib.sha256(
            serialised.encode("utf-8")
        ).hexdigest(),
    }


def write_jsonl(path, rows):
    path.write_text(
        "".join(
            json.dumps(row, sort_keys=True) + "\n"
            for row in rows
        ),
        encoding="utf-8",
    )


def write_data_manifest(path):
    manifest = {
        "schema_version": "fyp-data-manifest-v2",
        "input_policy_version": "fyp-email-input-v2",
        "corpus_schema_version": "fyp-corpus-partition-v2",
        "label_map": LABELS,
        "generation_attempts_sha256": None,
    }
    for index, field_name in enumerate(FULL_HASH_FIELDS):
        manifest[field_name] = f"{index + 1:064x}"
    path.write_bytes(canonical_json_bytes(manifest))


class TestClassBalanceAndTokenAllocation(unittest.TestCase):
    def test_training_class_weights_increase_as_support_decreases(self):
        labels = [LABELS[0]] * 16 + [LABELS[1]] * 4 + [LABELS[2]]
        balance = training_class_balance(labels)
        weights = balance["weights"]
        self.assertAlmostEqual(weights[LABELS[1]] / weights[LABELS[0]], 2)
        self.assertAlmostEqual(weights[LABELS[2]] / weights[LABELS[0]], 4)
        self.assertAlmostEqual(sum(weights[label] for label in labels), len(labels))
        with self.assertRaisesRegex(ValueError, "requires all three"):
            training_class_balance(labels[:-1])

    def test_token_allocation_keeps_body_head_and_tail(self):
        tokenizer = FakeTokenizer()
        body_tokens = [f"body-token-{index}" for index in range(700)]
        serialised = serialise_classifier_input(
            "short subject",
            " ".join(body_tokens),
            DEFAULT_HEADER_EVIDENCE,
        )
        allocation = derive_token_allocation(
            [serialised],
            tokenizer,
            tokenizer_identifier="distilbert-base-uncased",
            tokenizer_revision="a" * 40,
            training_records_sha256="b" * 64,
        )
        encoded = encode_with_token_allocation(
            serialised,
            tokenizer,
            allocation,
        )
        retained = tokenizer.tokens(encoded["input_ids"])
        self.assertIn("body-token-0", retained)
        self.assertIn("body-token-699", retained)
        self.assertIn("[SUBJECT]", retained)
        self.assertIn("[HEADER_EVIDENCE]", retained)
        self.assertIn("[BODY]", retained)


class TestDevelopmentPreparation(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.data_manifest = self.root / "data_manifest.json"
        self.training_path = self.root / "train.jsonl"
        self.validation_path = self.root / "validation.jsonl"
        self.test_trap = self.root / "test.jsonl"
        write_data_manifest(self.data_manifest)
        training = [
            record_row(f"train-{label}-{index}", label)
            for label in LABELS
            for index in range(3)
        ]
        validation = [
            record_row(f"validation-{label}", label)
            for label in LABELS
        ]
        write_jsonl(self.training_path, training)
        write_jsonl(self.validation_path, validation)
        self.test_trap.write_text("must not be opened", encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def test_prepare_does_not_probe_test_and_writes_only_development_artifacts(self):
        original_open = builtins.open

        def guarded_open(path, *args, **kwargs):
            if os.path.realpath(os.fspath(path)) == os.path.realpath(self.test_trap):
                raise AssertionError("test trap was opened")
            return original_open(path, *args, **kwargs)

        output = self.root / "run"
        with patch("builtins.open", side_effect=guarded_open):
            prepared = prepare_development_run(
                data_manifest_path=str(self.data_manifest),
                training_path=str(self.training_path),
                validation_path=str(self.validation_path),
                output_directory=str(output),
                configuration="TC-1",
                seed=TRAINING_SEEDS[0],
                base_model_identifier="distilbert-base-uncased",
                base_model_revision="a" * 40,
                tokenizer=FakeTokenizer(),
                repo_root=str(self.root),
                environment={"python": "synthetic"},
                code_state={
                    "git_head": "c" * 40,
                    "git_dirty": True,
                    "git_status_sha256": "d" * 64,
                },
            )
        self.assertEqual(len(prepared.training), 9)
        self.assertEqual(len(prepared.validation), 3)
        self.assertEqual(
            sorted(path.name for path in output.iterdir()),
            [
                "run_config.json",
                "token_allocation.json",
            ],
        )
        self.assertFalse((output / "final_evaluation.json").exists())
        run_config = json.loads((output / "run_config.json").read_text())
        self.assertEqual(run_config["precision"], "fp32")
        self.assertEqual(
            run_config["training_class_balance"]["counts"],
            dict.fromkeys(LABELS, 3),
        )
        self.assertEqual(
            len(run_config["development_inputs"]["training_sha256"]),
            64,
        )

    def test_invalid_privacy_state_fails_closed(self):
        rows = [
            record_row(f"train-{label}", label)
            for label in LABELS
        ]
        rows[0]["privacy_transform"]["review_status"] = "pending"
        write_jsonl(self.training_path, rows)
        with self.assertRaisesRegex(ValueError, "privacy"):
            prepare_development_run(
                data_manifest_path=str(self.data_manifest),
                training_path=str(self.training_path),
                validation_path=str(self.validation_path),
                output_directory=str(self.root / "run"),
                configuration="TC-1",
                seed=TRAINING_SEEDS[0],
                base_model_identifier="distilbert-base-uncased",
                base_model_revision="a" * 40,
                tokenizer=FakeTokenizer(),
                repo_root=str(self.root),
                environment={},
                code_state={},
            )

    def test_project_generation_attempt_hash_fails_closed(self):
        manifest = json.loads(self.data_manifest.read_text(encoding="utf-8"))
        manifest["generation_attempts_sha256"] = "f" * 64
        self.data_manifest.write_bytes(canonical_json_bytes(manifest))
        with self.assertRaisesRegex(ValueError, "must be null"):
            prepare_development_run(
                data_manifest_path=str(self.data_manifest),
                training_path=str(self.training_path),
                validation_path=str(self.validation_path),
                output_directory=str(self.root / "run"),
                configuration="TC-1",
                seed=TRAINING_SEEDS[0],
                base_model_identifier="distilbert-base-uncased",
                base_model_revision="a" * 40,
                tokenizer=FakeTokenizer(),
                repo_root=str(self.root),
                environment={},
                code_state={},
            )

    def test_development_record_boundaries_fail_closed(self):
        valid = record_row("boundary", LABELS[0])
        cases = {
            "schema": (
                [{**valid, "record_schema_version": "wrong"}],
                "schema",
            ),
            "record ID": (
                [{**valid, "record_id": "short"}],
                "SHA-256",
            ),
            "duplicate ID": (
                [valid, dict(valid)],
                "duplicate",
            ),
            "label": (
                [{**valid, "research_label": "other"}],
                "label",
            ),
            "inclusion": (
                [{**valid, "inclusion_status": "candidate"}],
                "not accepted",
            ),
            "privacy": (
                [{**valid, "privacy_transform": {"review_status": "pending"}}],
                "privacy",
            ),
            "subject type": (
                [{**valid, "subject": None}],
                "subject and body",
            ),
            "empty text": (
                [{**valid, "subject": "", "body_text": ""}],
                "classifier text",
            ),
            "header evidence": (
                [{**valid, "header_evidence": {}}],
                "header evidence",
            ),
            "content key": (
                [{**valid, "exact_content_key": "0" * 64}],
                "exact_content_key",
            ),
        }
        for name, (rows, message) in cases.items():
            with self.subTest(name=name):
                path = self.root / f"invalid-{name.replace(' ', '-')}.jsonl"
                write_jsonl(path, rows)
                with self.assertRaisesRegex(ValueError, message):
                    load_development_records(path)

        empty = self.root / "empty.jsonl"
        empty.write_text("", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "empty"):
            load_development_records(empty)

    def test_fp16_requires_gpu_before_loading_data(self):
        with patch("train.torch.cuda.is_available", return_value=False):
            with self.assertRaisesRegex(RuntimeError, "FP16 training requires a GPU"):
                train.run(SimpleNamespace(precision="fp16"))

    def test_train_run_smoke_writes_only_development_candidate_artifacts(self):
        output = self.root / "train-run"
        original_open = builtins.open

        def guarded_open(path, *args, **kwargs):
            if os.path.realpath(os.fspath(path)) == os.path.realpath(self.test_trap):
                raise AssertionError("test trap was opened")
            return original_open(path, *args, **kwargs)

        args = SimpleNamespace(
            data_manifest=str(self.data_manifest),
            train=str(self.training_path),
            validation=str(self.validation_path),
            out=str(output),
            configuration="TC-1",
            seed=TRAINING_SEEDS[0],
            base_model="distilbert-base-uncased",
            base_model_revision="a" * 40,
            repo_root=str(self.root),
        )
        fake_tokenizer = FakeTokenizer()
        fake_model = FakeModel()
        fake_scheduler = Mock()
        with (
            patch("builtins.open", side_effect=guarded_open),
            patch.object(
                train.AutoTokenizer,
                "from_pretrained",
                return_value=fake_tokenizer,
            ),
            patch.object(
                train.AutoModelForSequenceClassification,
                "from_pretrained",
                return_value=fake_model,
            ),
            patch.object(
                train,
                "get_linear_schedule_with_warmup",
                return_value=fake_scheduler,
            ),
            patch(
                "experiment_runner.capture_environment",
                return_value={"python": "synthetic"},
            ),
            patch(
                "experiment_runner.capture_code_state",
                return_value={
                    "git_head": "c" * 40,
                    "git_dirty": True,
                    "git_status_sha256": "d" * 64,
                },
            ),
        ):
            result = train.run(args)

        self.assertEqual(result["status"], "development_candidate_not_frozen")
        self.assertEqual(result["precision"], "fp32")
        self.assertTrue(all(row["skipped_optimiser_updates"] == 0 for row in result["epochs"]))
        self.assertEqual(len(result["epochs"]), TRAINING_CONFIGS["TC-1"]["epochs"])
        self.assertEqual(fake_scheduler.step.call_count, 3)
        self.assertTrue((output / "run_result.json").is_file())
        self.assertTrue((output / "candidate_model" / "model.safetensors").is_file())
        self.assertFalse((output / "final_evaluation.json").exists())
        self.assertFalse((output / "freeze_manifest.json").exists())

        args.pilot = True
        args.out = str(self.root / "pilot-run")
        with (
            patch.object(train.AutoTokenizer, "from_pretrained", return_value=fake_tokenizer),
            patch.object(train.AutoModelForSequenceClassification, "from_pretrained", return_value=FakeModel()),
        ):
            report = train.run(args)
        self.assertEqual(report["status"], "development_pilot")
        self.assertTrue((Path(args.out) / "pilot_result.json").is_file())
        self.assertFalse((Path(args.out) / "candidate_model").exists())
        with self.assertRaisesRegex(ValueError, "pilot results cannot enter"):
            select_experiment([report])

    def test_real_distilbert_checkpoint_uses_the_training_token_policy(self):
        with self.training_path.open("a", encoding="utf-8") as training:
            training.write(json.dumps(record_row("extra-legitimate", LABELS[0])) + "\n")
        vocabulary = {"[PAD]": 0, "[UNK]": 1, "[CLS]": 2, "[SEP]": 3}
        backend = Tokenizer(WordPiece(vocabulary, unk_token="[UNK]"))
        backend.pre_tokenizer = Whitespace()
        backend.post_processor = TemplateProcessing(
            single="[CLS] $A [SEP]",
            special_tokens=[("[CLS]", 2), ("[SEP]", 3)],
        )
        tokenizer = PreTrainedTokenizerFast(
            tokenizer_object=backend,
            unk_token="[UNK]", pad_token="[PAD]",
            cls_token="[CLS]", sep_token="[SEP]",
            model_input_names=["input_ids", "attention_mask"],
        )
        base = self.root / "tiny-base"
        tokenizer.save_pretrained(base)
        model = DistilBertForSequenceClassification(DistilBertConfig(
            vocab_size=len(vocabulary), n_layers=1, dim=16, hidden_dim=32,
            n_heads=2, num_labels=len(LABELS),
        ))
        model.save_pretrained(base)
        output = self.root / "real-run"
        with patch("experiment_runner.capture_code_state", return_value={"git_head": "0" * 40, "git_dirty": False, "source_files": {}}):
            result = train.run(SimpleNamespace(
                data_manifest=str(self.data_manifest), train=str(self.training_path),
                validation=str(self.validation_path), out=str(output),
                configuration="TC-1", seed=TRAINING_SEEDS[0], base_model=str(base),
                base_model_revision="a" * 40, repo_root=os.path.dirname(os.path.dirname(SRC)),
            ))
        candidate = output / "candidate_model"
        allocation = candidate / "token_allocation.json"
        self.assertEqual(sha256_file(allocation), result["candidate_model_files"][allocation.name])
        (candidate / "run_config.json").write_bytes((output / "run_config.json").read_bytes())
        run_config = json.loads((candidate / "run_config.json").read_bytes())
        weights = run_config["training_class_balance"]["weights"]
        self.assertGreater(weights[LABELS[2]], weights[LABELS[0]])
        for name in ("calibration", "evaluation"):
            (candidate / f"{name}.json").write_text("{}", encoding="utf-8")
        classifier = DistilBertClassifier(model_dir=str(candidate))
        prediction = classifier.classify(serialise_model_text("Routine meeting", "Room confirmed."))
        self.assertEqual(list(prediction.probabilities), LABELS)
        self.assertIsNotNone(classifier.token_allocation)
        self.assertAlmostEqual(sum(prediction.probabilities.values()), 1.0, places=3)

        policy = {
            "legitimate_threshold": 0.80,
            "phishing_threshold": 0.50,
            "subclass_margin_threshold": 0.00,
        }
        temperature = 1.2
        write_json_exclusive(output / "calibration.json", {
            "temperature": temperature, "selected_policy": policy,
        })
        write_json_exclusive(output / "validation_report.json", {})
        write_json_exclusive(output / "data_manifest.json", {})
        links = {}
        for name in result["candidate_model_files"]:
            kind = "tokenizer" if name.startswith("tokenizer") else "model"
            path = candidate / name
            links[f"{kind}:{name}"] = {"path": str(path.relative_to(output)), "sha256": sha256_file(path)}
        for name in ("run_config", "calibration", "validation_report", "data_manifest"):
            path = output / f"{name}.json"
            links[name] = {"path": path.name, "sha256": sha256_file(path)}
        manifest = output / "freeze_manifest.json"
        write_json_exclusive(manifest, {
            "schema_version": FREEZE_MANIFEST_VERSION,
            "state": "model_policy_frozen",
            "input_policy_version": "fyp-email-input-v2",
            "label_map": LABELS,
            "approval_record": "test fixture",
            "temperature": temperature,
            "selected_policy": policy,
            "artifact_links": links,
        })
        with patch.dict(os.environ, {"PHISHING_FREEZE_MANIFEST": str(manifest)}):
            frozen = DistilBertClassifier()
            self.assertTrue(frozen.trained)
            self.assertEqual(frozen.token_allocation, classifier.token_allocation)
            self.assertEqual(frozen.temperature, temperature)
            for name, value in policy.items():
                self.assertEqual(getattr(frozen, name), value)
            allocation.write_bytes(allocation.read_bytes() + b" ")
            with self.assertRaisesRegex(ValueError, "artifact_links.model:token_allocation.json"):
                DistilBertClassifier()
        with self.assertRaisesRegex(ValueError, "allocation hash mismatch"):
            DistilBertClassifier(model_dir=str(candidate))


class TestSelection(unittest.TestCase):
    def test_epoch_tie_breaks_by_nll_then_earlier_epoch(self):
        selected = select_epoch(
            [
                {
                    "epoch": 1,
                    "validation_macro_f1": 0.8,
                    "validation_nll": 0.4,
                },
                {
                    "epoch": 2,
                    "validation_macro_f1": 0.8,
                    "validation_nll": 0.3,
                },
                {
                    "epoch": 3,
                    "validation_macro_f1": 0.8,
                    "validation_nll": 0.3,
                },
            ]
        )
        self.assertEqual(selected["epoch"], 2)
        with self.assertRaisesRegex(ValueError, "validation_nll"):
            select_epoch(
                [
                    {
                        "epoch": 1,
                        "validation_macro_f1": 0.8,
                        "validation_nll": float("nan"),
                    }
                ]
            )

    def test_configuration_and_median_seed_selection(self):
        runs = []
        tc1_scores = {
            TRAINING_SEEDS[0]: 0.70,
            TRAINING_SEEDS[1]: 0.80,
            TRAINING_SEEDS[2]: 0.90,
        }
        for configuration in TRAINING_CONFIGS:
            for seed in TRAINING_SEEDS:
                score = (
                    tc1_scores[seed]
                    if configuration == "TC-1"
                    else tc1_scores[seed] - 0.05
                )
                runs.append(
                    {
                        "configuration": configuration,
                        "seed": seed,
                        "epochs": [
                            {
                                "epoch": 1,
                                "validation_macro_f1": score,
                                "validation_nll": 1 - score,
                            }
                        ],
                    }
                )
        selected = select_experiment(runs)
        self.assertEqual(selected["selected_configuration"], "TC-1")
        self.assertEqual(selected["selected_seed"], TRAINING_SEEDS[1])
        runs[0]["precision"] = "fp16"
        with self.assertRaisesRegex(ValueError, "one shared training precision"):
            select_experiment(runs)
        for run in runs:
            run["precision"] = "fp16"
        self.assertEqual(select_experiment(runs)["precision"], "fp16")


class TestHoldoutTrainingPackage(unittest.TestCase):
    def test_package_exports_development_only_and_rejects_held_out_generator(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            rows = {}
            for role in ("train", "validation", "test"):
                rows[role] = sorted([
                    {**record_row(f"{role}-{index}", label), "generation": None}
                    for index, label in enumerate(LABELS)
                ], key=lambda row: row["record_id"])
                generated = next(row for row in rows[role] if row["research_label"] == LABELS[2])
                generated["generation"] = {"generator_family": "gpt" if role == "test" else "llama"}

            def write_partitions():
                records = sorted(
                    (row for group in rows.values() for row in group),
                    key=lambda row: row["record_id"],
                )
                registry = root / "records.jsonl"
                registry.write_bytes(b"".join(
                    json.dumps(row, sort_keys=True, separators=(",", ":")).encode() + b"\n"
                    for row in records
                ))
                registry_hash = sha256_file(registry)
                pooled_hash = write_json_exclusive(root / "pooled_partition_manifest.json", {
                    "manifest_id": "pooled", "records_sha256": registry_hash,
                    "partitions": {"test": []},
                })
                public_hash = "0" * 64
                outer_hash = write_json_exclusive(root / "outer_gpt_manifest.json", {
                    "manifest_id": "outer-gpt", "records_sha256": registry_hash,
                    "held_out_generator_family": "gpt", "pooled_manifest_sha256": pooled_hash,
                    "outer_public_manifest_sha256": public_hash,
                    "partitions": {role: [row["record_id"] for row in group] for role, group in rows.items()},
                    "supports": {
                        "by_label": {role: dict.fromkeys(LABELS, 1) for role in rows},
                        "by_generator": {"train": {"llama": 1}, "validation": {"llama": 1}},
                    },
                })
                manifest_path = root / "data_manifest.json"
                write_data_manifest(manifest_path)
                manifest = json.loads(manifest_path.read_bytes())
                manifest.update(records_sha256=registry_hash, pooled_partition_manifest_sha256=pooled_hash,
                                outer_public_manifest_sha256=public_hash, outer_gpt_manifest_sha256=outer_hash)
                manifest_path.write_bytes(canonical_json_bytes(manifest))
                return sha256_file(manifest_path), outer_hash

            data_hash, outer_hash = write_partitions()
            package = root / "holdout.zip"
            with patch.object(training_package, "T5_DATA_MANIFEST_SHA256", data_hash), patch.object(
                training_package, "capture_code_state",
                return_value={"git_head": "0" * 40, "git_dirty": False, "source_files": {}},
            ):
                training_package.build_package(root, package, "gpt")
                exported = root / "exported"
                with ZipFile(package) as archive:
                    self.assertEqual(set(archive.namelist()), {
                        *training_package.SOURCE_FILES, *training_package.INPUT_FILES,
                        training_package.LAUNCHER, training_package.PACKAGE_MANIFEST,
                    })
                    archive.extractall(exported)
                manifest = training_package.verify_package(exported)
            self.assertEqual(manifest["partition_manifest_sha256"], outer_hash)
            for role in ("train", "validation"):
                lines = (exported / f"{role}.jsonl").read_text().splitlines()
                self.assertEqual([json.loads(line) for line in lines], rows[role])

            for path in ("pooled_partition_manifest.json", "outer_gpt_manifest.json"):
                (root / path).unlink()
            next(row for row in rows["train"] if row["generation"])["generation"]["generator_family"] = "gpt"
            data_hash, _ = write_partitions()
            rejected = root / "rejected.zip"
            with patch.object(training_package, "T5_DATA_MANIFEST_SHA256", data_hash), patch.object(
                training_package, "capture_code_state",
                return_value={"git_head": "0" * 40, "git_dirty": False, "source_files": {}},
            ):
                with self.assertRaisesRegex(ValueError, "Invalid generator family"):
                    training_package.build_package(root, rejected, "gpt")
            self.assertFalse(rejected.exists())


class TestArtifactsAndSeal(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.links = {}
        for name in (
            "data_manifest",
            "run_config",
            "validation_report",
            "calibration",
            "model:weights",
            "tokenizer:vocab",
        ):
            path = self.root / f"{name.replace(':', '_')}.json"
            path.write_text(name + "\n", encoding="utf-8")
            self.links[name] = {
                "path": path.name,
                "sha256": sha256_file(path),
            }
        self.freeze_path = self.root / "freeze_manifest.json"
        self.freeze_path.write_bytes(
            canonical_json_bytes(
                {
                    "schema_version": FREEZE_MANIFEST_VERSION,
                    "state": "model_policy_frozen",
                    "input_policy_version": "fyp-email-input-v2",
                    "label_map": LABELS,
                    "approval_record": "owner approved freeze",
                    "temperature": 1.2,
                    "selected_policy": {
                        "legitimate_threshold": 0.7,
                        "phishing_threshold": 0.7,
                        "subclass_margin_threshold": 0.15,
                    },
                    "artifact_links": self.links,
                }
            )
        )
        self.test_manifest = self.root / "test_manifest.json"
        self.test_manifest.write_text('{"sealed": true}\n', encoding="utf-8")
        self.test_hash = sha256_file(self.test_manifest)

    def tearDown(self):
        self.temp.cleanup()

    def test_approval_binds_the_exact_reviewed_candidate(self):
        candidate = json.loads(self.freeze_path.read_text())
        candidate.update(schema_version="fyp-freeze-candidate-v1", state="pending_owner_approval")
        self.freeze_path.unlink()
        candidate_path = self.root / "freeze_candidate.json"
        digest = write_json_exclusive(candidate_path, candidate)
        with self.assertRaisesRegex(ValueError, "approved candidate mismatch"):
            freeze(self.root, "0" * 64, "approved")
        self.assertFalse(self.freeze_path.exists())
        manifest = freeze(self.root, digest, "approved")
        frozen, _ = validate_freeze_manifest(manifest)
        self.assertEqual(frozen["artifact_links"]["approved_candidate"]["sha256"], digest)
        self.assertEqual(frozen["selected_policy"], candidate["selected_policy"])

    def test_pooled_test_export_preserves_frozen_ids_and_order(self):
        records = [record_row(str(i), label) for i, label in enumerate(LABELS)]
        for row in records:
            row["source_collection_id"] = "synthetic-source"
        records.sort(key=lambda row: row["record_id"])
        registry = self.root / "records.jsonl"
        registry.write_text("".join(
            json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n"
            for row in records
        ))
        registry_hash = sha256_file(registry)
        pooled = self.root / "pooled.json"
        write_json_exclusive(pooled, {
            "manifest_id": "pooled",
            "records_sha256": registry_hash,
            "partitions": {
                "train": [], "validation": [],
                "test": [row["record_id"] for row in records],
            },
            "supports": {"by_label": {"test": dict.fromkeys(LABELS, 1)}},
        })
        output = self.root / "test.jsonl"
        sources = materialise_test(str(pooled), registry, output, {"records_sha256": registry_hash})
        self.assertEqual(sources, ["synthetic-source"] * 3)
        self.assertEqual(output.read_bytes(), registry.read_bytes())

    def test_canonical_json_and_exclusive_write_are_stable(self):
        self.assertEqual(
            canonical_json_bytes({"b": 1, "a": 2}),
            b'{\n  "a": 2,\n  "b": 1\n}\n',
        )
        path = self.root / "exclusive.json"
        write_json_exclusive(path, {"value": 1})
        with self.assertRaises(FileExistsError):
            write_json_exclusive(path, {"value": 2})

    def test_outer_freeze_cannot_open_pooled_test(self):
        freeze_manifest = json.loads(self.freeze_path.read_text())
        freeze_manifest["schema_version"] = OUTER_FREEZE_SCHEMA
        self.freeze_path.write_bytes(canonical_json_bytes(freeze_manifest))
        access = self.root / "access.json"
        loader = Mock()
        with self.assertRaisesRegex(ValueError, "unsupported freeze manifest schema"):
            authorise_final_test_load(
                freeze_manifest_path=str(self.freeze_path),
                test_manifest_path=str(self.test_manifest),
                expected_test_manifest_sha256=self.test_hash,
                access_record_path=str(access),
                loader=loader,
            )
        loader.assert_not_called()
        self.assertFalse(access.exists())

    def test_outer_evaluation_requires_all_three_freezes_before_loading(self):
        incomplete = self.root / "outer_freeze_set.json"
        digest = write_json_exclusive(incomplete, {
            "schema_version": "fyp-generator-holdout-freeze-set-v1",
            "state": "all_outer_models_and_policies_frozen",
            "folds": {"gpt": {}},
        })
        with patch("final_evaluation._evaluate") as evaluate:
            with self.assertRaisesRegex(ValueError, "All registered outer freezes"):
                run_outer(incomplete, self.root, digest)
        evaluate.assert_not_called()

    def test_outer_test_export_requires_the_held_out_generator(self):
        rows = [record_row(str(i), label) for i, label in enumerate(LABELS)]
        for row in rows:
            row["source_collection_id"] = "synthetic-source"
        rows[2]["generation"] = {"generator_family": "gpt"}
        rows.sort(key=lambda row: row["record_id"])
        registry = self.root / "records.jsonl"
        registry.write_text("".join(
            json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n" for row in rows
        ))
        ids = [row["record_id"] for row in rows]
        data = {"records_sha256": sha256_file(registry), "pooled_partition_manifest_sha256": "a" * 64}
        partition = {
            "manifest_id": "outer-gpt",
            "held_out_generator_family": "gpt",
            "records_sha256": data["records_sha256"],
            "pooled_manifest_sha256": data["pooled_partition_manifest_sha256"],
            "partitions": {"train": [], "validation": [], "test": ids},
            "supports": {
                "by_label": {"test": dict.fromkeys(LABELS, 1)},
                "by_generator": {"test": {"gpt": 1}},
            },
            "cross_experiment_reuse": [
                {"record_id": record_id, "pooled_role": "train"} for record_id in ids
            ],
        }
        manifest = self.root / "outer-gpt.json"
        write_json_exclusive(manifest, partition)
        metadata = {}
        materialise_test(
            str(manifest), registry, self.root / "outer.jsonl", data,
            outer_family="gpt", outer_metadata=metadata,
        )
        self.assertEqual(metadata["held_out_generator_support"], 1)
        self.assertEqual(metadata["outer_test_reuse_by_pooled_role"], {"train": 3})
        with self.assertRaisesRegex(ValueError, "does not belong"):
            materialise_test(str(manifest), registry, self.root / "wrong.jsonl", data, outer_family="llama")

    def test_access_record_exists_before_loader_and_blocks_rerun(self):
        access_record = self.root / "access.json"

        def loader(path):
            self.assertTrue(access_record.exists())
            return Path(path).read_text(encoding="utf-8")

        result = authorise_final_test_load(
            freeze_manifest_path=str(self.freeze_path),
            test_manifest_path=str(self.test_manifest),
            expected_test_manifest_sha256=self.test_hash,
            access_record_path=str(access_record),
            loader=loader,
        )
        self.assertIn("sealed", result)
        blocked_loader = Mock(side_effect=AssertionError("must not run"))
        with self.assertRaises(FileExistsError):
            authorise_final_test_load(
                freeze_manifest_path=str(self.freeze_path),
                test_manifest_path=str(self.test_manifest),
                expected_test_manifest_sha256=self.test_hash,
                access_record_path=str(access_record),
                loader=blocked_loader,
            )
        blocked_loader.assert_not_called()

    def test_tampered_link_fails_before_access_or_loader(self):
        linked = self.root / self.links["calibration"]["path"]
        linked.write_text("tampered\n", encoding="utf-8")
        access_record = self.root / "tampered-access.json"
        loader = Mock(side_effect=AssertionError("must not run"))
        with self.assertRaisesRegex(ValueError, "mismatch"):
            authorise_final_test_load(
                freeze_manifest_path=str(self.freeze_path),
                test_manifest_path=str(self.test_manifest),
                expected_test_manifest_sha256=self.test_hash,
                access_record_path=str(access_record),
                loader=loader,
            )
        self.assertFalse(access_record.exists())
        loader.assert_not_called()

    def test_invalid_frozen_policy_fails_before_access_or_loader(self):
        manifest = json.loads(self.freeze_path.read_text(encoding="utf-8"))
        manifest["selected_policy"]["legitimate_threshold"] = 0.73
        self.freeze_path.write_bytes(canonical_json_bytes(manifest))
        access_record = self.root / "invalid-policy-access.json"
        loader = Mock(side_effect=AssertionError("must not run"))
        with self.assertRaisesRegex(ValueError, "registered grid"):
            authorise_final_test_load(
                freeze_manifest_path=str(self.freeze_path),
                test_manifest_path=str(self.test_manifest),
                expected_test_manifest_sha256=self.test_hash,
                access_record_path=str(access_record),
                loader=loader,
            )
        self.assertFalse(access_record.exists())
        loader.assert_not_called()


class TestValidationCandidate(unittest.TestCase):
    def test_pending_candidate_cannot_unlock_final_test(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            model = root / "candidate_model"
            model.mkdir()
            allocation_hash = write_json_exclusive(model / "token_allocation.json", {})
            write_data_manifest(root / "data_manifest.json")
            write_jsonl(root / "validation.jsonl", [
                record_row(str(i), label) for i, label in enumerate(LABELS)
            ])
            run = {"configuration": "TC-1", "seed": 20260726}
            inputs = {"validation_sha256": sha256_file(root / "validation.jsonl")}
            config_hash = write_json_exclusive(root / "run_config.json", {
                **run,
                "base_model_revision": "a" * 40,
                "data_manifest_sha256": sha256_file(root / "data_manifest.json"),
                "development_inputs": inputs,
                "token_allocation_sha256": allocation_hash,
            })
            labels = np.arange(3, dtype=np.int64)
            logits = np.eye(3, dtype=np.float32) * 5
            model_files = {"token_allocation.json": allocation_hash}
            result_hash = write_json_exclusive(root / "run_result.json", {
                **run,
                "run_config_sha256": config_hash,
                "candidate_model_files": model_files,
                "selected_epoch": {"epoch": 1, "validation_metrics": per_class_metrics(labels, labels, LABELS)},
            })
            write_json_exclusive(root / "selection.json", {
                "selected_configuration": "TC-1",
                "selected_seed": 20260726,
            })
            inference = root / "inference"
            inference.mkdir()
            arrays = {}
            for name, array in (("validation_logits.npy", logits), ("validation_labels.npy", labels)):
                path = inference / name
                np.save(path, array)
                arrays[name] = {
                    "sha256": sha256_file(path), "shape": list(array.shape), "dtype": array.dtype.name,
                }
            write_json_exclusive(inference / "validation_output_manifest.json", {
                "schema_version": "fyp-validation-output-v1",
                "validation_records_sha256": inputs["validation_sha256"],
                "run_result_sha256": result_hash,
                "run_config_sha256": config_hash,
                "candidate_model_files": model_files,
                "label_map": LABELS,
                "record_order": "validation.jsonl",
                "arrays": arrays,
            })
            path = inference / "validation_logits.npy"
            np.save(path, logits + 1)
            with self.assertRaisesRegex(ValueError, "validation_logits.npy mismatch"):
                finalise(root)
            self.assertFalse((root / "freeze_candidate.json").exists())
            np.save(path, logits)
            finalise(root)
            candidate = root / "freeze_candidate.json"
            data = json.loads(candidate.read_text())
            self.assertEqual(data["state"], "pending_owner_approval")
            for entry in data["artifact_links"].values():
                self.assertEqual(sha256_file(root / entry["path"]), entry["sha256"])
            with self.assertRaisesRegex(ValueError, "unsupported freeze manifest schema"):
                validate_freeze_manifest(candidate)


if __name__ == "__main__":
    unittest.main(verbosity=2)
