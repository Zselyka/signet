# -*- coding: utf-8 -*-
"""Focused unit tests for system/docker/benchmark_deployment.py (T13 Phase B).

Run from the repository root:
    system/.venv/bin/python system/tests/test_benchmark_deployment.py
"""
from __future__ import annotations

import ast
import base64
import dataclasses
import hashlib
import io
import json
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCKER_DIR = REPO_ROOT / "system" / "docker"
SRC_DIR = REPO_ROOT / "system" / "src"
sys.path.insert(0, str(DOCKER_DIR))
sys.path.insert(0, str(SRC_DIR))

import benchmark_deployment as bd  # noqa: E402
from email_input import from_eml_bytes  # noqa: E402


def _make_valid_13_link_bundle(bundle_dir: Path) -> Path:
    """Create a complete, hash-consistent 13-link classifier freeze bundle."""
    link_paths = {
        "approved_candidate": "freeze_candidate.json",
        "calibration": "calibration.json",
        "data_manifest": "data_manifest.json",
        "model:config.json": "candidate_model/config.json",
        "model:model.safetensors": "candidate_model/model.safetensors",
        "model:token_allocation.json": "candidate_model/token_allocation.json",
        "owner_approval": "freeze_approval.json",
        "run_config": "run_config.json",
        "run_result": "run_result.json",
        "tokenizer:tokenizer.json": "candidate_model/tokenizer.json",
        "tokenizer:tokenizer_config.json": "candidate_model/tokenizer_config.json",
        "validation_output": "inference/validation_output_manifest.json",
        "validation_report": "validation_report.json",
    }
    artifact_links: dict[str, dict[str, str]] = {}
    for link_name, rel_path in link_paths.items():
        target = bundle_dir / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        content = f"synthetic payload for {link_name}\n".encode("utf-8")
        target.write_bytes(content)
        artifact_links[link_name] = {
            "path": rel_path,
            "sha256": hashlib.sha256(content).hexdigest(),
        }

    manifest = {
        "schema_version": bd.EXPECTED_FREEZE_SCHEMA,
        "state": "model_policy_frozen",
        "input_policy_version": bd.EXPECTED_INPUT_POLICY,
        "label_map": list(bd.EXPECTED_LABELS),
        "approval_record": "freeze_approval.json",
        "configuration": "TC-1",
        "seed": 20260726,
        "epoch": 1,
        "temperature": 1.2000000000000002,
        "selected_policy": {
            "legitimate_threshold": 0.8,
            "phishing_threshold": 0.5,
            "subclass_margin_threshold": 0.0,
        },
        "artifact_links": artifact_links,
    }
    manifest_path = bundle_dir / "freeze_manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return manifest_path


def _make_valid_ollama_store(ollama_dir: Path, model_tag: str = "llama3.1:8b-instruct-q2_K") -> None:
    """Create a minimal readable synthetic Ollama store matching the OCI manifest layout."""
    blobs_dir = ollama_dir / "blobs"
    blobs_dir.mkdir(parents=True, exist_ok=True)
    cfg_bytes = b'{"model_format":"gguf"}'
    layer_bytes = b"synthetic-gguf-payload" * 16
    cfg_digest = "sha256:" + hashlib.sha256(cfg_bytes).hexdigest()
    layer_digest = "sha256:" + hashlib.sha256(layer_bytes).hexdigest()
    (blobs_dir / cfg_digest.replace(":", "-")).write_bytes(cfg_bytes)
    (blobs_dir / layer_digest.replace(":", "-")).write_bytes(layer_bytes)

    manifest_path = bd.resolve_ollama_manifest_path(ollama_dir, model_tag)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest = {
        "schemaVersion": 2,
        "config": {"digest": cfg_digest, "size": len(cfg_bytes)},
        "layers": [{"digest": layer_digest, "size": len(layer_bytes)}],
    }
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")


class TestMemoryAndNumericMath(unittest.TestCase):
    def test_parse_size_to_mib_binary_and_decimal_units(self):
        self.assertAlmostEqual(bd.parse_size_to_mib("1048576B"), 1.0, places=6)
        self.assertAlmostEqual(bd.parse_size_to_mib("512KiB"), 0.5, places=6)
        self.assertAlmostEqual(bd.parse_size_to_mib("312.5MiB"), 312.5, places=6)
        self.assertAlmostEqual(bd.parse_size_to_mib("2GiB"), 2048.0, places=6)
        self.assertAlmostEqual(bd.parse_size_to_mib("1TiB"), 1024.0 * 1024.0, places=6)

        # Decimal SI units convert accurately via 1000^k / 1024^2.
        self.assertAlmostEqual(bd.parse_size_to_mib("1000kB"), 1_000_000 / (1024 ** 2), places=6)
        self.assertAlmostEqual(bd.parse_size_to_mib("1000KB"), 1_000_000 / (1024 ** 2), places=6)
        self.assertAlmostEqual(bd.parse_size_to_mib("100MB"), 100_000_000 / (1024 ** 2), places=6)
        self.assertAlmostEqual(bd.parse_size_to_mib("3.4 GB"), 3_400_000_000 / (1024 ** 2), places=4)
        self.assertAlmostEqual(bd.parse_size_to_mib("0B"), 0.0, places=6)

    def test_parse_size_to_mib_rejects_invalid_tokens(self):
        for bad in ("", "--", "123", "10XB", "-5MiB", "NaNMiB"):
            with self.assertRaises(ValueError):
                bd.parse_size_to_mib(bad)

    def test_parse_mem_usage_and_percent(self):
        used, limit = bd.parse_mem_usage("412.5MiB / 7.641GiB")
        self.assertAlmostEqual(used, 412.5, places=4)
        self.assertAlmostEqual(limit, 7.641 * 1024.0, places=3)
        self.assertAlmostEqual(bd.parse_percent("18.42%"), 18.42, places=4)
        self.assertIsNone(bd.parse_percent("--"))
        self.assertIsNone(bd.parse_percent("N/A"))
        with self.assertRaises(ValueError):
            bd.parse_mem_usage("412.5MiB")

    def test_percentile_and_summarize_numeric(self):
        self.assertEqual(bd.percentile([42.0], 50.0), 42.0)
        self.assertEqual(bd.percentile([42.0], 95.0), 42.0)
        values = [10.0, 20.0, 30.0, 40.0, 50.0]
        self.assertAlmostEqual(bd.percentile(values, 0.0), 10.0, places=6)
        self.assertAlmostEqual(bd.percentile(values, 50.0), 30.0, places=6)
        self.assertAlmostEqual(bd.percentile(values, 95.0), 48.0, places=6)
        self.assertAlmostEqual(bd.percentile(values, 100.0), 50.0, places=6)

        # Unsorted input with even length.
        even_vals = [100.0, 10.0, 40.0, 20.0]
        self.assertAlmostEqual(bd.percentile(even_vals, 50.0), 30.0, places=6)
        self.assertAlmostEqual(bd.percentile(even_vals, 95.0), 91.0, places=6)

        summary = bd.summarize_numeric([10.0, 20.0, 30.0, 40.0, 50.0], decimals=2)
        self.assertEqual(
            summary,
            {"count": 5, "mean": 30.0, "median": 30.0, "p95": 48.0, "min": 10.0, "max": 50.0},
        )
        empty = bd.summarize_numeric([])
        self.assertEqual(empty["count"], 0)
        self.assertIsNone(empty["mean"])

        with self.assertRaises(ValueError):
            bd.percentile([], 50.0)
        with self.assertRaises(ValueError):
            bd.percentile([1.0], 101.0)


class TestWordCountAndVerdictInvariance(unittest.TestCase):
    def test_g7_word_count_matches_review_commentary_contract(self):
        self.assertEqual(bd.count_g7_words(""), 0)
        self.assertEqual(bd.count_g7_words("... --- !!!"), 0)
        # Curly apostrophe, straight apostrophe, and hyphenated compound stay single words.
        sample = "Today’s urgency-related wording doesn't prove AI-text authorship."
        self.assertEqual(bd.count_g7_words(sample), 7)

        # Verify boundary around 130-word G7 limit.
        words_130 = " ".join(["word"] * 130)
        words_131 = " ".join(["word"] * 131)
        self.assertEqual(bd.count_g7_words(words_130), 130)
        self.assertLessEqual(bd.count_g7_words(words_130), bd.MAX_COMMENTARY_WORDS)
        self.assertGreater(bd.count_g7_words(words_131), bd.MAX_COMMENTARY_WORDS)

    def test_verdict_invariance_helper_dataclass_and_dict(self):
        @dataclasses.dataclass
        class _DummyClassification:
            probabilities: dict[str, float]
            verdict: str
            confidence: float
            temperature: float

        cls_obj = _DummyClassification(
            probabilities={
                "legitimate email": 0.0021,
                "phishing with lower AI-text resemblance": 0.9977,
                "phishing with higher AI-text resemblance": 0.0002,
            },
            verdict="phishing with lower AI-text resemblance",
            confidence=0.9979,
            temperature=1.2,
        )
        before = bd.snapshot_classification(cls_obj)
        after = bd.snapshot_classification(cls_obj)
        bd.assert_verdict_invariant(before, after, context="unchanged")

        # Mutate a single field and verify AssertionError is raised.
        cls_obj.verdict = "legitimate email"
        mutated = bd.snapshot_classification(cls_obj)
        with self.assertRaises(AssertionError):
            bd.assert_verdict_invariant(before, mutated, context="mutated")

        # Dict inputs with different key insertion orders produce identical snapshots.
        snap_a = bd.snapshot_classification({"b": 2, "a": 1})
        snap_b = bd.snapshot_classification({"a": 1, "b": 2})
        bd.assert_verdict_invariant(snap_a, snap_b)


class TestManifestAndOllamaStoreValidation(unittest.TestCase):
    def test_valid_13_link_manifest_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "classifier"
            bundle.mkdir()
            _make_valid_13_link_bundle(bundle)
            report = bd.verify_freeze_manifest_bundle(bundle)
            self.assertTrue(report["ok"], report["errors"])
            self.assertEqual(report["verified_links_count"], 13)
            self.assertEqual(report["declared_links_count"], 13)
            self.assertEqual(report["missing_expected_links"], [])
            self.assertEqual(report["mismatched_links"], [])
            self.assertRegex(report["manifest_sha256"], r"^[0-9a-f]{64}$")
            self.assertEqual(report["directory"]["file_count"], 14)
            self.assertTrue(report["directory"]["readable"])

    def test_tampered_linked_file_fails_manifest_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "classifier"
            bundle.mkdir()
            _make_valid_13_link_bundle(bundle)
            # Tamper one byte in model.safetensors.
            (bundle / "candidate_model" / "model.safetensors").write_bytes(b"tampered weights")
            report = bd.verify_freeze_manifest_bundle(bundle)
            self.assertFalse(report["ok"])
            self.assertIn("model:model.safetensors", report["mismatched_links"])
            self.assertEqual(report["verified_links_count"], 12)

    def test_missing_expected_link_and_path_traversal_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "classifier"
            bundle.mkdir()
            manifest_path = _make_valid_13_link_bundle(bundle)
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
            del data["artifact_links"]["validation_report"]
            manifest_path.write_text(json.dumps(data), encoding="utf-8")

            report = bd.verify_freeze_manifest_bundle(bundle)
            self.assertFalse(report["ok"])
            self.assertIn("validation_report", report["missing_expected_links"])

            # Restore key but point it outside the bundle directory.
            outside = Path(tmp) / "outside.json"
            outside.write_bytes(b"{}")
            data["artifact_links"]["validation_report"] = {
                "path": "../outside.json",
                "sha256": hashlib.sha256(b"{}").hexdigest(),
            }
            manifest_path.write_text(json.dumps(data), encoding="utf-8")
            traversal_report = bd.verify_freeze_manifest_bundle(bundle)
            self.assertFalse(traversal_report["ok"])
            self.assertIn("validation_report", traversal_report["mismatched_links"])

    def test_ollama_models_dir_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            ollama_dir = Path(tmp) / "ollama"
            _make_valid_ollama_store(ollama_dir)
            ok_report = bd.verify_ollama_models_dir(ollama_dir, "llama3.1:8b-instruct-q2_K")
            self.assertTrue(ok_report["ok"], ok_report["errors"])
            self.assertTrue(ok_report["manifest_present"])
            self.assertTrue(ok_report["manifest_layers_verified"])
            self.assertEqual(ok_report["directory"]["file_count"], 3)

            missing_tag = bd.verify_ollama_models_dir(ollama_dir, "llama3.1:8b")
            self.assertFalse(missing_tag["ok"])
            self.assertFalse(missing_tag["manifest_present"])


class TestWindowsNonLocalPathRisk(unittest.TestCase):
    def test_not_applicable_on_linux(self):
        report = bd.check_windows_path_risk(
            {"compose_file": "/opt/signet/system/docker/compose.yaml"},
            platform_name="linux",
        )
        self.assertFalse(report["applicable"])
        self.assertTrue(report["ok"])
        self.assertEqual(report["blocking_issues"], [])
        self.assertEqual(report["warnings"], [])

    def test_windows_local_c_ntfs_passes_cleanly(self):
        report = bd.check_windows_path_risk(
            {
                "compose_file": r"C:\stage\system\docker\compose.yaml",
                "classifier_dir": r"\\?\C:\stage\system\data\deployment\classifier",
            },
            platform_name="win32",
            drive_type_resolver=lambda root: bd.DRIVE_FIXED,
            filesystem_resolver=lambda root: "NTFS",
        )
        self.assertTrue(report["applicable"])
        self.assertTrue(report["ok"])
        self.assertEqual(report["blocking_issues"], [])
        self.assertEqual(report["warnings"], [])

    def test_windows_remote_j_drive_is_blocked_with_c_staging_advice(self):
        report = bd.check_windows_path_risk(
            {"classifier_dir": r"Z:\remote-share\system\data\deployment\classifier"},
            platform_name="win32",
            drive_type_resolver=lambda root: bd.DRIVE_REMOTE if root.upper() == "Z:\\" else bd.DRIVE_FIXED,
            filesystem_resolver=lambda root: "FUSE-rclone",
        )
        self.assertTrue(report["applicable"])
        self.assertFalse(report["ok"])
        self.assertTrue(report["blocking_issues"])
        self.assertIn("C:\\", report["blocking_issues"][0])
        self.assertTrue(report["paths"]["classifier_dir"]["blocking"])

    def test_windows_fuse_filesystem_even_when_fixed_is_blocked(self):
        report = bd.check_windows_path_risk(
            {"ollama_models_dir": r"Z:\remote-share\system\data\deployment\ollama"},
            platform_name="win32",
            drive_type_resolver=lambda root: bd.DRIVE_FIXED,
            filesystem_resolver=lambda root: "WinFsp-rclone",
        )
        self.assertFalse(report["ok"])
        self.assertTrue(any("WinFsp-rclone" in msg for msg in report["blocking_issues"]))

    def test_windows_unc_path_is_blocked(self):
        report = bd.check_windows_path_risk(
            {"compose_file": r"\\fileserver\share\system\docker\compose.yaml"},
            platform_name="win32",
            drive_type_resolver=lambda root: bd.DRIVE_REMOTE,
            filesystem_resolver=lambda root: None,
        )
        self.assertFalse(report["ok"])
        self.assertTrue(report["paths"]["compose_file"]["is_unc"])
        self.assertTrue(report["blocking_issues"])

    def test_windows_local_non_c_ntfs_warns_without_blocking(self):
        report = bd.check_windows_path_risk(
            {"ollama_models_dir": r"D:\fyp\ollama"},
            platform_name="win32",
            drive_type_resolver=lambda root: bd.DRIVE_FIXED,
            filesystem_resolver=lambda root: "NTFS",
        )
        self.assertTrue(report["ok"])
        self.assertEqual(report["blocking_issues"], [])
        self.assertTrue(any("non-C:" in w and "C:\\" in w for w in report["warnings"]))


class TestStatsSamplerAndAggregation(unittest.TestCase):
    def setUp(self):
        self.container_map = {
            "app": "111111111111aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "ollama": "222222222222bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "web": "333333333333cccccccccccccccccccccccccccccccccccccccccccccccccccc",
        }

    def test_parse_docker_stats_output_tabs_and_json_and_scope_enforcement(self):
        tab_output = "\n".join(
            [
                "111111111111\tfyp-app-1\t512MiB / 7.641GiB\t6.54%\t12.50%",
                "222222222222\tfyp-ollama-1\t1.5GiB / 7.641GiB\t19.63%\t185.00%",
                "333333333333\tfyp-web-1\t512KiB / 7.641GiB\t0.01%\t0.10%",
            ]
        )
        parsed = bd.parse_docker_stats_output(tab_output, self.container_map)
        self.assertEqual(set(parsed), {"app", "ollama", "web"})
        self.assertAlmostEqual(parsed["app"]["mem_mib"], 512.0, places=3)
        self.assertAlmostEqual(parsed["ollama"]["mem_mib"], 1536.0, places=3)
        self.assertAlmostEqual(parsed["web"]["mem_mib"], 0.5, places=3)
        self.assertAlmostEqual(parsed["ollama"]["cpu_perc"], 185.0, places=2)

        json_output = json.dumps(
            {
                "ID": self.container_map["app"],
                "Name": "fyp-app-1",
                "MemUsage": "100MB / 1GB",
                "MemPerc": "10.0%",
                "CPUPerc": "2.5%",
            }
        )
        parsed_json = bd.parse_docker_stats_output(json_output, self.container_map)
        self.assertAlmostEqual(parsed_json["app"]["mem_mib"], 100_000_000 / (1024 ** 2), places=2)

        # Reject stray container outside the 3 resolved IDs.
        stray_output = "999999999999\tother-container\t50MiB / 8GiB\t1.0%\t0.5%"
        with self.assertRaises(ValueError):
            bd.parse_docker_stats_output(stray_output, self.container_map)

    def test_docker_stats_sampler_phases_boundary_snapshots_and_peaks(self):
        # Feed phase-dependent synthetic readings via stats_runner.
        readings = iter(
            [
                # idle start & end
                "111111111111\tapp\t100MiB / 8GiB\t1.2%\t1.0%\n"
                "222222222222\tollama\t50MiB / 8GiB\t0.6%\t0.2%\n"
                "333333333333\tweb\t4MiB / 8GiB\t0.05%\t0.0%",
                "111111111111\tapp\t110MiB / 8GiB\t1.3%\t1.0%\n"
                "222222222222\tollama\t50MiB / 8GiB\t0.6%\t0.2%\n"
                "333333333333\tweb\t4MiB / 8GiB\t0.05%\t0.0%",
                # cold_classify start & end (app spikes to 600 MiB)
                "111111111111\tapp\t200MiB / 8GiB\t2.4%\t40.0%\n"
                "222222222222\tollama\t50MiB / 8GiB\t0.6%\t0.2%\n"
                "333333333333\tweb\t4MiB / 8GiB\t0.05%\t0.0%",
                "111111111111\tapp\t600MiB / 8GiB\t7.3%\t120.0%\n"
                "222222222222\tollama\t50MiB / 8GiB\t0.6%\t0.2%\n"
                "333333333333\tweb\t4MiB / 8GiB\t0.05%\t0.0%",
                # cold_commentary start & end (app resident 550 MiB + ollama 3.0 GiB)
                "111111111111\tapp\t550MiB / 8GiB\t6.7%\t5.0%\n"
                "222222222222\tollama\t1.0GiB / 8GiB\t12.5%\t150.0%\n"
                "333333333333\tweb\t4MiB / 8GiB\t0.05%\t0.0%",
                "111111111111\tapp\t550MiB / 8GiB\t6.7%\t5.0%\n"
                "222222222222\tollama\t3.0GiB / 8GiB\t37.5%\t200.0%\n"
                "333333333333\tweb\t4MiB / 8GiB\t0.05%\t0.0%",
            ]
        )
        default_row = (
            "111111111111\tapp\t550MiB / 8GiB\t6.7%\t5.0%\n"
            "222222222222\tollama\t3.0GiB / 8GiB\t37.5%\t200.0%\n"
            "333333333333\tweb\t4MiB / 8GiB\t0.05%\t0.0%"
        )
        seen_id_lists: list[list[str]] = []

        def fake_runner(ids: list[str]) -> str:
            seen_id_lists.append(ids)
            return next(readings, default_row)

        sampler = bd.DockerStatsSampler(
            self.container_map,
            poll_interval_s=0.05,
            stats_runner=fake_runner,
        )
        sampler.enter_phase("idle")
        sampler.exit_phase("idle")
        sampler.enter_phase("cold_classify")
        sampler.exit_phase("cold_classify")
        sampler.start()
        sampler.enter_phase("cold_commentary")
        time.sleep(0.12)
        sampler.exit_phase("cold_commentary")
        sampler.stop()

        # Verify every query was scoped strictly to the 3 container IDs.
        expected_ids = sorted(self.container_map.values())
        self.assertTrue(all(sorted(ids) == expected_ids for ids in seen_id_lists))

        summary = sampler.summarize()
        self.assertEqual(summary["sampler_errors"], [])
        self.assertEqual(summary["phases"]["idle"]["sample_count"], 2)
        self.assertEqual(summary["phases"]["idle"]["boundary_snapshot_count"], 2)
        self.assertAlmostEqual(summary["phases"]["cold_classify"]["per_container_peak_mib"]["app"], 600.0, places=3)
        self.assertAlmostEqual(
            summary["phases"]["cold_commentary"]["combined_peak_mib"],
            550.0 + 3072.0 + 4.0,
            places=3,
        )
        self.assertEqual(summary["overall"]["combined_peak_phase"], "cold_commentary")
        self.assertAlmostEqual(
            summary["overall"]["combined_peak_mib"],
            550.0 + 3072.0 + 4.0,
            places=3,
        )
        self.assertAlmostEqual(
            summary["overall"]["sum_of_individual_peaks_mib"],
            600.0 + 3072.0 + 4.0,
            places=3,
        )
        self.assertIsNotNone(summary["phases"]["cold_commentary"]["achieved_mean_interval_s"])


class TestEvidenceManifestFixturesAndHelpers(unittest.TestCase):
    def test_write_evidence_sha256_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            f1 = out / "benchmark_result.json"
            f2 = out / "nested" / "note.txt"
            f2.parent.mkdir(parents=True, exist_ok=True)
            f1.write_text('{"ok": true}\n', encoding="utf-8")
            f2.write_bytes(b"synthetic note\n")

            manifest = bd.write_evidence_sha256_manifest(out)
            manifest_file = out / "evidence_sha256.json"
            self.assertTrue(manifest_file.is_file())
            loaded = json.loads(manifest_file.read_text(encoding="utf-8"))
            self.assertEqual(loaded["file_count"], 2)
            self.assertNotIn("evidence_sha256.json", loaded["files"])
            self.assertEqual(
                loaded["files"]["benchmark_result.json"]["sha256"],
                hashlib.sha256(f1.read_bytes()).hexdigest(),
            )
            self.assertEqual(
                loaded["files"]["benchmark_result.json"]["size_bytes"],
                f1.stat().st_size,
            )
            self.assertEqual(
                loaded["files"]["nested/note.txt"]["sha256"],
                hashlib.sha256(f2.read_bytes()).hexdigest(),
            )
            self.assertEqual(manifest["files"], loaded["files"])

    def test_parse_ollama_ps_output_empty_and_loaded(self):
        empty = "NAME    ID    SIZE    PROCESSOR    CONTEXT    UNTIL\n"
        parsed_empty = bd.parse_ollama_ps_output(empty)
        self.assertEqual(parsed_empty["loaded_count"], 0)
        self.assertEqual(parsed_empty["models"], [])

        loaded = (
            "NAME                        ID              SIZE      PROCESSOR    CONTEXT    UNTIL\n"
            "llama3.1:8b-instruct-q2_K   44a139eeb344    3.4 GB    100% CPU     512        4 minutes from now\n"
        )
        parsed_loaded = bd.parse_ollama_ps_output(loaded)
        self.assertEqual(parsed_loaded["loaded_count"], 1)
        row = parsed_loaded["models"][0]
        self.assertEqual(row["name"], "llama3.1:8b-instruct-q2_K")
        self.assertEqual(row["size"], "3.4 GB")
        self.assertEqual(row["processor"], "100% CPU")
        self.assertAlmostEqual(row["size_mib"], 3_400_000_000 / (1024 ** 2), places=2)

    def test_synthetic_fixtures_contract_and_reserved_domains(self):
        fixtures = bd.build_synthetic_fixtures()
        self.assertEqual(
            set(fixtures),
            {"paste_invoice", "paste_short_uncertain", "paste_long_legit", "eml_multipart"},
        )
        # Verify paste_invoice matches EXAMPLE in system/src/app.py verbatim.
        app_tree = ast.parse((SRC_DIR / "app.py").read_text(encoding="utf-8"))
        app_example = None
        for node in app_tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == "EXAMPLE":
                        app_example = ast.literal_eval(node.value)
        self.assertIsNotNone(app_example)
        self.assertEqual(fixtures["paste_invoice"]["text"], app_example)
        self.assertEqual(
            fixtures["paste_short_uncertain"]["text"],
            "Please confirm the change to your account.",
        )
        self.assertGreaterEqual(fixtures["paste_long_legit"]["word_count"], 520)
        self.assertIn("example.com", fixtures["paste_long_legit"]["text"])

        raw_eml = base64.b64decode(fixtures["eml_multipart"]["raw_b64"])
        ev = from_eml_bytes(raw_eml)
        self.assertEqual(ev.source, "eml")
        self.assertEqual(ev.from_addr, "dispatch@example.com")
        self.assertEqual(ev.reply_to, "exercise@example.net")
        self.assertTrue(ev.reply_to_differs)
        self.assertIn("mx.example.org; spf=pass smtp.mailfrom=example.com", ev.authentication_results)
        self.assertIn("attachments present but not analysed (out of scope)", ev.notes)

        # Verify embedded probe scripts compile cleanly and set /app/src on sys.path.
        compile(bd._PROBE1_COLD_SCRIPT, "<probe1>", "exec")
        compile(bd._PROBE2_RESIDENT_SCRIPT, "<probe2>", "exec")
        self.assertIn('sys.path.insert(0, "/app/src")', bd._PROBE1_COLD_SCRIPT)
        self.assertIn('sys.path.insert(0, "/app/src")', bd._PROBE2_RESIDENT_SCRIPT)

    def test_runner_uses_stdlib_imports_only_and_checks_sibling_nginx_conf(self):
        tree = ast.parse((DOCKER_DIR / "benchmark_deployment.py").read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        non_stdlib = sorted(mod for mod in imported if mod not in sys.stdlib_module_names)
        self.assertEqual(non_stdlib, [])

        with tempfile.TemporaryDirectory() as tmp:
            compose_path = Path(tmp) / "compose.yaml"
            compose_path.write_text("services: {}\n", encoding="utf-8")
            missing_nginx = bd.check_compose_files(compose_path)
            self.assertFalse(missing_nginx["ok"])
            self.assertFalse(missing_nginx["nginx_conf"]["exists"])

            (Path(tmp) / "nginx.conf").write_text("events {}\n", encoding="utf-8")
            present_both = bd.check_compose_files(compose_path)
            self.assertTrue(present_both["ok"])
            self.assertRegex(present_both["compose_file"]["sha256"], r"^[0-9a-f]{64}$")
            self.assertRegex(present_both["nginx_conf"]["sha256"], r"^[0-9a-f]{64}$")

    def test_derive_project_name(self):
        self.assertEqual(bd.derive_project_name("linux-arm64"), "fyp-t13-linux-arm64")
        self.assertEqual(bd.derive_project_name("Windows 11 x64!"), "fyp-t13-windows-11-x64")
        self.assertEqual(bd.derive_project_name(None), "fyp-t13-local")

    def test_post_run_security_and_diff_checks(self):
        container_map = {"app": "cid-app", "ollama": "cid-ollama", "web": "cid-web"}
        inspect_payload = [
            {
                "Id": "cid-app",
                "Name": "/fyp-t13-test-app-1",
                "LogPath": "",
                "HostConfig": {
                    "ReadonlyRootfs": True,
                    "LogConfig": {"Type": "none"},
                    "NetworkMode": "fyp-t13-test_analysis",
                    "PortBindings": {},
                },
                "Mounts": [{"Destination": "/classifier", "RW": False, "Type": "bind"}],
            },
            {
                "Id": "cid-ollama",
                "Name": "/fyp-t13-test-ollama-1",
                "LogPath": "",
                "HostConfig": {
                    "ReadonlyRootfs": True,
                    "LogConfig": {"Type": "none"},
                    "NetworkMode": "container:cid-app",
                    "PortBindings": {},
                },
                "Mounts": [{"Destination": "/models", "RW": False, "Type": "bind"}],
            },
            {
                "Id": "cid-web",
                "Name": "/fyp-t13-test-web-1",
                "LogPath": "",
                "HostConfig": {
                    "ReadonlyRootfs": True,
                    "LogConfig": {"Type": "none"},
                    "NetworkMode": "fyp-t13-test_ingress",
                    "PortBindings": {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8501"}]},
                },
                "Mounts": [{"Destination": "/etc/nginx/fyp.conf", "RW": False, "Type": "bind"}],
            },
        ]

        class _Proc:
            def __init__(self, stdout: str):
                self.returncode = 0
                self.stdout = stdout
                self.stderr = ""

        def fake_run_cmd(cmd, **kwargs):
            if cmd[:2] == ["docker", "inspect"]:
                return _Proc(json.dumps(inspect_payload))
            if cmd[:2] == ["docker", "diff"]:
                if cmd[2] == "cid-app":
                    return _Proc("A /classifier\nA /sbin/docker-init\n")
                if cmd[2] == "cid-ollama":
                    return _Proc("A /models\n")
                return _Proc("C /etc/nginx\nA /etc/nginx/fyp.conf\n")
            raise AssertionError(f"Unexpected cmd: {cmd}")

        with patch.object(bd, "run_cmd", side_effect=fake_run_cmd):
            res = bd.inspect_post_run_security_and_diff(container_map)
        self.assertTrue(res["all_passed"], res["failures"])
        self.assertEqual(res["containers"]["app"]["docker_diff"]["unexpected_entries"], [])

        # Break RW=False on /models and ReadonlyRootfs on web, plus add an unexpected diff entry.
        inspect_payload[1]["Mounts"][0]["RW"] = True
        inspect_payload[2]["HostConfig"]["ReadonlyRootfs"] = False

        def fake_run_cmd_failing(cmd, **kwargs):
            if cmd[:2] == ["docker", "inspect"]:
                return _Proc(json.dumps(inspect_payload))
            return _Proc("A /app/unexpected_leak.txt\n")

        with patch.object(bd, "run_cmd", side_effect=fake_run_cmd_failing):
            failed = bd.inspect_post_run_security_and_diff(container_map)
        self.assertFalse(failed["all_passed"])
        self.assertEqual(len(failed["failures"]), 2)
        self.assertEqual(
            failed["containers"]["app"]["docker_diff"]["unexpected_entries"],
            [{"change": "A", "path": "/app/unexpected_leak.txt"}],
        )

    def test_cli_check_prereqs_exit_codes_and_required_flags(self):
        buf = io.StringIO()
        with patch.object(bd, "check_prerequisites", return_value={"ready": True, "errors": []}):
            with redirect_stdout(buf):
                rc = bd.main(["--check-prereqs"])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(buf.getvalue())["ready"])

        buf_fail = io.StringIO()
        with patch.object(bd, "check_prerequisites", return_value={"ready": False, "errors": ["missing"]}):
            with redirect_stdout(buf_fail):
                rc_fail = bd.main(["--check-prereqs"])
        self.assertEqual(rc_fail, 1)

        for bad_argv in (
            ["--host-label", "linux-arm64"],  # missing --output-dir
            ["--output-dir", "/tmp/out"],     # missing --host-label
            ["--check-prereqs", "--port", "0"],
        ):
            with redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    bd.main(bad_argv)
            self.assertNotEqual(ctx.exception.code, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
