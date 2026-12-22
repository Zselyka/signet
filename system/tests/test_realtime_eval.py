# -*- coding: utf-8 -*-
"""Focused offline unit tests for tools/run_realtime_email_eval.py.

Run from the repository root:
    system/.venv/bin/python system/tests/test_realtime_eval.py
"""
from __future__ import annotations

import csv
import json
import sys
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
TOOLS_DIR = REPO_ROOT / "tools"
SYSTEM_SRC = REPO_ROOT / "system" / "src"
for entry in (str(TOOLS_DIR), str(SYSTEM_SRC)):
    if entry not in sys.path:
        sys.path.insert(0, entry)

import run_realtime_email_eval as harness  # noqa: E402
from email_input import from_eml_bytes, from_pasted_text  # noqa: E402


@dataclass
class _FakeClassification:
    probabilities: dict[str, float]
    verdict: str
    confidence: float
    overall_phishing_probability: float
    phishing_subclass_margin: float
    trained: bool = True
    temperature: float = 1.2
    legitimate_threshold: float = 0.8
    phishing_threshold: float = 0.5
    subclass_margin_threshold: float = 0.0
    decision_reason: str = "legitimate_threshold_met"
    latency_ms: float = 12.5


@dataclass
class _FakeCommentary:
    text: str
    refused: bool = False
    model: str = "llama3.1:8b-instruct-q2_K"
    latency_s: float = 0.42
    tokens_per_s: float | None = 18.0
    error: str | None = None

    @property
    def ok(self) -> bool:
        return bool(self.text) and not self.refused and self.error is None


@dataclass
class _FakeAnalysisResult:
    evidence: object
    classification: _FakeClassification
    commentary: _FakeCommentary | None = None


class _FakeClassifier:
    def __init__(self, *, trained: bool = True):
        self.trained = trained
        self.temperature = 1.2
        self.legitimate_threshold = 0.8
        self.phishing_threshold = 0.5
        self.subclass_margin_threshold = 0.0


class _FakePipeline:
    def __init__(
        self,
        outcomes_by_token: dict[str, _FakeClassification],
        *,
        trained: bool = True,
        mutate_on_explain: bool = False,
        commentary: _FakeCommentary | None = None,
    ):
        self.classifier = _FakeClassifier(trained=trained)
        self._outcomes = outcomes_by_token
        self._mutate_on_explain = mutate_on_explain
        self._commentary = commentary or _FakeCommentary(
            text="Review the message in context. Verify unexpected requests safely."
        )

    def _pick(self, evidence) -> _FakeAnalysisResult:
        haystack = f"{evidence.subject}\n{evidence.body_text}"
        for token, classification in self._outcomes.items():
            if token in haystack:
                copied = _FakeClassification(
                    probabilities=dict(classification.probabilities),
                    verdict=classification.verdict,
                    confidence=classification.confidence,
                    overall_phishing_probability=classification.overall_phishing_probability,
                    phishing_subclass_margin=classification.phishing_subclass_margin,
                    trained=classification.trained,
                    temperature=classification.temperature,
                    legitimate_threshold=classification.legitimate_threshold,
                    phishing_threshold=classification.phishing_threshold,
                    subclass_margin_threshold=classification.subclass_margin_threshold,
                    decision_reason=classification.decision_reason,
                    latency_ms=classification.latency_ms,
                )
                return _FakeAnalysisResult(evidence=evidence, classification=copied)
        raise AssertionError(f"No fake outcome mapped for test payload: {haystack!r}")

    def analyse_eml(self, raw: bytes, with_commentary: bool = False) -> _FakeAnalysisResult:
        res = self._pick(from_eml_bytes(raw))
        if with_commentary:
            res.commentary = self.explain(res)
        return res

    def analyse_text(self, text: str, with_commentary: bool = False) -> _FakeAnalysisResult:
        res = self._pick(from_pasted_text(text))
        if with_commentary:
            res.commentary = self.explain(res)
        return res

    def explain(self, result: _FakeAnalysisResult) -> _FakeCommentary:
        if self._mutate_on_explain:
            result.classification.verdict = harness.HIGHER_RESEMBLANCE_LABEL
        return self._commentary


def _write_csv(path: Path, rows: list[dict[str, str]], fieldnames: list[str] | None = None) -> None:
    cols = fieldnames or list(harness.REQUIRED_CSV_COLUMNS)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=cols)
        writer.writeheader()
        writer.writerows(rows)


def _make_eml(subject: str, body: str, sender: str = "sender@example.org") -> bytes:
    return (
        f"From: Example Sender <{sender}>\r\n"
        f"Reply-To: reply@example.invalid\r\n"
        f"To: recipient@example.com\r\n"
        f"Subject: {subject}\r\n"
        "Content-Type: text/plain; charset=\"utf-8\"\r\n"
        "\r\n"
        f"{body}\r\n"
    ).encode("utf-8")


def _clf(verdict: str, probs: tuple[float, float, float], reason: str, ms: float = 15.0) -> _FakeClassification:
    p_leg, p_low, p_high = probs
    p_phish = round(p_low + p_high, 4)
    margin = round(abs(p_low - p_high) / p_phish, 4) if p_phish else 0.0
    conf = p_leg if verdict == harness.LEGITIMATE_LABEL else max(p_leg, p_phish)
    return _FakeClassification(
        probabilities={
            harness.LEGITIMATE_LABEL: p_leg,
            harness.LOWER_RESEMBLANCE_LABEL: p_low,
            harness.HIGHER_RESEMBLANCE_LABEL: p_high,
        },
        verdict=verdict,
        confidence=conf,
        overall_phishing_probability=p_phish,
        phishing_subclass_margin=margin,
        decision_reason=reason,
        latency_ms=ms,
    )


class TestCsvValidation(unittest.TestCase):
    def test_rejects_duplicate_sample_ids_case_insensitive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text("Subject: One\nHello world", encoding="utf-8")
            (root / "b.txt").write_text("Subject: Two\nHello again", encoding="utf-8")
            csv_path = root / "labels.csv"
            _write_csv(
                csv_path,
                [
                    {
                        "sample_id": "RT-01",
                        "filename": "a.txt",
                        "received_date": "2026-12-10",
                        "source_category": "Inbox notice",
                        "true_binary_label": "legitimate",
                        "redacted_subject_summary": "Weekly update",
                    },
                    {
                        "sample_id": "rt-01",
                        "filename": "b.txt",
                        "received_date": "2026-12-10",
                        "source_category": "Inbox notice",
                        "true_binary_label": "legitimate",
                        "redacted_subject_summary": "Second update",
                    },
                ],
            )
            with self.assertRaisesRegex(ValueError, "duplicate sample_id"):
                harness.load_labels_csv(csv_path, root)

    def test_rejects_invalid_binary_label(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text("Subject: One\nBody text", encoding="utf-8")
            csv_path = root / "labels.csv"
            _write_csv(
                csv_path,
                [
                    {
                        "sample_id": "RT-01",
                        "filename": "a.txt",
                        "received_date": "2026-12-10",
                        "source_category": "Spam folder",
                        "true_binary_label": "ai_phishing",
                        "redacted_subject_summary": "Account lure",
                    }
                ],
            )
            with self.assertRaisesRegex(ValueError, "true_binary_label"):
                harness.load_labels_csv(csv_path, root)

    def test_rejects_path_traversal_and_absolute_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            in_dir = base / "emails"
            in_dir.mkdir()
            secret = base / "outside.txt"
            secret.write_text("Subject: Secret\nDo not read", encoding="utf-8")

            for bad_name in ("../outside.txt", "..\\outside.txt", str(secret), "sub/../../outside.txt"):
                csv_path = base / "labels.csv"
                _write_csv(
                    csv_path,
                    [
                        {
                            "sample_id": "RT-01",
                            "filename": bad_name,
                            "received_date": "2026-12-10",
                            "source_category": "Inbox",
                            "true_binary_label": "legitimate",
                            "redacted_subject_summary": "Outside file attempt",
                        }
                    ],
                )
                with self.subTest(bad_name=bad_name):
                    with self.assertRaises(ValueError):
                        harness.load_labels_csv(csv_path, in_dir)

    def test_rejects_template_placeholder_rows(self):
        template_path = REPO_ROOT / "deliverables" / "realtime-eval" / "labels.template.csv"
        self.assertTrue(template_path.is_file())
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "template placeholder"):
                harness.load_labels_csv(template_path, Path(tmp))

    def test_rejects_unexpected_metadata_columns(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text("Subject: One\nBody text", encoding="utf-8")
            csv_path = root / "labels.csv"
            _write_csv(
                csv_path,
                [
                    {
                        "sample_id": "RT-01",
                        "filename": "a.txt",
                        "received_date": "2026-12-10",
                        "source_category": "Inbox",
                        "true_binary_label": "legitimate",
                        "redacted_subject_summary": "Notice",
                        "sender_email": "alice@example.org",
                    }
                ],
                fieldnames=[*harness.REQUIRED_CSV_COLUMNS, "sender_email"],
            )
            with self.assertRaisesRegex(ValueError, "unexpected column"):
                harness.load_labels_csv(csv_path, root)

    def test_rejects_long_digit_sample_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text("Subject: One\nBody text", encoding="utf-8")
            csv_path = root / "labels.csv"
            _write_csv(
                csv_path,
                [
                    {
                        "sample_id": "20261212-01",
                        "filename": "a.txt",
                        "received_date": "2026-12-10",
                        "source_category": "Inbox",
                        "true_binary_label": "legitimate",
                        "redacted_subject_summary": "Notice",
                    }
                ],
            )
            with self.assertRaisesRegex(ValueError, "8\\+ digit"):
                harness.load_labels_csv(csv_path, root)

    def test_oversized_multibyte_txt_reports_size_error_not_utf8_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            in_dir = base / "incoming"
            out_dir = base / "output"
            in_dir.mkdir()
            # 3-byte UTF-8 char repeated so byte boundary at MAX_TXT_READ_BYTES splits a char
            big_txt = ("a" + ("£" * 400_500)).encode("utf-8")
            self.assertGreaterEqual(len(big_txt), harness.MAX_TXT_READ_BYTES)
            (in_dir / "big.txt").write_bytes(big_txt)
            csv_path = base / "labels.csv"
            _write_csv(
                csv_path,
                [
                    {
                        "sample_id": "RT-BIG",
                        "filename": "big.txt",
                        "received_date": "2026-12-11",
                        "source_category": "Inbox",
                        "true_binary_label": "legitimate",
                        "redacted_subject_summary": "Oversized text message",
                    }
                ],
            )
            fake_pipeline = _FakePipeline({})
            summary, _ = harness.evaluate_dataset(
                labels_csv=csv_path,
                input_dir=in_dir,
                output_dir=out_dir,
                pipeline=fake_pipeline,
                frozen_meta={"configuration": "TC-1"},
                manifest_sha256="b" * 64,
                min_samples=1,
            )
            row = summary["samples"][0]
            self.assertEqual(row["predicted_outcome"], "input_validation_error")
            self.assertIn("exceeds the maximum supported size", row["validation_error"])


class TestEvaluationMetricsAndPrivacy(unittest.TestCase):
    def test_metrics_abstentions_pii_scrubbing_and_british_english(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            in_dir = base / "incoming"
            out_dir = base / "output"
            in_dir.mkdir()

            secret_body = "CONFIDENTIAL_BODY_TOKEN_XYZ_999"
            secret_subject = "CONFIDENTIAL_RAW_SUBJECT_ALPHA"
            secret_sender = "private.alice@example.org"

            files = {
                "private_john_01.eml": _make_eml(secret_subject, f"TOK_TN {secret_body}", secret_sender),
                "sample_02.txt": b"Subject: RawSubTwo\nTOK_FP body text here",
                "sample_03.eml": _make_eml("RawSubThree", "TOK_TP_LOW urgent payment request"),
                "sample_04.txt": b"Subject: RawSubFour\nTOK_TP_HIGH credential prompt",
                "sample_05.eml": _make_eml("RawSubFive", "TOK_FN subtle pretext message"),
                "sample_06.txt": b"Subject: RawSubSix\nTOK_ABS_LEG ambiguous notice",
                "sample_07.eml": _make_eml("RawSubSeven", "TOK_ABS_PHI borderline alert"),
                "sample_08.eml": b"   \r\n  ",  # controlled InputValidationError
            }
            for name, payload in files.items():
                (in_dir / name).write_bytes(payload)

            rows = [
                ("RT-01", "private_john_01.eml", "2026-12-01", "Inbox contact bob.lee@example.com", "Legitimate", "Notice from https://portal.example.org/u?id=1 NRIC 990101-14-5678 ref 202612019999 dated 2026-12-01"),
                ("RT-02", "sample_02.txt", "2026-12-02", "Inbox billing +60 12-345 6789", "legitimate", "Receipt notice host 192.0.2.44"),
                ("RT-03", "sample_03.eml", "2026-12-03", "Spam parcel", "PHISHING", "Parcel fee alert www.lure.example.invalid/pay"),
                ("RT-04", "sample_04.txt", "2026-12-04", "Spam payroll", "phishing", "Payroll verification prompt"),
                ("RT-05", "sample_05.eml", "2026-12-05", "Inbox missed lure", "phishing", "Unusual document share"),
                ("RT-06", "sample_06.txt", "2026-12-06", "Inbox newsletter", "legitimate", "Short club reminder"),
                ("RT-07", "sample_07.eml", "2026-12-07", "Spam alert", "phishing", "Non-Latin script notice"),
                ("RT-08", "sample_08.eml", "2026-12-08", "Spam empty", "phishing", "Blank message sample"),
            ]
            csv_path = base / "labels.csv"
            _write_csv(
                csv_path,
                [dict(zip(harness.REQUIRED_CSV_COLUMNS, r)) for r in rows],
            )

            fake_pipeline = _FakePipeline(
                {
                    "TOK_TN": _clf(harness.LEGITIMATE_LABEL, (0.91, 0.05, 0.04), "legitimate_threshold_met", 10.0),
                    "TOK_FP": _clf(harness.LOWER_RESEMBLANCE_LABEL, (0.12, 0.68, 0.20), "phishing_threshold_and_subclass_margin_met", 20.0),
                    "TOK_TP_LOW": _clf(harness.LOWER_RESEMBLANCE_LABEL, (0.05, 0.80, 0.15), "phishing_threshold_and_subclass_margin_met", 14.0),
                    "TOK_TP_HIGH": _clf(harness.HIGHER_RESEMBLANCE_LABEL, (0.04, 0.16, 0.80), "phishing_threshold_and_subclass_margin_met", 18.0),
                    "TOK_FN": _clf(harness.LEGITIMATE_LABEL, (0.85, 0.08, 0.07), "legitimate_threshold_met", 16.0),
                    "TOK_ABS_LEG": _clf(harness.UNCERTAIN_OUTCOME, (0.65, 0.20, 0.15), "no_operating_threshold_met", 12.0),
                    "TOK_ABS_PHI": _clf(harness.UNCERTAIN_OUTCOME, (0.55, 0.25, 0.20), "unsupported_non_english_script", 22.0),
                }
            )

            summary, written = harness.evaluate_dataset(
                labels_csv=csv_path,
                input_dir=in_dir,
                output_dir=out_dir,
                pipeline=fake_pipeline,
                frozen_meta={"configuration": "TC-1", "schema_version": "fyp-freeze-manifest-v1"},
                manifest_sha256="a" * 64,
                min_samples=10,
            )

            self.assertFalse(summary["meets_min_samples"])
            m = summary["metrics"]
            self.assertEqual(m["total_samples"], 8)
            self.assertEqual(m["valid_evaluated"], 7)
            self.assertEqual(m["input_validation_errors"], 1)
            self.assertEqual(m["covered_count"], 5)
            self.assertEqual(m["abstained_count"], 2)
            self.assertAlmostEqual(m["coverage_rate"], 5 / 7, places=6)
            self.assertEqual(m["binary_confusion_covered"], {"tp": 2, "tn": 1, "fp": 1, "fn": 1})
            self.assertAlmostEqual(m["accuracy_on_covered"], 3 / 5, places=6)
            self.assertAlmostEqual(m["accuracy_overall_strict"], 3 / 7, places=6)
            self.assertAlmostEqual(m["phishing_recall_covered"], 2 / 3, places=6)
            self.assertAlmostEqual(m["phishing_precision_covered"], 2 / 3, places=6)
            self.assertAlmostEqual(m["legitimate_specificity_covered"], 1 / 2, places=6)
            self.assertAlmostEqual(m["false_positive_rate_covered"], 1 / 2, places=6)
            self.assertEqual(m["abstained_by_true_label"], {"legitimate": 1, "phishing": 1})
            self.assertEqual(
                m["predicted_outcome_counts"],
                {
                    harness.LEGITIMATE_LABEL: 2,
                    harness.LOWER_RESEMBLANCE_LABEL: 2,
                    harness.HIGHER_RESEMBLANCE_LABEL: 1,
                    harness.UNCERTAIN_OUTCOME: 2,
                },
            )
            self.assertEqual(
                m["classify_latency"],
                {"median_ms": 16.0, "min_ms": 10.0, "max_ms": 22.0},
            )

            # Verify zero PII, raw content, headers, or original filenames leak into ANY artifact.
            forbidden_strings = [
                secret_body,
                secret_subject,
                secret_sender,
                "reply@example.invalid",
                "recipient@example.com",
                "bob.lee@example.com",
                "https://portal.example.org/u?id=1",
                "www.lure.example.invalid/pay",
                "990101-14-5678",
                "202612019999",
                "192.0.2.44",
                "12-345 6789",
                "private_john_01.eml",
                "RawSubTwo",
            ]
            for artifact_path in written.values():
                text = artifact_path.read_text(encoding="utf-8")
                for needle in forbidden_strings:
                    self.assertNotIn(needle, text, f"Leaked {needle!r} in {artifact_path.name}")

            # ISO date inside redacted_subject_summary must survive scrubbing intact.
            self.assertIn("2026-12-01", summary["samples"][0]["redacted_subject_summary"])

            # Verify CSV schema and British-English Markdown formatting.
            with written["results_csv"].open("r", encoding="utf-8", newline="") as handle:
                reader = csv.DictReader(handle)
                self.assertEqual(reader.fieldnames, list(harness.RESULT_CSV_COLUMNS))
                csv_rows = list(reader)
            self.assertEqual(len(csv_rows), 8)
            self.assertEqual(len(csv_rows[0]["file_sha256"]), 64)

            md_text = written["table_md"].read_text(encoding="utf-8")
            for exact_label in harness.ALL_OUTCOMES:
                self.assertIn(exact_label, md_text)
            self.assertIn("not proof of authorship", md_text)
            self.assertIn("not a fourth class", md_text)
            self.assertIn("60.0%", md_text)
            self.assertIn("42.9%", md_text)
            self.assertIn("1.20", md_text)
            self.assertIn("0.80 / 0.50 / 0.00", md_text)
            self.assertNotIn(";", md_text)
            self.assertNotIn("\u2014", md_text)
            self.assertNotIn("e-mail", md_text.lower())
            self.assertNotIn("anonymized", md_text.lower())
            self.assertNotIn("summarized", md_text.lower())

    def test_commentary_records_stats_and_detects_verdict_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            in_dir = base / "incoming"
            in_dir.mkdir()
            (in_dir / "one.eml").write_bytes(_make_eml("Hello", "TOK_OK body content"))
            csv_path = base / "labels.csv"
            _write_csv(
                csv_path,
                [
                    {
                        "sample_id": "RT-01",
                        "filename": "one.eml",
                        "received_date": "2026-12-11",
                        "source_category": "Inbox notice",
                        "true_binary_label": "legitimate",
                        "redacted_subject_summary": "Routine notice",
                    }
                ],
            )
            outcome_map = {
                "TOK_OK": _clf(harness.LEGITIMATE_LABEL, (0.92, 0.04, 0.04), "legitimate_threshold_met", 11.0),
            }

            good_pipeline = _FakePipeline(outcome_map, mutate_on_explain=False)
            summary, written = harness.evaluate_dataset(
                labels_csv=csv_path,
                input_dir=in_dir,
                output_dir=base / "out_ok",
                pipeline=good_pipeline,
                with_commentary=True,
                manifest_sha256="b" * 64,
                min_samples=1,
            )
            self.assertTrue(summary["meets_min_samples"])
            self.assertTrue(summary["metrics"]["all_commentary_verdicts_invariant"])
            sample = summary["samples"][0]
            self.assertEqual(sample["commentary_status"], "ok")
            self.assertEqual(sample["commentary_word_count"], 9)
            self.assertTrue(sample["verdict_sha256_verified"])
            self.assertIsNotNone(sample["commentary_ms"])
            self.assertIn("Verified", written["table_md"].read_text(encoding="utf-8"))

            rogue_pipeline = _FakePipeline(outcome_map, mutate_on_explain=True)
            with self.assertRaisesRegex(RuntimeError, "SHA-256"):
                harness.evaluate_dataset(
                    labels_csv=csv_path,
                    input_dir=in_dir,
                    output_dir=base / "out_bad",
                    pipeline=rogue_pipeline,
                    with_commentary=True,
                    manifest_sha256="b" * 64,
                    min_samples=1,
                )
            self.assertFalse((base / "out_bad" / harness.SUMMARY_FILENAME).exists())

    def test_fails_closed_on_untrained_placeholder_classifier(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            in_dir = base / "incoming"
            out_dir = base / "output"
            in_dir.mkdir()
            (in_dir / "one.txt").write_text("Subject: Hi\nTOK_OK text", encoding="utf-8")
            csv_path = base / "labels.csv"
            _write_csv(
                csv_path,
                [
                    {
                        "sample_id": "RT-01",
                        "filename": "one.txt",
                        "received_date": "2026-12-11",
                        "source_category": "Inbox",
                        "true_binary_label": "legitimate",
                        "redacted_subject_summary": "Placeholder check",
                    }
                ],
            )
            untrained = _FakePipeline(
                {"TOK_OK": _clf(harness.LEGITIMATE_LABEL, (0.9, 0.05, 0.05), "legitimate_threshold_met")},
                trained=False,
            )
            with self.assertRaisesRegex(RuntimeError, "untrained"):
                harness.evaluate_dataset(
                    labels_csv=csv_path,
                    input_dir=in_dir,
                    output_dir=out_dir,
                    pipeline=untrained,
                )
            self.assertFalse(out_dir.exists())

    def test_fails_closed_when_manifest_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does_not_exist.json"
            with self.assertRaises(FileNotFoundError):
                harness.resolve_manifest_path(missing)


class TestFrozenManifestSmoke(unittest.TestCase):
    @unittest.skipUnless(
        harness.DEFAULT_FREEZE_MANIFEST.is_file(),
        "Local frozen TC-1 deployment manifest not present",
    )
    def test_smoke_with_real_frozen_tc1_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            in_dir = base / "incoming"
            out_dir = base / "output"
            in_dir.mkdir()

            (in_dir / "smoke_01.eml").write_bytes(
                _make_eml(
                    "Project meeting notes",
                    "Hi team, please find the draft agenda for Thursday afternoon on the portal at https://portal.example.org/agenda.",
                    sender="coordinator@example.org",
                )
            )
            (in_dir / "smoke_02.txt").write_text(
                "Subject: Urgent account verification required\n"
                "Your mailbox will be suspended today. Confirm your password at https://verify.example.invalid/login immediately.\n",
                encoding="utf-8",
            )
            csv_path = base / "labels.csv"
            _write_csv(
                csv_path,
                [
                    {
                        "sample_id": "RT-01",
                        "filename": "smoke_01.eml",
                        "received_date": "2026-12-11",
                        "source_category": "Synthetic RFC 2606 smoke test",
                        "true_binary_label": "legitimate",
                        "redacted_subject_summary": "Draft meeting agenda smoke email",
                    },
                    {
                        "sample_id": "RT-02",
                        "filename": "smoke_02.txt",
                        "received_date": "2026-12-11",
                        "source_category": "Synthetic RFC 2606 smoke test",
                        "true_binary_label": "phishing",
                        "redacted_subject_summary": "Urgent verification smoke email",
                    },
                ],
            )

            exit_code = harness.main(
                [
                    "--labels-csv",
                    str(csv_path),
                    "--input-dir",
                    str(in_dir),
                    "--output-dir",
                    str(out_dir),
                ]
            )
            self.assertEqual(exit_code, 0)
            summary = json.loads((out_dir / harness.SUMMARY_FILENAME).read_text(encoding="utf-8"))
            self.assertFalse(summary["meets_min_samples"])
            self.assertEqual(summary["provenance"]["configuration"], "TC-1")
            self.assertEqual(summary["provenance"]["temperature_display"], "1.20")
            self.assertEqual(summary["provenance"]["thresholds_display"], "0.80 / 0.50 / 0.00")
            self.assertEqual(len(summary["provenance"]["manifest_sha256"]), 64)
            self.assertEqual(summary["metrics"]["valid_evaluated"], 2)
            for row in summary["samples"]:
                self.assertIn(row["predicted_outcome"], harness.ALL_OUTCOMES)
                prob_sum = row["p_legit"] + row["p_lower"] + row["p_higher"]
                self.assertAlmostEqual(prob_sum, 1.0, places=2)
                self.assertEqual(len(row["file_sha256"]), 64)

            strict_exit = harness.main(
                [
                    "--labels-csv",
                    str(csv_path),
                    "--input-dir",
                    str(in_dir),
                    "--output-dir",
                    str(base / "out_strict"),
                    "--strict-min-samples",
                ]
            )
            self.assertEqual(strict_exit, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
