# -*- coding: utf-8 -*-
"""Focused tests for the T4 secondary-generation importer."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch


SRC = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "src",
)
sys.path.insert(0, SRC)

from classifier_input import DEFAULT_HEADER_EVIDENCE  # noqa: E402
from public_corpus_acquisition import canonical_json  # noqa: E402
from secondary_corpus_import import (  # noqa: E402
    CATEGORIES,
    CSV_FIELDS,
    CSV_MEMBER,
    LICENCE_MEMBER,
    MODEL_FAMILIES,
    PROMPT_MEMBER,
    README_MEMBER,
    SOURCE_COLLECTION_ID,
    SOURCE_EVIDENCE_RECORD,
    build_artifacts,
    validate_artifacts,
)


def canonical_bytes(value):
    return (canonical_json(value) + "\n").encode("utf-8")


def sha256_bytes(value):
    return hashlib.sha256(value).hexdigest()


def profile(sender_form, relation, authentication_source="missing"):
    value = dict(DEFAULT_HEADER_EVIDENCE)
    value.update(
        {
            "sender_domain_form": sender_form,
            "sender_reply_to_relation": relation,
            "authentication_source": authentication_source,
            "availability": (
                "missing" if sender_form == "missing" else "partial"
            ),
        }
    )
    return value


class CorpusFixture:
    def __init__(
        self,
        root,
        *,
        rows_per_cell=4,
        short_cell=None,
        profile_count=3,
    ):
        self.repository_root = Path(root)
        self.data_root = self.repository_root / "system/data"
        archive_dir = self.data_root / "incoming/gutierrez"
        archive_dir.mkdir(parents=True)
        staging_dir = self.data_root / "staging"
        staging_dir.mkdir(parents=True)
        manifest_dir = self.data_root / "manifests"
        manifest_dir.mkdir(parents=True)
        evidence = self.repository_root / SOURCE_EVIDENCE_RECORD
        evidence.parent.mkdir(parents=True)
        evidence.write_text("# T4 fixture evidence\n", encoding="utf-8")
        (manifest_dir / "source_registry.json").write_bytes(
            canonical_bytes(
                {
                    "schema_version": "fyp-source-registry-v1",
                    "sources": [],
                }
            )
        )

        available_profiles = [
            profile("dns-name", "unknown"),
            profile(
                "dns-name",
                "unknown",
                "supplied header, not independently verified",
            ),
            profile("dns-name", "different"),
        ][:profile_count]
        public_rows = []
        for index, header in enumerate(available_profiles):
            for repeat in range(5 - index):
                public_rows.append(
                    {
                        "fixture_id": f"{index}:{repeat}",
                        "header_evidence": header,
                        "inclusion_status": "candidate",
                        "research_label": (
                            "phishing with lower AI-text resemblance"
                        ),
                    }
                )
        (staging_dir / "public_candidates.jsonl").write_bytes(
            b"".join(canonical_bytes(row) for row in public_rows)
        )

        rows = []
        cell_counts = {}
        ordinal = 0
        for model in MODEL_FAMILIES:
            for category in CATEGORIES:
                count = rows_per_cell
                if short_cell == (model, category):
                    count -= 1
                cell_counts[(model, category)] = count
                for cell_index in range(count):
                    ordinal += 1
                    subject = f"{model} {category} subject {cell_index}"
                    body = (
                        f"Body {ordinal} for {category}. "
                        "Visit https://example.invalid/path or email "
                        "help@example.invalid. <notice>"
                    )
                    rows.append(
                        {
                            "text": f"{subject} {body}",
                            "subject": subject,
                            "body": body,
                            "label": "1",
                            "source": model,
                            "model": model,
                            "category": category,
                        }
                    )

        csv_stream = io.StringIO(newline="")
        writer = csv.DictWriter(csv_stream, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
        csv_bytes = csv_stream.getvalue().encode("utf-8")
        prompt_bytes = b"PROMPT = 'fixture'\n"
        readme_bytes = (
            b"Data: Creative Commons Attribution 4.0 International "
            b"(CC BY 4.0).\n"
        )
        licence_bytes = (
            b"Creative Commons Attribution 4.0 International\n"
        )
        self.archive_path = archive_dir / "cross-model-phishing.zip"
        with zipfile.ZipFile(
            self.archive_path,
            "w",
            compression=zipfile.ZIP_DEFLATED,
        ) as archive:
            archive.writestr(CSV_MEMBER, csv_bytes)
            archive.writestr(PROMPT_MEMBER, prompt_bytes)
            archive.writestr(README_MEMBER, readme_bytes)
            archive.writestr(LICENCE_MEMBER, licence_bytes)

        self.options = {
            "archive_path": self.archive_path,
            "public_candidates_path": (
                staging_dir / "public_candidates.jsonl"
            ),
            "expected_archive_sha256": sha256_bytes(
                self.archive_path.read_bytes()
            ),
            "expected_archive_bytes": self.archive_path.stat().st_size,
            "expected_csv_member_sha256": sha256_bytes(csv_bytes),
            "expected_csv_member_bytes": len(csv_bytes),
            "expected_prompt_sha256": sha256_bytes(prompt_bytes),
            "expected_source_rows": len(rows),
            "expected_cell_counts": cell_counts,
            "target_per_cell": rows_per_cell,
        }

    def build(self):
        return build_artifacts(
            self.data_root,
            self.repository_root,
            acquired_at="2026-08-03T00:00:00Z",
            **self.options,
        )

    def validate(self):
        return validate_artifacts(
            self.data_root,
            self.repository_root,
            **self.options,
        )


class TestSecondaryCorpusImport(unittest.TestCase):
    def test_builds_balanced_panel_without_extracting_or_attempts(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = CorpusFixture(directory, rows_per_cell=3)
            with patch.object(
                zipfile.ZipFile,
                "extract",
                side_effect=AssertionError("must not extract"),
            ), patch.object(
                zipfile.ZipFile,
                "extractall",
                side_effect=AssertionError("must not extract"),
            ):
                report = fixture.build()
                result = fixture.validate()
            candidate_path = (
                fixture.data_root / "staging/generated_candidates.jsonl"
            )
            candidates = [
                json.loads(line)
                for line in candidate_path.read_text(encoding="utf-8").splitlines()
            ]
            registry = json.loads(
                (
                    fixture.data_root / "manifests/source_registry.json"
                ).read_text(encoding="utf-8")
            )

        self.assertEqual(result["candidate_rows"], 45)
        self.assertEqual(result["model_theme_cells"], 15)
        self.assertEqual(report["selection_audit"]["profile_count_per_cell"], 1)
        self.assertEqual(len(candidates), 45)
        self.assertEqual(
            {row["generation"]["generator_family"] for row in candidates},
            {"gpt", "deepseek", "llama"},
        )
        self.assertTrue(
            all("attempt_id" not in row["generation"] for row in candidates)
        )
        self.assertEqual(
            [entry["source_collection_id"] for entry in registry["sources"]],
            [SOURCE_COLLECTION_ID],
        )

    def test_rejects_archive_hash_change(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = CorpusFixture(directory, rows_per_cell=3)
            options = dict(fixture.options)
            options["expected_archive_sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "archive SHA-256"):
                build_artifacts(
                    fixture.data_root,
                    fixture.repository_root,
                    acquired_at="2026-08-03T00:00:00Z",
                    **options,
                )

    def test_rejects_cell_below_fixed_target(self):
        with tempfile.TemporaryDirectory() as directory:
            short_cell = ("gpt-4.1", CATEGORIES[0])
            fixture = CorpusFixture(
                directory,
                rows_per_cell=3,
                short_cell=short_cell,
            )
            options = dict(fixture.options)
            options["target_per_cell"] = 3
            with self.assertRaisesRegex(ValueError, "below the fixed target"):
                build_artifacts(
                    fixture.data_root,
                    fixture.repository_root,
                    acquired_at="2026-08-03T00:00:00Z",
                    **options,
                )

    def test_rejects_fewer_than_three_header_profiles(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = CorpusFixture(
                directory,
                rows_per_cell=3,
                profile_count=2,
            )
            with self.assertRaisesRegex(ValueError, "fewer than three"):
                fixture.build()

    def test_full_validation_detects_candidate_tampering(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = CorpusFixture(directory, rows_per_cell=3)
            fixture.build()
            candidate_path = (
                fixture.data_root / "staging/generated_candidates.jsonl"
            )
            candidate_bytes = candidate_path.read_bytes()
            candidate_path.write_bytes(candidate_bytes.replace(b"Body", b"Tody", 1))
            with self.assertRaisesRegex(
                ValueError,
                "full source reconstruction",
            ):
                fixture.validate()

    def test_build_refuses_to_overwrite_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = CorpusFixture(directory, rows_per_cell=3)
            fixture.build()
            with self.assertRaisesRegex(FileExistsError, "refusing to overwrite"):
                fixture.build()


if __name__ == "__main__":
    unittest.main(verbosity=2)
