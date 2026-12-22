# -*- coding: utf-8 -*-
"""Focused tests for T3 public-corpus acquisition and candidate identity."""
from __future__ import annotations

import io
import json
import os
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace


SRC = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "src",
)
sys.path.insert(0, SRC)

from classifier_input import (  # noqa: E402
    DEFAULT_HEADER_EVIDENCE,
    classifier_input_sha256_v1,
    serialise_classifier_input_v1,
)
from public_corpus_acquisition import (  # noqa: E402
    LEGITIMATE_LABEL,
    SourceSpec,
    _candidate_record,
    _privacy_safe_id,
    build_artifacts,
    derive_header_evidence,
    iter_mbox_message_bytes,
    iter_tar_messages,
    near_duplicate_key,
    validate_artifacts,
)


def make_spec(**overrides):
    values = {
        "source_collection_id": "fixture-source",
        "source_name": "Fixture",
        "official_url": "https://example.invalid/",
        "artifact_url": "https://example.invalid/fixture.tar.gz",
        "relative_path": "raw/fixture.tar.gz",
        "container": "tar.gz",
        "research_label": LEGITIMATE_LABEL,
        "original_label": None,
        "source_unit_kind": "mailbox",
        "source_unit_value": None,
        "expected_root": "maildir",
        "rights_review_status": "restricted",
        "licence_or_rights_statement": "Fixture rights.",
        "attribution": None,
        "privacy_notes": "Fixture privacy.",
        "decision_reason": "Fixture decision.",
    }
    values.update(overrides)
    return SourceSpec(**values)


class TestClassifierInputSerialiser(unittest.TestCase):
    def test_exact_layout_and_hash(self):
        text = serialise_classifier_input_v1(
            " Subject\r\n",
            "Body\rline",
            DEFAULT_HEADER_EVIDENCE,
        )
        self.assertEqual(
            text,
            "[SUBJECT]\nSubject\n\n"
            "[HEADER_EVIDENCE]\n"
            "sender domain form: missing\n"
            "sender/reply-to domain relation: unknown\n"
            "SPF result: unknown\n"
            "DKIM result: unknown\n"
            "DMARC result: unknown\n"
            "authentication source: missing\n\n"
            "[BODY]\nBody\nline",
        )
        self.assertEqual(
            len(
                classifier_input_sha256_v1(
                    "",
                    "",
                    DEFAULT_HEADER_EVIDENCE,
                )
            ),
            64,
        )

    def test_near_duplicate_rule_masks_urls_and_numbers(self):
        left = near_duplicate_key(
            "Notice",
            "Visit https://a.invalid/a within 24 hours",
            DEFAULT_HEADER_EVIDENCE,
        )
        right = near_duplicate_key(
            "Notice",
            "Visit https://b.invalid/b within 48 hours",
            DEFAULT_HEADER_EVIDENCE,
        )
        self.assertEqual(left, right)


class TestHeaderEvidence(unittest.TestCase):
    def test_derives_only_approved_values(self):
        evidence = SimpleNamespace(
            from_addr="sender@example.com",
            reply_to="help@example.net",
            authentication_results="mx; spf=pass; dkim=fail; dmarc=none",
        )
        result = derive_header_evidence(evidence)
        self.assertEqual(result["sender_domain_form"], "dns-name")
        self.assertEqual(result["sender_reply_to_relation"], "different")
        self.assertEqual(result["spf"], "pass")
        self.assertEqual(result["dkim"], "fail")
        self.assertEqual(result["dmarc"], "none")
        self.assertNotIn("example.com", str(result))

    def test_absent_headers_use_explicit_missingness(self):
        evidence = SimpleNamespace(
            from_addr="",
            reply_to="",
            authentication_results="",
        )
        self.assertEqual(derive_header_evidence(evidence), DEFAULT_HEADER_EVIDENCE)


class TestContainerSafety(unittest.TestCase):
    def test_mbox_split_preserves_message_bytes(self):
        content = (
            b"From sender@example.invalid Sat Jan 01 00:00:00 2022\n"
            b"Subject: One\n\nBody one\n"
            b"From sender@example.invalid Sat Jan 01 00:00:01 2022\n"
            b"Subject: Two\n\nBody two\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.mbox"
            path.write_bytes(content)
            messages = list(iter_mbox_message_bytes(path))
        self.assertEqual(len(messages), 2)
        self.assertTrue(messages[0].startswith(b"Subject: One"))
        self.assertTrue(messages[1].endswith(b"Body two\n"))

    def test_mbox_preamble_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.mbox"
            path.write_bytes(b"unexpected preamble\nFrom sender\nSubject: One\n\nBody\n")
            with self.assertRaisesRegex(ValueError, "before the first separator"):
                list(iter_mbox_message_bytes(path))

    def test_tar_member_mailbox_is_hashed(self):
        raw = b"From: sender@example.com\nSubject: Fixture\n\nBody\n"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.tar.gz"
            with tarfile.open(path, "w:gz") as archive:
                info = tarfile.TarInfo("maildir/person-a/inbox/1")
                info.size = len(raw)
                archive.addfile(info, io.BytesIO(raw))
            rows = list(iter_tar_messages(make_spec(), path))
        self.assertEqual(len(rows), 1)
        source_unit, extracted, raw_hash = rows[0]
        self.assertEqual(extracted, raw)
        self.assertEqual(len(raw_hash), 64)
        self.assertNotIn("person-a", source_unit)
        self.assertEqual(
            source_unit,
            _privacy_safe_id("fixture-source", "mailbox", "person-a"),
        )

    def test_tar_parent_traversal_fails_closed(self):
        raw = b"message"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.tar.gz"
            with tarfile.open(path, "w:gz") as archive:
                info = tarfile.TarInfo("../outside")
                info.size = len(raw)
                archive.addfile(info, io.BytesIO(raw))
            with self.assertRaisesRegex(ValueError, "unsafe archive member"):
                list(iter_tar_messages(make_spec(), path))


class TestCandidateRecord(unittest.TestCase):
    def test_candidate_identity_and_schema_fields(self):
        raw = (
            b"From: Sender <sender@example.com>\n"
            b"Reply-To: help@example.net\n"
            b"Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\n"
            b"Subject: Fixture\n\n"
            b"Body\n"
        )
        raw_hash = __import__("hashlib").sha256(raw).hexdigest()
        source_unit = _privacy_safe_id("fixture-source", "mailbox", "person-a")
        record, exclusion, parser_error = _candidate_record(
            make_spec(), source_unit, raw, raw_hash
        )
        self.assertIsNone(exclusion)
        self.assertIsNone(parser_error)
        self.assertEqual(record["inclusion_status"], "candidate")
        self.assertEqual(record["privacy_transform"]["review_status"], "pending")
        self.assertEqual(record["relatedness"]["mailbox_id"], source_unit)
        self.assertEqual(len(record["record_id"]), 64)
        self.assertNotIn("sender@example.com", str(record["header_evidence"]))

    def test_oversized_record_is_counted_exclusion(self):
        raw_hash = "a" * 64
        record, exclusion, parser_error = _candidate_record(
            make_spec(),
            _privacy_safe_id("fixture-source", "mailbox", "person-a"),
            None,
            raw_hash,
        )
        self.assertEqual(exclusion, "unsupported-format")
        self.assertIn("byte limit", parser_error)
        self.assertEqual(record["inclusion_status"], "excluded")


class TestArtifactBuild(unittest.TestCase):
    def test_small_build_and_full_validation(self):
        message = (
            b"From fixture@example.invalid Sat Jan 01 00:00:00 2022\n"
            b"From: Fixture <fixture@example.com>\n"
            b"Subject: Build fixture\n\n"
            b"Body\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            repository_root = Path(directory)
            data_root = repository_root / "system/data"
            raw_path = data_root / "raw/fixture.mbox"
            raw_path.parent.mkdir(parents=True)
            raw_path.write_bytes(message)
            evidence_path = (
                repository_root
                / "records/PART2-T3-PUBLIC-CORPUS-AUDIT-2026-08-03.md"
            )
            evidence_path.parent.mkdir(parents=True)
            evidence_path.write_text("# Fixture\n", encoding="utf-8")
            spec = make_spec(
                relative_path="raw/fixture.mbox",
                container="mbox",
                source_unit_kind="year",
                source_unit_value="fixture:year:2022",
                expected_root=None,
            )
            report = build_artifacts(
                data_root,
                repository_root,
                specs=(spec,),
                acquired_at="2026-08-03T00:00:00Z",
            )
            result = validate_artifacts(data_root, repository_root)
        self.assertEqual(report["totals"]["raw_records"], 1)
        self.assertEqual(result["candidate_rows"], 1)
        self.assertEqual(result["status_counts"], {"candidate": 1})

    def test_later_registry_extension_preserves_t3_validation(self):
        message = (
            b"From fixture@example.invalid Sat Jan 01 00:00:00 2022\n"
            b"From: Fixture <fixture@example.com>\n"
            b"Subject: Build fixture\n\n"
            b"Body\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            repository_root = Path(directory)
            data_root = repository_root / "system/data"
            raw_path = data_root / "raw/fixture.mbox"
            raw_path.parent.mkdir(parents=True)
            raw_path.write_bytes(message)
            evidence_path = (
                repository_root
                / "records/PART2-T3-PUBLIC-CORPUS-AUDIT-2026-08-03.md"
            )
            evidence_path.parent.mkdir(parents=True)
            evidence_path.write_text("# Fixture\n", encoding="utf-8")
            later_evidence = repository_root / "records/later-source.md"
            later_evidence.write_text("# Later source\n", encoding="utf-8")
            spec = make_spec(
                relative_path="raw/fixture.mbox",
                container="mbox",
                source_unit_kind="year",
                source_unit_value="fixture:year:2022",
                expected_root=None,
            )
            build_artifacts(
                data_root,
                repository_root,
                specs=(spec,),
                acquired_at="2026-08-03T00:00:00Z",
            )
            registry_path = data_root / "manifests/source_registry.json"
            registry = json.loads(registry_path.read_text(encoding="utf-8"))
            later = dict(registry["sources"][0])
            later.update(
                {
                    "source_collection_id": "later-source",
                    "source_name": "Later source",
                    "evidence_record": "records/later-source.md",
                }
            )
            registry["sources"].append(later)
            registry["sources"].sort(
                key=lambda row: row["source_collection_id"]
            )
            registry_path.write_text(
                json.dumps(
                    registry,
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                )
                + "\n",
                encoding="utf-8",
            )
            result = validate_artifacts(
                data_root,
                repository_root,
                owned_source_ids={"fixture-source"},
            )
        self.assertEqual(result["sources"], 1)
        self.assertEqual(result["registry_sources"], 2)
        self.assertEqual(result["extension_sources"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
