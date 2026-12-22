# -*- coding: utf-8 -*-
"""Focused tests for the T5 input and prepared-corpus boundary."""
from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
from fractions import Fraction
from pathlib import Path


SRC = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "src",
)
sys.path.insert(0, SRC)

from classifier_input import (  # noqa: E402
    DEFAULT_HEADER_EVIDENCE,
    SERIALISER_VERSION,
    classifier_input_sha256,
    classifier_input_sha256_v1,
    derive_header_evidence,
    normalise_and_tokenise_locators,
    serialise_classifier_input,
    serialise_classifier_input_v1,
)
from email_input import from_eml_bytes, from_pasted_text  # noqa: E402
from corpus_preparation import (  # noqa: E402
    GENERATOR_FAMILIES,
    HIGHER_RESEMBLANCE_LABEL,
    LABELS,
    AllocationGroup,
    allocate_outer_cells,
    allocate_three_way,
    balance_generated_cells,
    build_artifacts,
    canonical_json,
    near_duplicate_key,
    resolve_duplicate_component,
    sha256_file,
    validate_artifacts,
)
from public_corpus_acquisition import (  # noqa: E402
    near_duplicate_key as staging_near_duplicate_key,
)


def full_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def duplicate_row(identity: str, label: str, near_key: str) -> dict:
    return {
        "record_id": full_hash(f"record:{identity}"),
        "research_label": label,
        "source_collection_id": f"source:{identity}",
        "exact_content_key": full_hash(f"exact:{identity}"),
        "near_duplicate_key": near_key,
    }


def allocation_group(
    label: str,
    index: int,
    size: int,
    *,
    source: str | None = None,
) -> AllocationGroup:
    record_ids = tuple(
        sorted(full_hash(f"{label}:{index}:{offset}") for offset in range(size))
    )
    source_id = source or f"source-{index % 3}"
    return AllocationGroup(
        group_id=f"group:{full_hash(f'{label}:{index}')}",
        label=label,
        record_ids=record_ids,
        source_counts=((source_id, size),),
    )


def source_entry(source_id: str, evidence_record: str) -> dict:
    return {
        "acquired_at": "2026-08-03T00:00:00Z",
        "attribution": None,
        "decision_reason": "Synthetic T5 fixture.",
        "evidence_record": evidence_record,
        "licence_or_rights_statement": "Synthetic fixture.",
        "official_url": "https://example.invalid/",
        "permitted_use": "local-research-only",
        "privacy_notes": "Synthetic fixture remains local.",
        "privacy_review_status": "approved-with-controls",
        "reviewer": "T5 focused test",
        "rights_review_status": "approved",
        "source_artifact_sha256": full_hash(f"artifact:{source_id}"),
        "source_collection_id": source_id,
        "source_kind": "public-corpus",
        "source_name": source_id,
        "status": "acquired",
    }


def staging_record(
    *,
    identity: str,
    source_id: str,
    source_unit_id: str,
    label: str,
    generation: dict | None = None,
) -> dict:
    subject = f"Subject {identity} user-{identity}@example.test"
    body = f"Body {identity} https://example.test/{identity}"
    raw_hash = full_hash(f"raw:{identity}")
    record_id = hashlib.sha256(
        f"{source_id}\0{source_unit_id}\0{raw_hash}".encode("utf-8")
    ).hexdigest()
    return {
        "body_text": body,
        "deduplication": {
            "cluster_id": None,
            "disposition": "pending",
            "representative_record_id": None,
        },
        "exact_content_key": classifier_input_sha256_v1(
            subject,
            body,
            DEFAULT_HEADER_EVIDENCE,
        ),
        "exclusion_reason": None,
        "generation": generation,
        "header_evidence": dict(DEFAULT_HEADER_EVIDENCE),
        "inclusion_status": "candidate",
        "label_rule_version": "fyp-label-rule-v1",
        "near_duplicate_key": staging_near_duplicate_key(
            subject,
            body,
            DEFAULT_HEADER_EVIDENCE,
        ),
        "original_label": "synthetic",
        "privacy_transform": {
            "actions": [],
            "required": True,
            "review_status": "pending",
            "version": "fyp-privacy-transform-v1",
        },
        "raw_content_sha256": raw_hash,
        "record_id": record_id,
        "record_schema_version": "fyp-corpus-record-v1",
        "relatedness": {
            "campaign_id": None,
            "conversation_id": None,
            "mailbox_id": None,
            "template_id": None,
        },
        "research_label": label,
        "source_collection_id": source_id,
        "source_unit_id": source_unit_id,
        "subject": subject,
    }


def write_canonical_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(canonical_json(value) + "\n", encoding="utf-8")


def write_canonical_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(canonical_json(row) + "\n" for row in sorted(rows, key=lambda row: row["record_id"])),
        encoding="utf-8",
    )


def make_synthetic_data_root(root: Path) -> Path:
    data_root = root / "system/data"
    evidence_record = "records/t5-fixture-evidence.md"
    evidence_path = root / evidence_record
    evidence_path.parent.mkdir(parents=True, exist_ok=True)
    evidence_path.write_text("# Synthetic T5 evidence\n", encoding="utf-8")
    public_legitimate = "fixture-legitimate"
    public_lower = "fixture-lower"
    generated_source = "gutierrez-cross-model-phishing-20250116"
    registry = {
        "schema_version": "fyp-source-registry-v1",
        "sources": sorted(
            [
                source_entry(public_legitimate, evidence_record),
                source_entry(public_lower, evidence_record),
                source_entry(generated_source, evidence_record),
            ],
            key=lambda entry: entry["source_collection_id"],
        ),
    }
    write_canonical_json(
        data_root / "manifests/source_registry.json",
        registry,
    )

    public_rows = []
    public_names = ("alpha", "bravo", "charlie", "delta", "echo", "foxtrot")
    for index, name in enumerate(public_names):
        public_rows.append(
            staging_record(
                identity=f"legitimate-{name}",
                source_id=public_legitimate,
                source_unit_id=f"fixture:legitimate:{index}",
                label=LABELS[0],
            )
        )
        public_rows.append(
            staging_record(
                identity=f"lower-{name}",
                source_id=public_lower,
                source_unit_id=f"fixture:lower:{index}",
                label=LABELS[1],
            )
        )
    write_canonical_jsonl(
        data_root / "staging/public_candidates.jsonl",
        public_rows,
    )

    generated_rows = []
    cell_names = ("banking", "payroll", "support", "parcel", "taxation")
    row_names = ("first", "second")
    for cell_index, cell_name in enumerate(cell_names):
        cell_id = "generated-cell:" + full_hash(f"cell:{cell_index}")
        for family in GENERATOR_FAMILIES:
            for row_name in row_names:
                identity = f"generated-{cell_name}-{family}-{row_name}"
                generated_rows.append(
                    staging_record(
                        identity=identity,
                        source_id=generated_source,
                        source_unit_id=(
                            "gutierrez-cross-model-phishing:"
                            "batch:zenodo-20250116-v1"
                        ),
                        label=LABELS[2],
                        generation={
                            "generated_cell_id": cell_id,
                            "generator_family": family,
                            "provenance_schema_version": (
                                "fyp-generation-provenance-v2"
                            ),
                            "provenance_type": "secondary-dataset",
                        },
                    )
                )
    write_canonical_jsonl(
        data_root / "staging/generated_candidates.jsonl",
        generated_rows,
    )
    return data_root


class TestClassifierInputV2(unittest.TestCase):
    def test_v1_staging_identity_is_stable(self):
        subject = "  Subject https://EXAMPLE.test/a\r\n"
        body = "Mail user@example.com\rBody"
        expected = (
            "[SUBJECT]\n"
            "Subject https://EXAMPLE.test/a\n\n"
            "[HEADER_EVIDENCE]\n"
            "sender domain form: missing\n"
            "sender/reply-to domain relation: unknown\n"
            "SPF result: unknown\n"
            "DKIM result: unknown\n"
            "DMARC result: unknown\n"
            "authentication source: missing\n\n"
            "[BODY]\n"
            "Mail user@example.com\n"
            "Body"
        )
        self.assertEqual(
            serialise_classifier_input_v1(
                subject,
                body,
                DEFAULT_HEADER_EVIDENCE,
            ),
            expected,
        )
        self.assertEqual(
            classifier_input_sha256_v1(
                subject,
                body,
                DEFAULT_HEADER_EVIDENCE,
            ),
            "54dbe468d4507c00b5c3106f6dc9add0e2c8746eedf9377d3b76086057f230ec",
        )

    def test_v2_tokenises_registered_locators_and_preserves_layout(self):
        subject = "  Visit HTTPS://Example.test/path\r\n"
        body = (
            "Write USER@Example.COM. Then open www.example.test/x,\r"
            "but keep ftp://example.test and local@host unchanged."
        )
        serialised = serialise_classifier_input(
            subject,
            body,
            DEFAULT_HEADER_EVIDENCE,
        )
        self.assertEqual(SERIALISER_VERSION, "fyp-email-input-v2")
        self.assertTrue(serialised.startswith("[SUBJECT]\nVisit [URL]\n\n"))
        self.assertIn("Write [EMAIL]. Then open [URL]\n", serialised)
        self.assertIn("ftp://example.test", serialised)
        self.assertIn("local@host", serialised)
        self.assertNotIn("Example.COM", serialised)
        self.assertNotIn("www.example.test", serialised)
        self.assertEqual(
            classifier_input_sha256(
                subject,
                body,
                DEFAULT_HEADER_EVIDENCE,
            ),
            hashlib.sha256(serialised.encode("utf-8")).hexdigest(),
        )
        self.assertNotEqual(
            serialised,
            serialise_classifier_input_v1(
                subject,
                body,
                DEFAULT_HEADER_EVIDENCE,
            ),
        )

    def test_locator_transform_handles_mailto_and_non_text(self):
        self.assertEqual(
            normalise_and_tokenise_locators(
                " mailto:user@example.com\r\nhttps://example.test "
            ),
            "mailto:[EMAIL]\n[URL]",
        )
        with self.assertRaisesRegex(TypeError, "text"):
            normalise_and_tokenise_locators(None)

    def test_header_evidence_is_allow_listed_and_contains_no_locator(self):
        evidence = derive_header_evidence(
            from_addr="sender@example.test",
            reply_to="reply@other.test",
            authentication_results=(
                "mx.example.test; spf=fail; dkim=none; dmarc=pass"
            ),
        )
        self.assertEqual(
            evidence,
            {
                "sender_domain_form": "dns-name",
                "sender_reply_to_relation": "different",
                "spf": "fail",
                "dkim": "none",
                "dmarc": "pass",
                "authentication_source": (
                    "supplied header, not independently verified"
                ),
                "availability": "complete",
            },
        )
        self.assertNotIn("example.test", repr(evidence))
        self.assertEqual(
            derive_header_evidence(
                from_addr="",
                reply_to="",
                authentication_results="",
            ),
            DEFAULT_HEADER_EVIDENCE,
        )

    def test_runtime_pasted_route_uses_exact_v2_serialiser(self):
        evidence = from_pasted_text(
            "Subject: Contact user@example.test\r\n"
            "Open https://example.test/path"
        )
        expected = serialise_classifier_input(
            evidence.subject,
            evidence.body_text,
            DEFAULT_HEADER_EVIDENCE,
        )
        self.assertEqual(evidence.classifier_text(), expected)
        self.assertIn("[EMAIL]", expected)
        self.assertIn("[URL]", expected)

    def test_runtime_eml_and_paste_use_the_same_text_with_header_evidence_separate(self):
        raw = b"""From: Sender <sender@example.test>
Reply-To: reply@other.test
Subject: Contact sender@example.test
Authentication-Results: mx.example.test; spf=pass; dkim=none; dmarc=pass
Content-Type: text/plain; charset=utf-8

Open https://example.test/path
"""
        evidence = from_eml_bytes(raw)
        serialised = evidence.classifier_text()
        pasted = from_pasted_text(
            "Subject: Contact sender@example.test\nOpen https://example.test/path"
        )
        self.assertEqual(serialised, pasted.classifier_text())
        self.assertIn("SPF result: unknown", serialised)
        self.assertIn("spf=pass", " ".join(evidence.summary_lines()))
        self.assertIn("[EMAIL]", serialised)
        self.assertIn("[URL]", serialised)
        self.assertNotIn("sender@example.test", serialised)
        self.assertNotIn("reply@other.test", serialised)


class TestDeduplicationAndBalance(unittest.TestCase):
    def test_near_key_uses_v2_text_and_registered_number_rule(self):
        left = near_duplicate_key(
            "Notice 123",
            "Open https://one.example/a",
            DEFAULT_HEADER_EVIDENCE,
        )
        right = near_duplicate_key(
            "Notice 999",
            "Open https://two.example/b",
            DEFAULT_HEADER_EVIDENCE,
        )
        self.assertEqual(left, right)

    def test_same_label_component_keeps_lowest_record_id(self):
        near_key = full_hash("near")
        rows = [
            duplicate_row("c", LABELS[0], near_key),
            duplicate_row("a", LABELS[0], near_key),
            duplicate_row("b", LABELS[0], near_key),
        ]
        decisions, report = resolve_duplicate_component(rows)
        representative = min(row["record_id"] for row in rows)
        self.assertEqual(report["representative_record_id"], representative)
        self.assertEqual(
            [decision.disposition for decision in decisions].count("retained"),
            1,
        )
        self.assertEqual(
            [
                decision.exclusion_reason
                for decision in decisions
                if decision.record_id != representative
            ],
            ["same-label-duplicate", "same-label-duplicate"],
        )

    def test_cross_label_component_excludes_every_member(self):
        near_key = full_hash("cross-label-near")
        rows = [
            duplicate_row("legitimate", LABELS[0], near_key),
            duplicate_row("lower", LABELS[1], near_key),
        ]
        decisions, report = resolve_duplicate_component(rows)
        self.assertIsNone(report["representative_record_id"])
        self.assertEqual(
            {decision.disposition for decision in decisions},
            {"cross-label-conflict"},
        )
        self.assertTrue(
            all(
                decision.exclusion_reason == "cross-label-conflict"
                for decision in decisions
            )
        )

    def test_generated_balance_handles_excess_and_incomplete_cells(self):
        complete_cell = "generated-cell:" + full_hash("complete")
        incomplete_cell = "generated-cell:" + full_hash("incomplete")
        rows = []
        expected_lowest = {}
        for family, count in {"gpt": 2, "deepseek": 1, "llama": 2}.items():
            family_ids = [
                full_hash(f"{complete_cell}:{family}:{index}")
                for index in range(count)
            ]
            expected_lowest[family] = min(family_ids)
            rows.extend(
                {
                    "record_id": record_id,
                    "generated_cell_id": complete_cell,
                    "generator_family": family,
                }
                for record_id in family_ids
            )
        for family in ("gpt", "deepseek"):
            rows.append(
                {
                    "record_id": full_hash(f"{incomplete_cell}:{family}"),
                    "generated_cell_id": incomplete_cell,
                    "generator_family": family,
                }
            )

        accepted, exclusions, reports = balance_generated_cells(rows)
        self.assertEqual(accepted, set(expected_lowest.values()))
        self.assertEqual(
            list(exclusions.values()).count("generated-cell-excess"),
            2,
        )
        self.assertEqual(
            list(exclusions.values()).count("generated-cell-incomplete"),
            2,
        )
        self.assertEqual(len(reports), 2)


class TestDeterministicAllocation(unittest.TestCase):
    def test_three_way_allocator_is_deterministic_and_class_complete(self):
        groups = [
            allocation_group(label, index, index + 1)
            for label in LABELS
            for index in range(5)
        ]
        first = allocate_three_way(
            groups,
            identity="pooled",
            required_labels=LABELS,
        )
        second = allocate_three_way(
            list(reversed(groups)),
            identity="pooled",
            required_labels=LABELS,
        )
        self.assertEqual(first.assignments, second.assignments)
        self.assertLessEqual(first.final_score, first.initial_score)
        by_id = {group.group_id: group for group in groups}
        for partition in ("train", "validation", "test"):
            labels = {
                by_id[group_id].label
                for group_id, assigned in first.assignments.items()
                if assigned == partition
            }
            self.assertEqual(labels, set(LABELS))

    def test_three_way_allocator_rejects_too_few_groups(self):
        groups = [
            allocation_group(label, index, 1)
            for label in LABELS
            for index in range(2)
        ]
        with self.assertRaisesRegex(ValueError, "fewer than three"):
            allocate_three_way(
                groups,
                identity="pooled",
                required_labels=LABELS,
            )

    def test_outer_cell_allocator_is_deterministic_and_two_way(self):
        development_families = ("gpt", "deepseek")
        groups = []
        for index in range(4):
            record_ids = tuple(
                sorted(
                    full_hash(f"cell:{index}:{family}")
                    for family in development_families
                )
            )
            groups.append(
                AllocationGroup(
                    group_id=f"generated-cell:{full_hash(str(index))}",
                    label=HIGHER_RESEMBLANCE_LABEL,
                    record_ids=record_ids,
                    source_counts=(("generated-source", 2),),
                    generator_counts=tuple(
                        (family, 1) for family in development_families
                    ),
                )
            )
        first = allocate_outer_cells(
            groups,
            fold_id="outer-llama",
            generator_families=development_families,
        )
        second = allocate_outer_cells(
            list(reversed(groups)),
            fold_id="outer-llama",
            generator_families=development_families,
        )
        self.assertEqual(first.assignments, second.assignments)
        self.assertEqual(
            set(first.assignments.values()),
            {"train", "validation"},
        )
        self.assertLessEqual(first.final_score, first.initial_score)

    def test_outer_cell_allocator_rejects_missing_family(self):
        group = AllocationGroup(
            group_id="generated-cell:" + full_hash("one"),
            label=HIGHER_RESEMBLANCE_LABEL,
            record_ids=(full_hash("one"),),
            generator_counts=(("gpt", 1),),
        )
        with self.assertRaisesRegex(ValueError, "at least two"):
            allocate_outer_cells(
                [group],
                fold_id="outer-llama",
                generator_families=("gpt", "deepseek"),
                targets={
                    "train": Fraction(70, 85),
                    "validation": Fraction(15, 85),
                },
            )


class TestSyntheticArtifactConstruction(unittest.TestCase):
    def test_complete_build_is_reproducible_and_valid(self):
        timestamp = "2026-08-03T07:30:00Z"
        with tempfile.TemporaryDirectory() as first_directory, tempfile.TemporaryDirectory() as second_directory:
            first_root = Path(first_directory)
            second_root = Path(second_directory)
            first_data = make_synthetic_data_root(first_root)
            second_data = make_synthetic_data_root(second_root)

            first_result = build_artifacts(
                first_data,
                first_root,
                created_at=timestamp,
                validate_upstream=False,
            )
            second_result = build_artifacts(
                second_data,
                second_root,
                created_at=timestamp,
                validate_upstream=False,
            )
            self.assertEqual(first_result["status_counts"], {"accepted": 42})
            self.assertEqual(first_result["public_candidate_count"], 12)
            self.assertEqual(first_result["generated_candidate_count"], 30)
            self.assertEqual(
                sorted(path.name for path in (first_data / "prepared").iterdir()),
                [
                    "data_manifest.json",
                    "deduplication_report.json",
                    "outer_deepseek_manifest.json",
                    "outer_gpt_manifest.json",
                    "outer_llama_manifest.json",
                    "outer_public_manifest.json",
                    "pooled_partition_manifest.json",
                    "records.jsonl",
                ],
            )
            for filename in sorted(path.name for path in (first_data / "prepared").iterdir()):
                self.assertEqual(
                    sha256_file(first_data / "prepared" / filename),
                    sha256_file(second_data / "prepared" / filename),
                    filename,
                )

            validation = validate_artifacts(
                first_data,
                first_root,
                validate_upstream=False,
            )
            self.assertEqual(validation["status"], "valid")
            self.assertEqual(validation["accepted_record_count"], 42)
            data_manifest = json.loads(
                (first_data / "prepared/data_manifest.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(
                data_manifest["schema_version"],
                "fyp-data-manifest-v2",
            )
            self.assertIsNone(data_manifest["generation_attempts_sha256"])
            deduplication_report = json.loads(
                (
                    first_data / "prepared/deduplication_report.json"
                ).read_text(encoding="utf-8")
            )
            self.assertEqual(len(deduplication_report["generated_cells"]), 5)
            for cell in deduplication_report["generated_cells"]:
                self.assertEqual(
                    cell["attempted_by_family"],
                    {"deepseek": 2, "gpt": 2, "llama": 2},
                )
                self.assertEqual(
                    cell["post_deduplication_by_family"],
                    {"deepseek": 2, "gpt": 2, "llama": 2},
                )
                self.assertEqual(
                    cell["accepted_by_family"],
                    {"deepseek": 2, "gpt": 2, "llama": 2},
                )
            with self.assertRaises(FileExistsError):
                build_artifacts(
                    first_data,
                    first_root,
                    created_at=timestamp,
                    validate_upstream=False,
                )

    def test_preexisting_exclusion_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data_root = make_synthetic_data_root(root)
            public_path = data_root / "staging/public_candidates.jsonl"
            rows = [
                json.loads(line)
                for line in public_path.read_text(encoding="utf-8").splitlines()
            ]
            excluded_id = rows[0]["record_id"]
            rows[0]["inclusion_status"] = "excluded"
            rows[0]["exclusion_reason"] = "unsupported-format"
            write_canonical_jsonl(public_path, rows)

            result = build_artifacts(
                data_root,
                root,
                created_at="2026-08-03T07:31:00Z",
                validate_upstream=False,
            )
            self.assertEqual(
                result["exclusion_counts"],
                {"unsupported-format": 1},
            )
            prepared = {
                row["record_id"]: row
                for row in (
                    json.loads(line)
                    for line in (
                        data_root / "prepared/records.jsonl"
                    ).read_text(encoding="utf-8").splitlines()
                )
            }
            excluded = prepared[excluded_id]
            self.assertEqual(excluded["inclusion_status"], "excluded")
            self.assertEqual(
                excluded["exclusion_reason"],
                "unsupported-format",
            )
            self.assertEqual(
                excluded["privacy_transform"]["review_status"],
                "approved",
            )
            self.assertEqual(
                excluded["deduplication"]["disposition"],
                "retained",
            )

    def test_unapproved_source_privacy_fails_before_publication(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data_root = make_synthetic_data_root(root)
            registry_path = data_root / "manifests/source_registry.json"
            registry = json.loads(registry_path.read_text(encoding="utf-8"))
            registry["sources"][0]["privacy_review_status"] = "pending"
            write_canonical_json(registry_path, registry)
            with self.assertRaisesRegex(ValueError, "privacy controls"):
                build_artifacts(
                    data_root,
                    root,
                    created_at="2026-08-03T07:32:00Z",
                    validate_upstream=False,
                )
            self.assertFalse((data_root / "prepared").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
