"""Approve pooled candidates and run sealed evaluations locally."""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import platform
import tempfile
from time import perf_counter

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

from classifier_input import TokenAllocation, encode_with_token_diagnostics
from corpus_preparation import GENERATOR_FAMILIES
from evaluate import evaluate_frozen, per_class_metrics, softmax, two_level_decisions
from experiment_runner import (
    FREEZE_MANIFEST_VERSION, LABELS, PROTOCOL_ID, RECORD_ID_FIELD,
    _read_json_object, _safe_link_path, authorise_final_test_load, capture_code_state,
    canonical_json_bytes, load_development_records, sha256_file, utc_now,
    validate_data_manifest, validate_file_hash, validate_freeze_manifest, write_json_exclusive,
)

OUTER_FREEZE_SCHEMA = "fyp-generator-holdout-freeze-manifest-v1"


def freeze(root: Path, expected_sha256: str, approval: str) -> Path:
    path = root / "freeze_candidate.json"
    validate_file_hash(path, expected_sha256, "approved candidate")
    candidate = _read_json_object(path)
    if (candidate.get("schema_version"), candidate.get("state")) != (
        "fyp-freeze-candidate-v1", "pending_owner_approval",
    ):
        raise ValueError("The approved artifact is not a pending freeze candidate")
    if not approval.strip():
        raise ValueError("Owner approval wording is required")
    timestamp = utc_now()
    record = root / "freeze_approval.json"
    manifest = root / "freeze_manifest.json"
    if manifest.exists():
        frozen, _ = validate_freeze_manifest(manifest)
        if frozen["artifact_links"]["approved_candidate"]["sha256"] != expected_sha256:
            raise ValueError("A different candidate is already frozen")
        return manifest
    if record.exists():
        existing = _read_json_object(record)
        if (existing["candidate_sha256"], existing["owner_response"]) != (expected_sha256, approval):
            raise ValueError("An approval record already exists for another approval")
        timestamp = existing["approved_at_utc"]
    approval_data = {
        "approved_at_utc": timestamp,
        "candidate_sha256": expected_sha256,
        "owner_response": approval,
        "scope": "freeze reviewed model and policy and evaluate the pooled test locally",
    }
    links = {
        **candidate["artifact_links"],
        "approved_candidate": {"path": path.name, "sha256": expected_sha256},
        "owner_approval": {"path": record.name,
                           "sha256": hashlib.sha256(canonical_json_bytes(approval_data)).hexdigest()},
    }
    frozen = {
        **candidate, "schema_version": FREEZE_MANIFEST_VERSION, "state": "model_policy_frozen",
        "frozen_at_utc": utc_now(), "approval_record": record.name, "artifact_links": links,
    }
    # Check the proposed manifest before publishing it at the operative name.
    if not record.exists():
        write_json_exclusive(record, approval_data)
    with tempfile.NamedTemporaryFile(prefix=".freeze-", dir=root) as temporary:
        temporary.write(canonical_json_bytes(frozen))
        temporary.flush()
        validate_freeze_manifest(temporary.name)
        os.link(temporary.name, manifest)
    return manifest


def materialise_test(
    partition_path: str, registry: Path, output: Path, data_manifest: dict,
    *, outer_family: str | None = None, outer_metadata: dict | None = None,
) -> list[str]:
    partition = _read_json_object(partition_path)
    split = f"outer-{outer_family}" if outer_family else "pooled"
    if partition["manifest_id"] != split or partition["records_sha256"] != data_manifest["records_sha256"]:
        raise ValueError("Test partition does not belong to the frozen registry")
    partitions = partition["partitions"]
    ids = partitions["test"]
    if not ids or ids != sorted(set(ids)):
        raise ValueError("Test IDs must be non-empty, unique and in registry order")
    if set(ids).intersection(partitions["train"],) or set(ids).intersection(partitions["validation"]):
        raise ValueError("Test IDs overlap development")
    if outer_family and (
        partition["held_out_generator_family"] != outer_family
        or partition["pooled_manifest_sha256"] != data_manifest["pooled_partition_manifest_sha256"]
    ):
        raise ValueError("Outer test partition has inconsistent lineage")
    pending = iter(ids)
    expected = next(pending, None)
    sources = []
    support = Counter()
    generator_support = Counter()
    registry_hash = hashlib.sha256()
    with registry.open("rb") as records, output.open("xb") as test:
        for line in records:
            registry_hash.update(line)
            match = RECORD_ID_FIELD.search(line)
            if match is None:
                raise ValueError("Malformed registry record ID")
            if expected is None or match[1].decode("ascii") != expected:
                continue
            row = json.loads(line)
            if row["record_id"] != expected or row["inclusion_status"] != "accepted":
                raise ValueError("Unexpected test record")
            support[row["research_label"]] += 1
            if outer_family and row.get("generation") is not None:
                generator = row["generation"]["generator_family"]
                if generator != outer_family or row["research_label"] != LABELS[2]:
                    raise ValueError("Outer test contains an unexpected generated record")
                generator_support[generator] += 1
            sources.append(row["source_collection_id"])
            test.write(line)
            expected = next(pending, None)
    if expected is not None or registry_hash.hexdigest() != data_manifest["records_sha256"]:
        raise ValueError("Frozen registry hash or test ID reconciliation failed")
    if support != partition["supports"]["by_label"]["test"] or set(support) != set(LABELS):
        raise ValueError("Final test class supports differ from the frozen partition")
    if outer_family:
        if (
            generator_support != {outer_family: support[LABELS[2]]}
            or generator_support != partition["supports"]["by_generator"]["test"]
        ):
            raise ValueError("Outer test generator supports differ from the frozen partition")
        pooled_roles = {row["record_id"]: row["pooled_role"] for row in partition["cross_experiment_reuse"]}
        if any(pooled_roles.get(record_id) not in ("train", "validation") for record_id in ids):
            raise ValueError("Outer test contains records outside pooled development")
        if outer_metadata is not None:
            outer_metadata.update({
                "held_out_generator_family": outer_family,
                "held_out_generator_support": generator_support[outer_family],
                "outer_test_reuse_by_pooled_role": dict(Counter(pooled_roles[record_id] for record_id in ids)),
            })
    return sources


def encode_test(tokenizer, allocation, records):
    ids = []
    subject_truncations = body_truncations = total_truncations = 0
    for record in records:
        encoded, subject, body = encode_with_token_diagnostics(record.serialise(), tokenizer, allocation)
        length = sum(encoded["attention_mask"])
        ids.append(encoded["input_ids"][:length])
        subject_truncations += subject
        body_truncations += body
        total_truncations += subject or body
    labels = np.asarray([LABELS.index(record.label) for record in records], dtype=np.int64)
    return ids, labels, {
        "subject": subject_truncations, "body": body_truncations, "either": total_truncations,
    }


def infer_tokens(model, ids, pad_token_id: int, batch_size: int, device: str) -> np.ndarray:
    import torch

    logits = np.empty((len(ids), len(LABELS)), dtype=np.float32)
    order = sorted(range(len(ids)), key=lambda index: len(ids[index]))
    started = perf_counter()
    print(f"Prepared {len(ids)} records. Running FP32 inference on {device}", flush=True)
    model.to(device)
    model.eval()
    with torch.inference_mode():
        for offset in range(0, len(order), batch_size):
            indexes = order[offset:offset + batch_size]
            width = max(len(ids[index]) for index in indexes)
            tokens = torch.full((len(indexes), width), pad_token_id, dtype=torch.long)
            mask = torch.zeros_like(tokens)
            for row, index in enumerate(indexes):
                length = len(ids[index])
                tokens[row, :length] = torch.tensor(ids[index], dtype=torch.long)
                mask[row, :length] = 1
            logits[indexes] = model(
                input_ids=tokens.to(device), attention_mask=mask.to(device),
            ).logits.cpu().numpy()
            completed = offset + len(indexes)
            if completed % (batch_size * 25) == 0 or completed == len(order):
                print(f"Inference {completed}/{len(order)} in {perf_counter() - started:.1f}s", flush=True)
    if not np.isfinite(logits).all():
        raise ValueError("Final test logits contain a non-finite value")
    return logits


def infer(model, tokenizer, allocation, records, batch_size: int) -> tuple[np.ndarray, np.ndarray, dict]:
    ids, labels, truncations = encode_test(tokenizer, allocation, records)
    logits = infer_tokens(model, ids, tokenizer.pad_token_id, batch_size, "cpu")
    return logits, labels, truncations


def run(root: Path, prepared: Path) -> Path:
    manifest = root / "freeze_manifest.json"
    frozen, freeze_hash = validate_freeze_manifest(manifest)
    return _evaluate(manifest, frozen, freeze_hash, prepared)


def _evaluate(
    manifest: Path, frozen: dict, freeze_hash: str, prepared: Path,
    *, outer_family: str | None = None, outer_set_hash: str | None = None,
    inference_backend=None,
) -> Path:
    import torch
    import transformers
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    root = manifest.parent
    access = root / "final_test_access.json"
    evaluation = root / "final_evaluation.json"
    if access.exists() or evaluation.exists():
        raise FileExistsError("This freeze already has a final-test access or evaluation record")
    links = frozen["artifact_links"]
    data_manifest = _read_json_object(root / links["data_manifest"]["path"])
    config = _read_json_object(root / links["run_config"]["path"])
    model_dir = (root / links["model:model.safetensors"]["path"]).parent
    from transformers import AutoConfig

    model_config = AutoConfig.from_pretrained(model_dir, local_files_only=True)
    if [model_config.id2label[index] for index in range(len(LABELS))] != LABELS:
        raise ValueError("Frozen model label order mismatch")
    if inference_backend is None:
        model = AutoModelForSequenceClassification.from_pretrained(
            model_dir, local_files_only=True, use_safetensors=True,
        ).float()
    tokenizer = AutoTokenizer.from_pretrained(model_dir, local_files_only=True)
    allocation = TokenAllocation(**_read_json_object(root / links["model:token_allocation.json"]["path"]))
    split = f"outer-{outer_family}" if outer_family else "pooled"
    partition_name = f"outer_{outer_family}_manifest" if outer_family else "pooled_partition_manifest"
    test_manifest_hash = data_manifest[f"{partition_name}_sha256"]
    outer_metadata = {}
    with tempfile.TemporaryDirectory(prefix=".final-test-", dir=root) as temporary:
        test_jsonl = Path(temporary) / "test.jsonl"
        sources = authorise_final_test_load(
            freeze_manifest_path=str(manifest),
            test_manifest_path=str(prepared / f"{partition_name}.json"),
            expected_test_manifest_sha256=test_manifest_hash,
            access_record_path=str(access),
            freeze_schema=frozen["schema_version"],
            expected_freeze_sha256=freeze_hash,
            outer_freeze_set_sha256=outer_set_hash,
            loader=lambda path: materialise_test(
                path, prepared / "records.jsonl", test_jsonl, data_manifest,
                outer_family=outer_family, outer_metadata=outer_metadata,
            ),
        )
        test_rows_sha256 = sha256_file(test_jsonl)
        records = load_development_records(test_jsonl)
    batch_size = config["hyperparameters"]["batch_size"]
    if inference_backend is None:
        logits, labels, truncations = infer(model, tokenizer, allocation, records, batch_size)
        environment = {
            "device": "cpu", "precision": "fp32", "python": platform.python_version(),
            "torch": str(torch.__version__), "transformers": transformers.__version__,
            "threads": torch.get_num_threads(), "batch_padding": "right-pad-to-batch-maximum",
        }
    else:
        ids, labels, truncations = encode_test(tokenizer, allocation, records)
        logits, environment = inference_backend(
            model_dir, ids, tokenizer.pad_token_id, batch_size, test_rows_sha256,
        )
        if logits.shape != (len(records), len(LABELS)) or logits.dtype != np.float32 or not np.isfinite(logits).all():
            raise ValueError("Invalid inference backend output")
    temperature = frozen["temperature"]
    policy = frozen["selected_policy"]
    report = evaluate_frozen(logits, labels, LABELS, temperature=temperature, selected_policy=policy)
    probs = softmax(logits, temperature)
    predictions = two_level_decisions(probs, **policy)
    phishing_scores = probs[:, 1:].sum(axis=1)
    truth_binary = (labels > 0).astype(np.int64)
    source_groups = np.asarray(sources)
    source_metrics = {}
    for source in sorted(set(sources)):
        selected = source_groups == source
        source_metrics[source] = {
            "support": int(selected.sum()),
            "covered": int((selected & (predictions >= 0)).sum()),
            "retained_errors": int((selected & (predictions >= 0) & (predictions != labels)).sum()),
        }
    evaluation_hash = write_json_exclusive(evaluation, {
        "schema_version": "fyp-final-evaluation-v1", "protocol_id": PROTOCOL_ID,
        "split": split, "freeze_manifest_sha256": freeze_hash,
        "test_manifest_sha256": test_manifest_hash, "test_records_sha256": test_rows_sha256,
        "access_record_sha256_at_open": sha256_file(access),
        "environment": environment,
        "code_state": capture_code_state(str(Path(__file__).resolve().parents[2])),
        "truncation_counts": truncations, "source_metrics": source_metrics,
        "binary_phishing_comparison": {
            "roc_auc": float(roc_auc_score(truth_binary, phishing_scores)),
            "average_precision": float(average_precision_score(truth_binary, phishing_scores)),
            **per_class_metrics(truth_binary, (phishing_scores >= 0.5).astype(np.int64), ["legitimate", "phishing"]),
        },
        **asdict(report),
        **outer_metadata,
        **({"outer_freeze_set_sha256": outer_set_hash} if outer_set_hash else {}),
    })
    write_json_exclusive(root / "final_test_completion.json", {
        "state": "final_evaluation_complete", "completed_at": utc_now(),
        "access_record_sha256": sha256_file(access), "final_evaluation_sha256": evaluation_hash,
    })
    return evaluation


def validate_outer_freeze_set(
    path: Path, prepared: Path, expected_sha256: str,
) -> list[tuple[str, Path, dict, str]]:
    validate_file_hash(path, expected_sha256, "approved outer freeze set")
    freeze_set = _read_json_object(path)
    if (
        freeze_set["schema_version"] != "fyp-generator-holdout-freeze-set-v1"
        or freeze_set["state"] != "all_outer_models_and_policies_frozen"
        or set(freeze_set["folds"]) != set(GENERATOR_FAMILIES)
    ):
        raise ValueError("All registered outer freezes are required")
    prepared_manifest, corpus_hash = validate_data_manifest(prepared / "data_manifest.json")
    folds = []
    candidate_hashes = {}
    for family in GENERATOR_FAMILIES:
        link = freeze_set["folds"][family]
        manifest_path = Path(_safe_link_path(path.parent, link["path"]))
        frozen, digest = validate_freeze_manifest(manifest_path, expected_schema=OUTER_FREEZE_SCHEMA)
        root = manifest_path.parent
        links = frozen["artifact_links"]
        partition_hash = prepared_manifest[f"outer_{family}_manifest_sha256"]
        config = _read_json_object(root / links["run_config"]["path"])
        candidate = _read_json_object(root / links["approved_candidate"]["path"])
        approval = _read_json_object(root / links["owner_approval"]["path"])
        if (
            digest != link["sha256"]
            or frozen["held_out_generator_family"] != family
            or frozen["partition_manifest_sha256"] != partition_hash
            or frozen["frozen_at_utc"] != freeze_set["frozen_at_utc"]
            or config["code_state"]["held_out_generator_family"] != family
            or config["code_state"]["partition_manifest_sha256"] != partition_hash
            or config["data_manifest_sha256"] != corpus_hash
            or links["data_manifest"]["sha256"] != corpus_hash
            or links["owner_approval"]["sha256"] != freeze_set["delegated_approval_sha256"]
            or frozen["approval_record"] != links["owner_approval"]["path"]
            or approval["schema_version"] != "fyp-generator-holdout-approval-v1"
            or approval["decision"] != "approved"
            or any(
                candidate[field] != frozen[field]
                for field in (
                    "held_out_generator_family", "partition_manifest_sha256", "epoch",
                    "base_model_revision", "temperature", "selected_policy",
                )
            )
            or candidate["artifact_links"] != {
                name: value for name, value in links.items()
                if name not in ("approved_candidate", "owner_approval")
            }
        ):
            raise ValueError(f"Reviewed freeze, approval and partition do not match for {family}")
        validate_file_hash(prepared / f"outer_{family}_manifest.json", partition_hash, "outer partition")
        candidate_hashes[family] = links["approved_candidate"]["sha256"]
        folds.append((family, manifest_path, frozen, digest))
    if approval["candidate_sha256"] != candidate_hashes:
        raise ValueError("The approval does not bind all reviewed candidates")
    return folds


def run_outer(path: Path, prepared: Path, expected_sha256: str, *, verify_only: bool = False) -> list[Path]:
    folds = validate_outer_freeze_set(path, prepared, expected_sha256)
    if verify_only:
        return [manifest for _, manifest, _, _ in folds]
    pending = []
    outputs = []
    for family, manifest, frozen, digest in folds:
        root = manifest.parent
        access = root / "final_test_access.json"
        report = root / "final_evaluation.json"
        completion = root / "final_test_completion.json"
        if completion.exists():
            finished = _read_json_object(completion)
            validate_file_hash(report, finished["final_evaluation_sha256"], "completed report")
            validate_file_hash(access, finished["access_record_sha256"], "completed access record")
            opening = _read_json_object(access)
            if (
                finished["state"] != "final_evaluation_complete"
                or opening["freeze_manifest_sha256"] != digest
                or opening["outer_freeze_set_sha256"] != expected_sha256
            ):
                raise ValueError(f"Completion scope differs for {family}")
            outputs.append(report)
        elif access.exists() or report.exists():
            raise FileExistsError(f"{family} has an incomplete evaluation with recorded test access")
        else:
            pending.append((family, manifest, frozen, digest))
    for family, manifest, frozen, digest in pending:
        print(f"Evaluating outer-{family}", flush=True)
        outputs.append(_evaluate(
            manifest, frozen, digest, prepared, outer_family=family, outer_set_hash=expected_sha256,
        ))
        print(f"Completed outer-{family}", flush=True)
    return outputs


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    approve = actions.add_parser("freeze")
    approve.add_argument("root", type=Path)
    approve.add_argument("--candidate-sha256", required=True)
    approve.add_argument("--owner-response", required=True)
    evaluate = actions.add_parser("run")
    evaluate.add_argument("root", type=Path)
    evaluate.add_argument("--prepared", type=Path, required=True)
    outer = actions.add_parser("run-outer")
    outer.add_argument("freeze_set", type=Path)
    outer.add_argument("--prepared", type=Path, required=True)
    outer.add_argument("--freeze-set-sha256", required=True)
    outer.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    if args.action == "freeze":
        output = freeze(args.root, args.candidate_sha256, args.owner_response)
    elif args.action == "run-outer":
        for output in run_outer(
            args.freeze_set, args.prepared, args.freeze_set_sha256, verify_only=args.verify_only,
        ):
            print(output, flush=True)
        return
    else:
        output = run(args.root, args.prepared)
    print(output, flush=True)


if __name__ == "__main__":
    main()
