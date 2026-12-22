#!/usr/bin/env python3
"""Download and SHA-256 verify Signet's frozen TC-1 DistilBERT weights from GitHub Releases."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

DEFAULT_URL = (
    "https://github.com/Zselyka/signet/releases/download/v1.0.0/model.safetensors"
)
REPO_ROOT = Path(__file__).resolve().parent.parent
CLASSIFIER_DIR = REPO_ROOT / "system" / "data" / "deployment" / "classifier"
MANIFEST_PATH = CLASSIFIER_DIR / "freeze_manifest.json"
TARGET_PATH = CLASSIFIER_DIR / "candidate_model" / "model.safetensors"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default=DEFAULT_URL, help="Release asset URL")
    parser.add_argument("--verify-only", action="store_true", help="Only verify existing weights")
    args = parser.parse_args()

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    expected = manifest["artifact_links"]["model:model.safetensors"]["sha256"]

    if TARGET_PATH.exists():
        actual = sha256_file(TARGET_PATH)
        if actual == expected:
            print(f"[OK] Frozen TC-1 weights verified (SHA-256 {actual[:16]}...).")
            return 0
        if args.verify_only:
            print(f"[FAIL] Hash mismatch: expected {expected}, got {actual}", file=sys.stderr)
            return 1
        print("[WARN] Existing weights hash mismatch; re-downloading...")
    elif args.verify_only:
        print(f"[MISSING] {TARGET_PATH} not found. Run without --verify-only to download.", file=sys.stderr)
        return 1

    TARGET_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = TARGET_PATH.with_suffix(".safetensors.tmp")
    print(f"Downloading frozen TC-1 weights (~255 MiB) from:\n  {args.url}")
    urllib.request.urlretrieve(args.url, tmp_path)
    actual = sha256_file(tmp_path)
    if actual != expected:
        tmp_path.unlink(missing_ok=True)
        print(f"[FAIL] Downloaded SHA-256 mismatch! Expected {expected}, got {actual}", file=sys.stderr)
        return 1
    tmp_path.replace(TARGET_PATH)
    print(f"[OK] Saved and verified {TARGET_PATH} (SHA-256 {actual}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
