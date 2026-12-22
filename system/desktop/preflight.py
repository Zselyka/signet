# -*- coding: utf-8 -*-
"""Fresh-machine preflight diagnostics for the Signet local workbench.

Pure Python 3.10+ stdlib with zero external dependencies and zero outbound
network calls. Probes strictly local environment readiness:
- Python runtime and virtual environment
- Core package availability via importlib.util.find_spec (no heavy imports)
- Frozen DistilBERT manifest and optional SHA-256 verification
- Local Ollama service on 127.0.0.1:11434 and llama3.1:8b* availability
- Loopback port availability for the Signet bridge and Streamlit UI
- Chrome MV3 extension bundle and user-private Signet config status (no secrets)
- Locally installed Chromium-family browsers
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import sys
from typing import Any
import urllib.error
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[2]
_EXT_DIR = REPO_ROOT / "system" / "extension"
if str(_EXT_DIR) not in sys.path:
    sys.path.insert(0, str(_EXT_DIR))

import workbench_config  # noqa: E402

REQUIRED_PACKAGES = (
    "torch",
    "transformers",
    "streamlit",
    "sklearn",
    "numpy",
    "requests",
)
EXPECTED_LABELS = (
    "legitimate email",
    "phishing with lower AI-text resemblance",
    "phishing with higher AI-text resemblance",
)
DEFAULT_FREEZE_MANIFEST_REL = Path(
    "system/data/training/t7-pooled-2026-11-23/freeze_manifest.json"
)
DEPLOYMENT_FREEZE_MANIFEST_REL = Path(
    "system/data/deployment/classifier/freeze_manifest.json"
)
DEFAULT_STREAMLIT_PORT = 8501
OLLAMA_TAGS_URL = "http://127.0.0.1:11434/api/tags"
OLLAMA_PROBE_TIMEOUT_S = 2.0
RECOMMENDED_OLLAMA_MODEL = "llama3.1:8b-instruct-q2_K"
SHA_CHUNK_BYTES = 1024 * 1024


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects when probing the local Ollama endpoint."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "Redirects are not permitted for loopback preflight probes.",
            headers,
            fp,
        )


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(SHA_CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def check_python() -> dict[str, Any]:
    """Inspect the active Python runtime and virtual environment."""
    major, minor, micro = sys.version_info[:3]
    exe_path = Path(sys.executable)
    in_venv = (
        sys.prefix != getattr(sys, "base_prefix", sys.prefix)
        or ".venv" in exe_path.parts
    )
    ok = (major, minor) >= (3, 10)
    return {
        "ok": ok,
        "version": platform.python_version(),
        "version_info": [major, minor, micro],
        "executable": str(exe_path),
        "in_venv": bool(in_venv),
        "platform": sys.platform,
    }


def check_dependencies(
    packages: tuple[str, ...] = REQUIRED_PACKAGES,
) -> dict[str, Any]:
    """Check core Python package availability without importing heavy modules."""
    results: dict[str, bool] = {}
    missing: list[str] = []
    for pkg in packages:
        try:
            found = importlib.util.find_spec(pkg) is not None
        except (ImportError, ValueError):
            found = False
        results[pkg] = found
        if not found:
            missing.append(pkg)
    return {
        "ok": len(missing) == 0,
        "packages": results,
        "missing": missing,
    }


def resolve_manifest_path(
    repo_root: Path = REPO_ROOT,
    manifest_override: str | Path | None = None,
) -> Path:
    """Locate the configured or default frozen DistilBERT manifest."""
    if manifest_override is not None and str(manifest_override).strip():
        return Path(manifest_override).expanduser()
    env_manifest = os.environ.get("PHISHING_FREEZE_MANIFEST", "").strip()
    if env_manifest:
        return Path(env_manifest).expanduser()
    training_manifest = repo_root / DEFAULT_FREEZE_MANIFEST_REL
    if training_manifest.is_file():
        return training_manifest
    deployment_manifest = repo_root / DEPLOYMENT_FREEZE_MANIFEST_REL
    if deployment_manifest.is_file():
        return deployment_manifest
    return deployment_manifest


def check_manifest(
    *,
    repo_root: Path = REPO_ROOT,
    manifest_override: str | Path | None = None,
    verify_sha: bool = False,
) -> dict[str, Any]:
    """Verify the frozen DistilBERT manifest, linked artefacts, and optional SHA-256 digests."""
    manifest_path = resolve_manifest_path(repo_root, manifest_override)
    result: dict[str, Any] = {
        "ok": False,
        "path": str(manifest_path),
        "exists": manifest_path.is_file(),
        "parsed": False,
        "state": None,
        "schema_version": None,
        "configuration": None,
        "labels_valid": False,
        "model_dir": None,
        "model_dir_exists": False,
        "missing_files": [],
        "unsafe_paths": [],
        "sha_verified": None,
        "sha_checked_count": 0,
        "sha_mismatches": [],
        "error": None,
    }
    if not manifest_path.is_file():
        result["error"] = "Freeze manifest file not found."
        return result

    try:
        manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        result["error"] = f"Failed to parse freeze manifest: {exc}"
        return result

    if not isinstance(manifest_data, dict):
        result["error"] = "Freeze manifest must contain a JSON object."
        return result

    result["parsed"] = True
    result["state"] = manifest_data.get("state")
    result["schema_version"] = manifest_data.get("schema_version")
    result["configuration"] = manifest_data.get("configuration")

    label_map = manifest_data.get("label_map")
    labels_valid = isinstance(label_map, list) and tuple(label_map) == EXPECTED_LABELS
    result["labels_valid"] = labels_valid

    links = manifest_data.get("artifact_links")
    if not isinstance(links, dict) or not links:
        result["error"] = "Freeze manifest is missing artifact_links."
        return result

    manifest_dir = manifest_path.resolve().parent
    missing_files: list[str] = []
    unsafe_paths: list[str] = []
    sha_mismatches: list[str] = []
    sha_checked = 0

    model_entry = links.get("model:model.safetensors")
    if isinstance(model_entry, dict) and isinstance(model_entry.get("path"), str):
        candidate_model_file = (manifest_dir / model_entry["path"]).resolve()
        if candidate_model_file.is_relative_to(manifest_dir):
            model_dir = candidate_model_file.parent
            result["model_dir"] = str(model_dir)
            result["model_dir_exists"] = model_dir.is_dir()

    for key, entry in links.items():
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            missing_files.append(str(key))
            continue
        rel_path = entry["path"]
        target = (manifest_dir / rel_path).resolve()
        if not target.is_relative_to(manifest_dir):
            unsafe_paths.append(str(key))
            continue
        if not target.is_file():
            missing_files.append(rel_path)
            continue
        if verify_sha:
            expected_sha = entry.get("sha256")
            if not isinstance(expected_sha, str) or len(expected_sha) != 64:
                sha_mismatches.append(f"{key} (missing sha256)")
            else:
                actual_sha = _sha256_file(target)
                sha_checked += 1
                if not hmac.compare_digest(
                    actual_sha.lower().encode("ascii"),
                    expected_sha.lower().encode("ascii"),
                ):
                    sha_mismatches.append(rel_path)

    result["missing_files"] = sorted(missing_files)
    result["unsafe_paths"] = sorted(unsafe_paths)
    if verify_sha:
        result["sha_checked_count"] = sha_checked
        result["sha_mismatches"] = sorted(sha_mismatches)
        result["sha_verified"] = (
            len(sha_mismatches) == 0
            and len(missing_files) == 0
            and len(unsafe_paths) == 0
            and sha_checked > 0
        )

    files_ok = (
        labels_valid
        and result["model_dir_exists"]
        and len(missing_files) == 0
        and len(unsafe_paths) == 0
    )
    sha_ok = (result["sha_verified"] is True) if verify_sha else True
    result["ok"] = bool(files_ok and sha_ok)
    if not result["ok"] and result["error"] is None:
        if not labels_valid:
            result["error"] = "Freeze manifest label_map does not match the three research labels."
        elif unsafe_paths:
            result["error"] = "Freeze manifest contains artefact paths outside the manifest directory."
        elif not result["model_dir_exists"]:
            result["error"] = "Freeze manifest is missing a valid model directory or model.safetensors entry."
        elif missing_files:
            result["error"] = f"Missing {len(missing_files)} artefact file(s) referenced by manifest."
        elif verify_sha and not sha_ok:
            result["error"] = f"SHA-256 verification failed for {len(sha_mismatches)} file(s)."
    return result


def _discover_ollama_binary() -> str | None:
    found = shutil.which("ollama")
    if found:
        return found
    candidates: list[Path] = []
    local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app_data:
        candidates.append(Path(local_app_data) / "Programs" / "Ollama" / "ollama.exe")
    if sys.platform == "win32" or os.name == "nt":
        candidates.append(
            Path.home() / "AppData" / "Local" / "Programs" / "Ollama" / "ollama.exe"
        )
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return None


def check_ollama(
    *,
    tags_url: str = OLLAMA_TAGS_URL,
    timeout_s: float = OLLAMA_PROBE_TIMEOUT_S,
) -> dict[str, Any]:
    """Probe local Ollama binary and 127.0.0.1:11434/api/tags (strictly loopback)."""
    binary_path = _discover_ollama_binary()
    models: list[str] = []
    service_reachable = False
    probe_error: str | None = None

    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirectHandler(),
    )
    req = urllib.request.Request(tags_url, method="GET")
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            if getattr(resp, "status", 200) == 200:
                raw = resp.read(1_000_000).decode("utf-8")
                data = json.loads(raw)
                if isinstance(data, dict) and isinstance(data.get("models"), list):
                    service_reachable = True
                    for item in data["models"]:
                        if isinstance(item, dict) and isinstance(item.get("name"), str):
                            models.append(item["name"])
                else:
                    probe_error = "Unexpected response payload from local Ollama API."
            else:
                probe_error = f"Local Ollama API returned HTTP {getattr(resp, 'status', 'unknown')}."
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        probe_error = f"Local Ollama service unreachable on 127.0.0.1:11434 ({exc.__class__.__name__})."

    matched_llama = [
        name for name in models if name.lower().startswith("llama3.1:8b")
    ]
    has_llama = len(matched_llama) > 0
    recommendation = (
        None
        if has_llama
        else f"Install {RECOMMENDED_OLLAMA_MODEL} locally via: ollama pull {RECOMMENDED_OLLAMA_MODEL}"
    )

    return {
        "ok": bool(service_reachable and has_llama),
        "binary_found": binary_path is not None,
        "binary_path": binary_path,
        "service_reachable": service_reachable,
        "endpoint": tags_url,
        "models": sorted(models),
        "has_llama_model": has_llama,
        "matched_llama_models": sorted(matched_llama),
        "recommended_model": RECOMMENDED_OLLAMA_MODEL,
        "recommendation": recommendation,
        "error": probe_error,
    }


def check_loopback_port(port: int, *, host: str = "127.0.0.1") -> dict[str, Any]:
    """Check whether a local 127.0.0.1 TCP port is running or available to bind."""
    listening = False
    try:
        with socket.create_connection((host, port), timeout=0.25):
            listening = True
    except OSError:
        listening = False

    if listening:
        return {
            "host": host,
            "port": port,
            "listening": True,
            "available": False,
            "status": "running",
        }

    available = False
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((host, port))
        available = True
    except OSError:
        available = False
    finally:
        sock.close()

    return {
        "host": host,
        "port": port,
        "listening": False,
        "available": available,
        "status": "available" if available else "unavailable",
    }


def check_extension(
    *,
    repo_root: Path = REPO_ROOT,
    config_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Verify the MV3 extension directory and non-secret Signet config status."""
    ext_dir = repo_root / "system" / "extension" / "chrome-mv3"
    manifest_path = ext_dir / "manifest.json"
    manifest_exists = manifest_path.is_file()
    manifest_version: int | None = None
    extension_name: str | None = None
    manifest_error: str | None = None

    if manifest_exists:
        try:
            parsed = json.loads(manifest_path.read_text(encoding="utf-8"))
            if isinstance(parsed, dict):
                mv = parsed.get("manifest_version")
                manifest_version = mv if isinstance(mv, int) and not isinstance(mv, bool) else None
                name_val = parsed.get("name")
                extension_name = name_val if isinstance(name_val, str) else None
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            manifest_error = f"Could not parse extension manifest.json: {exc}"
    else:
        manifest_error = "Chrome MV3 extension manifest.json not found."

    config_path = workbench_config.get_config_path(config_dir)
    config_exists = config_path.is_file()
    existing_cfg = workbench_config.load_existing_config(config_dir)
    config_valid = existing_cfg is not None
    config_port = (
        int(existing_cfg["port"])
        if existing_cfg is not None
        else workbench_config.DEFAULT_PORT
    )
    pinned_ext_id = (
        existing_cfg.get("allowed_extension_id")
        if existing_cfg is not None
        else None
    )

    return {
        "ok": bool(manifest_exists and manifest_version == 3 and manifest_error is None),
        "extension_dir": str(ext_dir),
        "manifest_path": str(manifest_path),
        "manifest_exists": manifest_exists,
        "manifest_version": manifest_version,
        "extension_name": extension_name,
        "config_path": str(config_path),
        "config_exists": config_exists,
        "config_valid": config_valid,
        "config_port": config_port,
        "token_configured": bool(existing_cfg and existing_cfg.get("token")),
        "pinned_extension_id_set": pinned_ext_id is not None,
        "pinned_extension_id": pinned_ext_id,
        "error": manifest_error,
    }


def check_browsers() -> dict[str, Any]:
    """Discover installed Chromium-family browsers across Windows, Linux, and macOS."""
    candidates: list[tuple[str, str]] = []

    posix_bins = (
        ("Chromium", "chromium-browser"),
        ("Chromium", "chromium"),
        ("Microsoft Edge", "microsoft-edge"),
        ("Microsoft Edge", "microsoft-edge-stable"),
        ("Google Chrome", "google-chrome"),
        ("Google Chrome", "google-chrome-stable"),
    )
    for label, binary in posix_bins:
        located = shutil.which(binary)
        if located:
            candidates.append((label, located))

    win_roots = [
        os.environ.get("PROGRAMFILES", "").strip(),
        os.environ.get("PROGRAMFILES(X86)", "").strip(),
        os.environ.get("LOCALAPPDATA", "").strip(),
    ]
    win_rel_paths = (
        ("Microsoft Edge", Path("Microsoft/Edge/Application/msedge.exe")),
        ("Chromium", Path("Chromium/Application/chrome.exe")),
        ("Google Chrome", Path("Google/Chrome/Application/chrome.exe")),
    )
    for root_str in win_roots:
        if not root_str:
            continue
        root_path = Path(root_str)
        for label, rel in win_rel_paths:
            full = root_path / rel
            if full.is_file():
                candidates.append((label, str(full)))

    if sys.platform == "darwin":
        mac_paths = (
            ("Microsoft Edge", Path("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge")),
            ("Chromium", Path("/Applications/Chromium.app/Contents/MacOS/Chromium")),
            ("Google Chrome", Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")),
        )
        for label, full in mac_paths:
            if full.is_file():
                candidates.append((label, str(full)))

    seen: set[str] = set()
    found: list[dict[str, str]] = []
    for label, raw_path in candidates:
        try:
            key = str(Path(raw_path).resolve())
        except OSError:
            key = raw_path
        if key in seen:
            continue
        seen.add(key)
        found.append({"name": label, "path": raw_path})

    return {
        "ok": len(found) > 0,
        "count": len(found),
        "found": found,
    }


def run_preflight(
    *,
    repo_root: Path = REPO_ROOT,
    config_dir: str | Path | None = None,
    manifest_override: str | Path | None = None,
    verify_manifest_sha: bool = False,
    streamlit_port: int = DEFAULT_STREAMLIT_PORT,
) -> dict[str, Any]:
    """Run all Signet local preflight checks and return a structured report."""
    python_info = check_python()
    deps_info = check_dependencies()
    manifest_info = check_manifest(
        repo_root=repo_root,
        manifest_override=manifest_override,
        verify_sha=verify_manifest_sha,
    )
    ollama_info = check_ollama()
    ext_info = check_extension(repo_root=repo_root, config_dir=config_dir)
    bridge_port_info = check_loopback_port(int(ext_info["config_port"]))
    streamlit_port_info = check_loopback_port(int(streamlit_port))
    browsers_info = check_browsers()

    overall_ready = bool(
        python_info["ok"]
        and deps_info["ok"]
        and manifest_info["ok"]
        and ext_info["ok"]
    )
    commentary_ready = bool(ollama_info["ok"])

    return {
        "brand": "Signet",
        "checked_at_utc": _utc_now_iso(),
        "repo_root": str(repo_root),
        "overall_ready": overall_ready,
        "commentary_ready": commentary_ready,
        "checks": {
            "python": python_info,
            "dependencies": deps_info,
            "manifest": manifest_info,
            "ollama": ollama_info,
            "bridge_port": bridge_port_info,
            "streamlit_port": streamlit_port_info,
            "extension": ext_info,
            "browsers": browsers_info,
        },
    }


def format_human_report(report: dict[str, Any]) -> str:
    """Format a concise British-English terminal summary with zero secrets."""
    checks = report["checks"]
    py = checks["python"]
    deps = checks["dependencies"]
    man = checks["manifest"]
    ol = checks["ollama"]
    bp = checks["bridge_port"]
    sp = checks["streamlit_port"]
    ext = checks["extension"]
    br = checks["browsers"]

    lines = [
        "Signet Local Preflight Diagnostics",
        "----------------------------------",
        f"Overall Stage 1 ready : {'YES' if report['overall_ready'] else 'NO'}",
        f"Stage 2 commentary    : {'READY' if report['commentary_ready'] else 'OPTIONAL / NOT READY'}",
        f"Python                : {py['version']} (venv: {'yes' if py['in_venv'] else 'no'})",
        f"Dependencies          : {'all present' if deps['ok'] else 'missing: ' + ', '.join(deps['missing'])}",
        f"Freeze manifest       : {'ok' if man['ok'] else (man['error'] or 'not ready')}",
        f"Ollama (127.0.0.1)    : {'reachable' if ol['service_reachable'] else 'unreachable'} "
        f"(llama3.1:8b*: {'yes' if ol['has_llama_model'] else 'no'})",
        f"Bridge port ({bp['port']})   : {bp['status']}",
        f"Streamlit port ({sp['port']}) : {sp['status']}",
        f"Extension bundle      : {'ok' if ext['ok'] else (ext['error'] or 'missing')} "
        f"(token configured: {'yes' if ext['token_configured'] else 'no'})",
        f"Local browsers        : {br['count']} discovered",
    ]
    if ol.get("recommendation"):
        lines.append(f"Ollama guidance       : {ol['recommendation']}")
    return "\n".join(lines)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run local-only preflight diagnostics for the Signet workbench."
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit the diagnostic report as formatted JSON.",
    )
    parser.add_argument(
        "--verify-manifest-sha",
        action="store_true",
        help="Verify SHA-256 digests of all artefacts listed in the freeze manifest.",
    )
    parser.add_argument(
        "--config-dir",
        default=None,
        help="Optional Signet configuration directory override.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    report = run_preflight(
        config_dir=args.config_dir,
        verify_manifest_sha=bool(args.verify_manifest_sha),
    )
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=True, allow_nan=False))
    else:
        print(format_human_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
