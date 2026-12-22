# -*- coding: utf-8 -*-
"""User-private persistent pairing configuration for Signet.

Stores the local bridge port, 256-bit authentication token, and optional
pinned Chrome extension ID outside the Git repository under a user-private
directory with 0o700 directory and 0o600 file permissions on POSIX systems.
Pure Python 3.10+ stdlib with zero external dependencies.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import secrets
import sys
from typing import Any

PAIRING_PREFIX = "SIGNET1"
LEGACY_PAIRING_PREFIX = "FYP1"
SUPPORTED_PAIRING_PREFIXES = frozenset({PAIRING_PREFIX, LEGACY_PAIRING_PREFIX})

CONFIG_VERSION = 1
DEFAULT_PORT = 8511
MIN_UNPRIVILEGED_PORT = 1024
MAX_PORT = 65535
MIN_TOKEN_LENGTH = 32

_EXTENSION_ID_RE = re.compile(r"\A[a-p]{32}\Z")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Unsupported JSON constant in Signet config: {token}")


def validate_port(port: int) -> int:
    """Validate a loopback TCP port in the unprivileged range 1024..65535."""
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError("Bridge port must be an integer.")
    if not MIN_UNPRIVILEGED_PORT <= port <= MAX_PORT:
        raise ValueError(
            f"Bridge port must be between {MIN_UNPRIVILEGED_PORT} and {MAX_PORT}."
        )
    return port


def validate_token(token: str) -> str:
    """Validate a bridge secret token (>= 32 printable ASCII characters without spaces)."""
    if not isinstance(token, str):
        raise ValueError("Bridge token must be a string.")
    if len(token) < MIN_TOKEN_LENGTH:
        raise ValueError(
            f"Bridge token must be at least {MIN_TOKEN_LENGTH} characters."
        )
    if token.strip() != token or any(ord(ch) < 33 or ord(ch) > 126 for ch in token):
        raise ValueError(
            "Bridge token must contain printable ASCII characters without spaces."
        )
    return token


def validate_extension_id(extension_id: str | None) -> str | None:
    """Validate an optional Chrome extension ID (32 lowercase letters in a..p)."""
    if extension_id is None:
        return None
    if not isinstance(extension_id, str) or not _EXTENSION_ID_RE.match(extension_id):
        raise ValueError(
            "Chrome extension ID must match exactly 32 lowercase letters in [a-p]."
        )
    return extension_id


def get_config_dir(override: str | Path | None = None) -> Path:
    """Resolve the user-private Signet configuration directory."""
    if override is not None and str(override).strip():
        return Path(override).expanduser()

    env_dir = os.environ.get("SIGNET_CONFIG_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser()

    if sys.platform == "win32" or os.name == "nt":
        base = os.environ.get("LOCALAPPDATA", "").strip()
        if base:
            return Path(base) / "Signet"
        return Path.home() / "AppData" / "Local" / "Signet"

    xdg_home = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if xdg_home:
        return Path(xdg_home).expanduser() / "signet"
    return Path.home() / ".config" / "signet"


def get_config_path(config_dir: str | Path | None = None) -> Path:
    """Return the path to the persistent Signet config.json file."""
    return get_config_dir(config_dir) / "config.json"


def _validate_config_payload(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("Signet config must be a JSON object.")

    version = raw.get("version")
    if isinstance(version, bool) or version != CONFIG_VERSION:
        raise ValueError(
            f"Unsupported Signet config version: {version!r} (expected {CONFIG_VERSION})."
        )

    port = validate_port(raw.get("port"))
    token = validate_token(raw.get("token"))
    allowed_ext_id = validate_extension_id(raw.get("allowed_extension_id"))

    created_at = raw.get("created_at_utc")
    rotated_at = raw.get("rotated_at_utc")
    if not isinstance(created_at, str) or not created_at.strip():
        raise ValueError("Signet config 'created_at_utc' must be a non-empty string.")
    if not isinstance(rotated_at, str) or not rotated_at.strip():
        raise ValueError("Signet config 'rotated_at_utc' must be a non-empty string.")

    return {
        "version": CONFIG_VERSION,
        "port": port,
        "token": token,
        "allowed_extension_id": allowed_ext_id,
        "created_at_utc": created_at,
        "rotated_at_utc": rotated_at,
    }


def _read_config_strict(path: Path) -> dict[str, Any]:
    if path.is_dir():
        raise ValueError(f"Signet config path is a directory, not a file: {path}")
    try:
        raw_text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"Could not read Signet config at {path}: {exc}") from exc

    try:
        parsed = json.loads(raw_text, parse_constant=_reject_json_constant)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"Corrupted JSON in Signet config at {path}: {exc}") from exc

    return _validate_config_payload(parsed)


def _write_config_atomic(config_path: Path, payload: dict[str, Any]) -> dict[str, Any]:
    validated = _validate_config_payload(payload)
    target_dir = config_path.parent
    target_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(target_dir, 0o700)
        except OSError:
            pass

    serialised = (
        json.dumps(validated, indent=2, ensure_ascii=True, allow_nan=False) + "\n"
    ).encode("utf-8")

    tmp_name = f".config.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    tmp_path = target_dir / tmp_name
    fd = -1
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(tmp_path), flags, 0o600)
        view = memoryview(serialised)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.close(fd)
        fd = -1

        if os.name == "posix":
            os.chmod(tmp_path, 0o600)
        os.replace(str(tmp_path), str(config_path))
        if os.name == "posix":
            os.chmod(config_path, 0o600)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise

    return validated


def load_existing_config(
    config_dir: str | Path | None = None,
) -> dict[str, Any] | None:
    """Read and validate an existing Signet config without creating or writing files."""
    path = get_config_path(config_dir)
    if not path.is_file():
        return None
    try:
        return _read_config_strict(path)
    except (OSError, ValueError):
        return None


def load_or_create_config(
    config_dir: str | Path | None = None,
    *,
    default_port: int = DEFAULT_PORT,
) -> dict[str, Any]:
    """Load the persistent Signet config or create it atomically if missing.

    Corrupted or invalid existing JSON files raise ValueError rather than being
    silently overwritten.
    """
    validated_default_port = validate_port(default_port)
    path = get_config_path(config_dir)
    if path.exists() or path.is_symlink():
        return _read_config_strict(path)

    now = _utc_now_iso()
    fresh = {
        "version": CONFIG_VERSION,
        "port": validated_default_port,
        "token": secrets.token_urlsafe(32),
        "allowed_extension_id": None,
        "created_at_utc": now,
        "rotated_at_utc": now,
    }
    return _write_config_atomic(path, fresh)


def encode_pairing_code(port: int, token: str) -> str:
    """Encode a Signet pairing code in SIGNET1:<port>:<token> format."""
    validated_port = validate_port(port)
    validated_token = validate_token(token)
    return f"{PAIRING_PREFIX}:{validated_port}:{validated_token}"


def parse_pairing_code(raw: str) -> tuple[int, str]:
    """Parse and validate a SIGNET1:<port>:<token> or legacy FYP1:<port>:<token> code."""
    if not isinstance(raw, str):
        raise ValueError("Pairing code must be a string.")
    cleaned = raw.strip()
    parts = cleaned.split(":", 2)
    if len(parts) != 3:
        raise ValueError(
            "Pairing code must follow the format SIGNET1:<port>:<token>."
        )
    prefix, port_text, token = parts
    if prefix not in SUPPORTED_PAIRING_PREFIXES:
        raise ValueError(
            f"Unsupported pairing code prefix: {prefix!r} (expected SIGNET1 or FYP1)."
        )
    if not port_text or not (port_text.isascii() and port_text.isdigit()):
        raise ValueError("Pairing code port must be a valid integer.")
    port = validate_port(int(port_text))
    validated_token = validate_token(token)
    return port, validated_token


def rotate_token(config_dir: str | Path | None = None) -> dict[str, Any]:
    """Generate a fresh 256-bit token, update rotated_at_utc, and save atomically."""
    cfg = load_or_create_config(config_dir)
    cfg["token"] = secrets.token_urlsafe(32)
    cfg["rotated_at_utc"] = _utc_now_iso()
    return _write_config_atomic(get_config_path(config_dir), cfg)


def set_allowed_extension_id(
    extension_id: str | None,
    config_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Pin or clear the authorised Chrome extension ID and save atomically."""
    validated_id = validate_extension_id(extension_id)
    cfg = load_or_create_config(config_dir)
    cfg["allowed_extension_id"] = validated_id
    return _write_config_atomic(get_config_path(config_dir), cfg)


def set_port(port: int, config_dir: str | Path | None = None) -> dict[str, Any]:
    """Update the configured loopback bridge port and save atomically."""
    validated_port = validate_port(port)
    cfg = load_or_create_config(config_dir)
    cfg["port"] = validated_port
    return _write_config_atomic(get_config_path(config_dir), cfg)


def format_public_config(
    cfg: dict[str, Any],
    *,
    config_path: Path,
    include_secret: bool = False,
) -> dict[str, Any]:
    """Build a JSON-serialisable config summary, omitting secrets by default."""
    output: dict[str, Any] = {
        "version": cfg["version"],
        "config_path": str(config_path),
        "port": cfg["port"],
        "allowed_extension_id": cfg["allowed_extension_id"],
        "token_configured": bool(cfg.get("token")),
        "created_at_utc": cfg["created_at_utc"],
        "rotated_at_utc": cfg["rotated_at_utc"],
    }
    if include_secret:
        output["token"] = cfg["token"]
        output["pairing_code"] = encode_pairing_code(cfg["port"], cfg["token"])
    return output


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Manage user-private Signet pairing configuration. Secrets are omitted "
            "from stdout unless --include-secret is explicitly supplied."
        )
    )
    parser.add_argument(
        "--config-dir",
        default=None,
        help="Optional override for the Signet configuration directory.",
    )
    parser.add_argument(
        "--ensure",
        action="store_true",
        help="Ensure the configuration file exists (default action when no mutation flag is passed).",
    )
    parser.add_argument(
        "--rotate-token",
        action="store_true",
        help="Rotate the 256-bit bridge authentication token.",
    )
    parser.add_argument(
        "--pin-extension-id",
        default=None,
        help="Pin a 32-character Chrome extension ID ([a-p]{32}).",
    )
    parser.add_argument(
        "--clear-extension-id",
        action="store_true",
        help="Remove any pinned Chrome extension ID.",
    )
    parser.add_argument(
        "--set-port",
        type=int,
        default=None,
        help=f"Set the loopback bridge port ({MIN_UNPRIVILEGED_PORT}..{MAX_PORT}).",
    )
    parser.add_argument(
        "--include-secret",
        action="store_true",
        help="Include token and pairing_code in JSON output (intended for desktop IPC only).",
    )
    args = parser.parse_args(argv)
    if args.pin_extension_id is not None and args.clear_extension_id:
        parser.error("Cannot combine --pin-extension-id with --clear-extension-id.")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        mutated = False
        cfg: dict[str, Any] | None = None
        if args.set_port is not None:
            cfg = set_port(args.set_port, config_dir=args.config_dir)
            mutated = True
        if args.pin_extension_id is not None:
            cfg = set_allowed_extension_id(
                args.pin_extension_id,
                config_dir=args.config_dir,
            )
            mutated = True
        elif args.clear_extension_id:
            cfg = set_allowed_extension_id(None, config_dir=args.config_dir)
            mutated = True
        if args.rotate_token:
            cfg = rotate_token(config_dir=args.config_dir)
            mutated = True
        if not mutated or cfg is None:
            cfg = load_or_create_config(config_dir=args.config_dir)

        summary = format_public_config(
            cfg,
            config_path=get_config_path(args.config_dir),
            include_secret=bool(args.include_secret),
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(summary, indent=2, ensure_ascii=True, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
