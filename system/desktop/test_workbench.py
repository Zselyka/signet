# -*- coding: utf-8 -*-
"""Automated verification suite for Signet brand assets, config, bridge, and preflight."""
from __future__ import annotations

import base64
import contextlib
from dataclasses import dataclass
from email.message import EmailMessage
import hashlib
import http.client
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock
import xml.etree.ElementTree as ET

DESKTOP_DIR = Path(__file__).resolve().parent
ASSETS_DIR = DESKTOP_DIR / "assets"
REPO_ROOT = DESKTOP_DIR.parents[1]
EXT_DIR = REPO_ROOT / "system" / "extension"
SRC_DIR = REPO_ROOT / "system" / "src"

for _path in (str(DESKTOP_DIR), str(EXT_DIR), str(SRC_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import bridge  # noqa: E402
from email_input import from_eml_bytes, from_pasted_text  # noqa: E402
import preflight  # noqa: E402
import workbench_config  # noqa: E402

VALID_EXT_ID = "a" * 32
OTHER_EXT_ID = "b" * 32
VALID_EXT_ORIGIN = f"chrome-extension://{VALID_EXT_ID}"
OTHER_EXT_ORIGIN = f"chrome-extension://{OTHER_EXT_ID}"
VALID_TOKEN = "SignetTestToken_" + ("X" * 32)
FORBIDDEN_VIOLET_HEXES = (
    "#7c3aed",
    "#8b5cf6",
    "#a855f7",
    "#9333ea",
    "#6d28d9",
    "#c084fc",
    "#a78bfa",
)


@dataclass
class FakeClassification:
    probabilities: dict[str, float]
    verdict: str
    confidence: float
    overall_phishing_probability: float
    phishing_subclass_margin: float
    trained: bool = True
    temperature: float = 1.20
    legitimate_threshold: float = 0.80
    phishing_threshold: float = 0.50
    subclass_margin_threshold: float = 0.00
    decision_reason: str = "phishing_threshold_and_subclass_margin_met"
    latency_ms: float = 12.5

    def display_verdict(self) -> str:
        return self.verdict


@dataclass
class FakeCommentary:
    text: str
    refused: bool
    model: str
    latency_s: float
    tokens_per_s: float | None
    error: str | None = None

    @property
    def ok(self) -> bool:
        return bool(self.text) and not self.refused and self.error is None


@dataclass
class FakeAnalysisResult:
    evidence: object
    classification: FakeClassification
    commentary: FakeCommentary | None = None


class FakeClassifierMeta:
    trained = True
    temperature = 1.20
    legitimate_threshold = 0.80
    phishing_threshold = 0.50
    subclass_margin_threshold = 0.00


class FakeWorkbenchPipeline:
    """Deterministic fake pipeline using real email_input parsers without model weights."""

    def __init__(self) -> None:
        self.classifier = FakeClassifierMeta()
        self.commentary_model = "llama3.1:8b-instruct-q2_K"
        self.last_evidence = None

    @staticmethod
    def _default_classification() -> FakeClassification:
        return FakeClassification(
            probabilities={
                bridge.LEGITIMATE_LABEL: 0.05,
                bridge.LOWER_RESEMBLANCE_LABEL: 0.17,
                bridge.HIGHER_RESEMBLANCE_LABEL: 0.78,
            },
            verdict=bridge.HIGHER_RESEMBLANCE_LABEL,
            confidence=0.95,
            overall_phishing_probability=0.95,
            phishing_subclass_margin=0.6421,
        )

    def analyse_text(self, text: str, with_commentary: bool = False) -> FakeAnalysisResult:
        assert with_commentary is False
        evidence = from_pasted_text(text)
        self.last_evidence = evidence
        return FakeAnalysisResult(
            evidence=evidence,
            classification=self._default_classification(),
            commentary=None,
        )

    def analyse_eml(self, raw: bytes, with_commentary: bool = False) -> FakeAnalysisResult:
        assert with_commentary is False
        evidence = from_eml_bytes(raw)
        self.last_evidence = evidence
        return FakeAnalysisResult(
            evidence=evidence,
            classification=self._default_classification(),
            commentary=None,
        )

    def explain(self, result: FakeAnalysisResult) -> FakeCommentary:
        lines = result.evidence.summary_lines()
        return FakeCommentary(
            text=(
                "The reply address differs from the sender address. "
                "Check payment details through a trusted contact before making any payment. "
                f"Evidence items inspected: {len(lines)}."
            ),
            refused=False,
            model=self.commentary_model,
            latency_s=0.85,
            tokens_per_s=21.4,
            error=None,
        )


class _RunningBridge:
    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.server: bridge.BridgeServer | None = None
        self.thread: threading.Thread | None = None

    def __enter__(self) -> bridge.BridgeServer:
        self.server = bridge.BridgeServer(host="127.0.0.1", port=0, **self.kwargs)
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self.thread.start()
        return self.server

    def __exit__(self, exc_type, exc, tb) -> None:
        assert self.server is not None and self.thread is not None
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3.0)


def _request(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        hdrs = dict(headers or {})
        if not any(k.lower() == "host" for k in hdrs):
            conn.putheader("Host", f"127.0.0.1:{port}")
        for key, value in hdrs.items():
            conn.putheader(key, value)
        conn.endheaders()
        if body is not None:
            conn.send(body)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw
    finally:
        conn.close()


def _build_sample_multipart_eml() -> bytes:
    msg = EmailMessage()
    msg["From"] = "Finance Desk <finance@example.com>"
    msg["To"] = "recipient@example.org"
    msg["Reply-To"] = "urgent-remittance@external-verify.test"
    msg["Subject"] = "Urgent invoice overdue today"
    msg["Authentication-Results"] = "mx.example.org; spf=fail smtp.mailfrom=spoof.test; dkim=none"
    msg["Received"] = "from relay1.example.test by mx.example.org with ESMTPS; Thu, 26 Nov 2026 05:00:00 +0000"
    msg["Received"] = "from client.example.test by relay1.example.test with ESMTP; Thu, 26 Nov 2026 04:59:58 +0000"
    msg.set_content(
        "Please settle the attached invoice immediately using our updated banking details."
    )
    msg.add_alternative(
        "<html><body><p>Please settle the attached invoice immediately using our updated banking details.</p></body></html>",
        subtype="html",
    )
    msg.add_attachment(
        b"%PDF-1.4\n%stub\n",
        maintype="application",
        subtype="pdf",
        filename="invoice.pdf",
    )
    return msg.as_bytes()


class BrandAssetsTests(unittest.TestCase):
    def test_svg_assets_valid_hermes_palette_and_offline(self) -> None:
        mark_path = ASSETS_DIR / "signet-mark.svg"
        lockup_path = ASSETS_DIR / "signet-lockup.svg"
        for svg_path in (mark_path, lockup_path):
            self.assertTrue(svg_path.is_file(), f"Missing SVG asset: {svg_path}")
            text = svg_path.read_text(encoding="utf-8")
            root = ET.fromstring(text)
            self.assertTrue(root.tag.endswith("svg"))
            self.assertIn("#F37021", text)
            self.assertNotIn("https://", text)
            self.assertNotIn("@import", text)
            for violet in FORBIDDEN_VIOLET_HEXES:
                self.assertNotIn(violet, text.lower())

        mark_root = ET.fromstring(mark_path.read_text(encoding="utf-8"))
        self.assertEqual(mark_root.attrib.get("viewBox"), "0 0 128 128")
        self.assertIn("Signet", lockup_path.read_text(encoding="utf-8"))

    def test_png_and_tray_assets_valid_and_exact_dimensions(self) -> None:
        expected_pngs: list[tuple[Path, int]] = [
            (ASSETS_DIR / f"signet-{sz}.png", sz)
            for sz in (16, 32, 48, 128, 256, 512)
        ]
        expected_pngs.append((ASSETS_DIR / "tray-icon.png", 32))
        ext_icons = EXT_DIR / "chrome-mv3" / "icons"
        for sz in (16, 48, 128):
            expected_pngs.append((ext_icons / f"icon{sz}.png", sz))

        for path, size in expected_pngs:
            with self.subTest(path=str(path), size=size):
                self.assertTrue(path.is_file(), f"Missing PNG asset: {path}")
                raw = path.read_bytes()
                self.assertTrue(raw.startswith(b"\x89PNG\r\n\x1a\n"))
                self.assertEqual(raw[12:16], b"IHDR")
                width, height = struct.unpack(">II", raw[16:24])
                self.assertEqual((width, height), (size, size))

    def test_ico_multi_resolution_contains_16_32_48_256(self) -> None:
        ico_path = ASSETS_DIR / "signet.ico"
        self.assertTrue(ico_path.is_file())
        raw = ico_path.read_bytes()
        reserved, ico_type, count = struct.unpack("<HHH", raw[:6])
        self.assertEqual(reserved, 0)
        self.assertEqual(ico_type, 1)
        self.assertEqual(count, 4)

        found_sizes = set()
        for idx in range(count):
            offset = 6 + (idx * 16)
            w, h = struct.unpack("<BB", raw[offset : offset + 2])
            found_sizes.add((256 if w == 0 else w, 256 if h == 0 else h))
        self.assertEqual(found_sizes, {(16, 16), (32, 32), (48, 48), (256, 256)})


class WorkbenchConfigTests(unittest.TestCase):
    def test_read_only_load_existing_and_atomic_create_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = Path(tmp) / "signet-isolated"
            self.assertIsNone(workbench_config.load_existing_config(cfg_dir))
            self.assertFalse(cfg_dir.exists())

            created = workbench_config.load_or_create_config(cfg_dir)
            cfg_path = workbench_config.get_config_path(cfg_dir)
            self.assertTrue(cfg_path.is_file())
            self.assertEqual(created["version"], 1)
            self.assertEqual(created["port"], 8511)
            self.assertGreaterEqual(len(created["token"]), 32)
            self.assertIsNone(created["allowed_extension_id"])
            self.assertTrue(created["created_at_utc"].endswith("Z"))
            self.assertEqual(created["created_at_utc"], created["rotated_at_utc"])

            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(cfg_dir.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(cfg_path.stat().st_mode), 0o600)

            reloaded = workbench_config.load_or_create_config(cfg_dir)
            self.assertEqual(reloaded, created)
            self.assertEqual(workbench_config.load_existing_config(cfg_dir), created)

    def test_env_signet_config_dir_and_corrupted_json_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_dir = Path(tmp) / "env-signet"
            prev = os.environ.get("SIGNET_CONFIG_DIR")
            os.environ["SIGNET_CONFIG_DIR"] = str(env_dir)
            try:
                self.assertEqual(workbench_config.get_config_dir(), env_dir)
                cfg = workbench_config.load_or_create_config()
                self.assertTrue((env_dir / "config.json").is_file())
                self.assertEqual(cfg["port"], 8511)

                bad_content = "{not valid json"
                (env_dir / "config.json").write_text(bad_content, encoding="utf-8")
                self.assertIsNone(workbench_config.load_existing_config())
                with self.assertRaises(ValueError):
                    workbench_config.load_or_create_config()
                self.assertEqual(
                    (env_dir / "config.json").read_text(encoding="utf-8"),
                    bad_content,
                )
            finally:
                if prev is None:
                    os.environ.pop("SIGNET_CONFIG_DIR", None)
                else:
                    os.environ["SIGNET_CONFIG_DIR"] = prev

    def test_pairing_code_encode_parse_and_rejection(self) -> None:
        code = workbench_config.encode_pairing_code(8511, VALID_TOKEN)
        self.assertEqual(code, f"SIGNET1:8511:{VALID_TOKEN}")
        self.assertEqual(workbench_config.parse_pairing_code(code), (8511, VALID_TOKEN))
        self.assertEqual(
            workbench_config.parse_pairing_code(f"  FYP1:8520:{VALID_TOKEN}\n"),
            (8520, VALID_TOKEN),
        )

        bad_codes = [
            "",
            f"SIGNET2:8511:{VALID_TOKEN}",
            f"SIGNET1:80:{VALID_TOKEN}",
            f"SIGNET1:0:{VALID_TOKEN}",
            f"SIGNET1:65536:{VALID_TOKEN}",
            f"SIGNET1:abc:{VALID_TOKEN}",
            f"SIGNET1:+8511:{VALID_TOKEN}",
            "SIGNET1:8511:short-token",
            f"SIGNET1:8511:{'a' * 16} {'b' * 16}",
            "SIGNET1:8511",
        ]
        for bad in bad_codes:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    workbench_config.parse_pairing_code(bad)

    def test_rotate_pin_and_port_mutations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = Path(tmp) / "cfg"
            initial = workbench_config.load_or_create_config(cfg_dir)

            rotated = workbench_config.rotate_token(cfg_dir)
            self.assertNotEqual(rotated["token"], initial["token"])
            self.assertGreaterEqual(len(rotated["token"]), 32)
            self.assertEqual(rotated["created_at_utc"], initial["created_at_utc"])

            pinned = workbench_config.set_allowed_extension_id(VALID_EXT_ID, cfg_dir)
            self.assertEqual(pinned["allowed_extension_id"], VALID_EXT_ID)

            cleared = workbench_config.set_allowed_extension_id(None, cfg_dir)
            self.assertIsNone(cleared["allowed_extension_id"])

            with self.assertRaises(ValueError):
                workbench_config.set_allowed_extension_id("invalid-ext-id", cfg_dir)

            updated_port = workbench_config.set_port(8525, cfg_dir)
            self.assertEqual(updated_port["port"], 8525)

            with self.assertRaises(ValueError):
                workbench_config.set_port(80, cfg_dir)

            if os.name == "posix":
                cfg_path = workbench_config.get_config_path(cfg_dir)
                self.assertEqual(stat.S_IMODE(cfg_path.stat().st_mode), 0o600)

    def test_cli_include_secret_gating_and_mutations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = Path(tmp) / "cli-cfg"
            script = str(EXT_DIR / "workbench_config.py")

            proc_default = subprocess.run(
                [sys.executable, script, "--config-dir", str(cfg_dir)],
                capture_output=True,
                text=True,
                check=True,
            )
            data_default = json.loads(proc_default.stdout)
            self.assertTrue(data_default["token_configured"])
            self.assertNotIn("token", data_default)
            self.assertNotIn("pairing_code", data_default)

            stored = workbench_config.load_existing_config(cfg_dir)
            assert stored is not None
            self.assertNotIn(stored["token"], proc_default.stdout)

            proc_secret = subprocess.run(
                [sys.executable, script, "--config-dir", str(cfg_dir), "--include-secret"],
                capture_output=True,
                text=True,
                check=True,
            )
            data_secret = json.loads(proc_secret.stdout)
            self.assertEqual(data_secret["token"], stored["token"])
            self.assertEqual(
                data_secret["pairing_code"],
                f"SIGNET1:{stored['port']}:{stored['token']}",
            )

            proc_mut = subprocess.run(
                [
                    sys.executable,
                    script,
                    "--config-dir",
                    str(cfg_dir),
                    "--set-port",
                    "8529",
                    "--pin-extension-id",
                    VALID_EXT_ID,
                    "--rotate-token",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            data_mut = json.loads(proc_mut.stdout)
            self.assertEqual(data_mut["port"], 8529)
            self.assertEqual(data_mut["allowed_extension_id"], VALID_EXT_ID)
            self.assertNotIn("token", data_mut)
            self.assertNotIn("pairing_code", data_mut)

            rotated_stored = workbench_config.load_existing_config(cfg_dir)
            assert rotated_stored is not None
            self.assertNotEqual(rotated_stored["token"], stored["token"])
            self.assertNotIn(rotated_stored["token"], proc_mut.stdout)

            proc_clear = subprocess.run(
                [
                    sys.executable,
                    script,
                    "--config-dir",
                    str(cfg_dir),
                    "--clear-extension-id",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            data_clear = json.loads(proc_clear.stdout)
            self.assertIsNone(data_clear["allowed_extension_id"])
            self.assertNotIn("token", data_clear)


class BridgeWorkbenchUpgradeTests(unittest.TestCase):
    def test_desktop_origin_fail_closed_and_opt_in_allowlist(self) -> None:
        # 1. Default allow_desktop_origin=False rejects signet-desktop://app on GET/POST/OPTIONS
        with _RunningBridge(token=VALID_TOKEN, pipeline=FakeWorkbenchPipeline()) as srv:
            port = srv.server_port
            for method, path, body in (
                ("GET", "/api/v1/health", None),
                ("POST", "/api/v1/health", b"{}"),
                ("OPTIONS", "/api/v1/classify-eml", None),
            ):
                hdrs = {
                    "Origin": bridge.DESKTOP_ORIGIN,
                    "X-FYP-Token": VALID_TOKEN,
                }
                if body is not None:
                    hdrs["Content-Type"] = "application/json"
                    hdrs["Content-Length"] = str(len(body))
                status, resp_hdrs, _ = _request(port, method, path, headers=hdrs, body=body)
                self.assertEqual(status, 403)
                self.assertNotIn("access-control-allow-origin", resp_hdrs)

        # 2. allow_desktop_origin=True accepts signet-desktop://app but STILL rejects web origins
        with _RunningBridge(
            token=VALID_TOKEN,
            allow_desktop_origin=True,
            pipeline=FakeWorkbenchPipeline(),
        ) as srv:
            port = srv.server_port
            s_opt, h_opt, _ = _request(
                port,
                "OPTIONS",
                "/api/v1/classify-eml",
                headers={"Origin": bridge.DESKTOP_ORIGIN},
            )
            self.assertEqual(s_opt, 204)
            self.assertEqual(h_opt.get("access-control-allow-origin"), bridge.DESKTOP_ORIGIN)

            s_ok, h_ok, raw_ok = _request(
                port,
                "GET",
                "/api/v1/health",
                headers={
                    "Origin": bridge.DESKTOP_ORIGIN,
                    "X-FYP-Token": VALID_TOKEN,
                },
            )
            self.assertEqual(s_ok, 200)
            self.assertEqual(h_ok.get("access-control-allow-origin"), bridge.DESKTOP_ORIGIN)
            health = json.loads(raw_ok.decode("utf-8"))
            self.assertEqual(health["brand"], "Signet")
            self.assertTrue(health["allow_desktop_origin"])

            # Bad token with desktop origin still returns 401
            s_401, _, _ = _request(
                port,
                "GET",
                "/api/v1/health",
                headers={
                    "Origin": bridge.DESKTOP_ORIGIN,
                    "X-FYP-Token": "WrongToken_" + ("Z" * 30),
                },
            )
            self.assertEqual(s_401, 401)

            # Web and spoofed origins remain strictly rejected with 403
            for bad_origin in (
                "https://evil.example",
                "http://127.0.0.1:8501",
                "file://",
                "null",
                "signet-desktop://evil",
                "signet-desktop://app/subpath",
                None,
            ):
                with self.subTest(bad_origin=bad_origin):
                    hdrs = {"X-FYP-Token": VALID_TOKEN}
                    if bad_origin is not None:
                        hdrs["Origin"] = bad_origin
                    status, resp_hdrs, _ = _request(port, "GET", "/api/v1/health", headers=hdrs)
                    self.assertEqual(status, 403)
                    self.assertNotIn("access-control-allow-origin", resp_hdrs)

    def test_last_seen_extension_id_tracked_only_after_valid_token(self) -> None:
        with _RunningBridge(
            token=VALID_TOKEN,
            allow_desktop_origin=True,
            pipeline=FakeWorkbenchPipeline(),
        ) as srv:
            port = srv.server_port
            desktop_hdrs = {
                "Origin": bridge.DESKTOP_ORIGIN,
                "X-FYP-Token": VALID_TOKEN,
            }

            # Initially None
            _, _, r0 = _request(port, "GET", "/api/v1/health", headers=desktop_hdrs)
            self.assertIsNone(json.loads(r0.decode("utf-8"))["last_seen_extension_id"])

            # OPTIONS preflight from extension must NOT record last_seen_extension_id
            s_opt, _, _ = _request(
                port,
                "OPTIONS",
                "/api/v1/health",
                headers={"Origin": VALID_EXT_ORIGIN},
            )
            self.assertEqual(s_opt, 204)
            self.assertIsNone(srv.last_seen_extension_id)

            # Unauthenticated 401 from extension must NOT record last_seen_extension_id
            s_bad, _, _ = _request(
                port,
                "GET",
                "/api/v1/health",
                headers={
                    "Origin": VALID_EXT_ORIGIN,
                    "X-FYP-Token": "BadToken_" + ("0" * 32),
                },
            )
            self.assertEqual(s_bad, 401)
            self.assertIsNone(srv.last_seen_extension_id)

            # Authenticated extension request records last_seen_extension_id
            s_auth, _, r_auth = _request(
                port,
                "GET",
                "/api/v1/health",
                headers={
                    "Origin": VALID_EXT_ORIGIN,
                    "X-FYP-Token": VALID_TOKEN,
                },
            )
            self.assertEqual(s_auth, 200)
            self.assertEqual(
                json.loads(r_auth.decode("utf-8"))["last_seen_extension_id"],
                VALID_EXT_ID,
            )

            # Desktop request does not erase last_seen_extension_id
            _, _, r_after = _request(port, "GET", "/api/v1/health", headers=desktop_hdrs)
            health_after = json.loads(r_after.decode("utf-8"))
            self.assertEqual(health_after["last_seen_extension_id"], VALID_EXT_ID)
            self.assertFalse(health_after["pinned_extension_id"])
            self.assertIsNone(health_after["pinned_extension_id_value"])

        # Pinned extension ID reports pinned_extension_id_value and rejects other IDs
        with _RunningBridge(
            token=VALID_TOKEN,
            allowed_extension_id=VALID_EXT_ID,
            allow_desktop_origin=True,
            pipeline=FakeWorkbenchPipeline(),
        ) as srv:
            port = srv.server_port
            s_rej, _, _ = _request(
                port,
                "GET",
                "/api/v1/health",
                headers={"Origin": OTHER_EXT_ORIGIN, "X-FYP-Token": VALID_TOKEN},
            )
            self.assertEqual(s_rej, 403)
            self.assertIsNone(srv.last_seen_extension_id)

            _, _, raw = _request(
                port,
                "GET",
                "/api/v1/health",
                headers={"Origin": bridge.DESKTOP_ORIGIN, "X-FYP-Token": VALID_TOKEN},
            )
            health = json.loads(raw.decode("utf-8"))
            self.assertTrue(health["pinned_extension_id"])
            self.assertEqual(health["pinned_extension_id_value"], VALID_EXT_ID)

    def test_classify_eml_multipart_headers_and_stage2_commentary_invariance(self) -> None:
        eml_bytes = _build_sample_multipart_eml()
        eml_b64 = base64.b64encode(eml_bytes).decode("ascii")

        with _RunningBridge(
            token=VALID_TOKEN,
            allow_desktop_origin=True,
            pipeline=FakeWorkbenchPipeline(),
        ) as srv:
            port = srv.server_port
            base_hdrs = {
                "Origin": bridge.DESKTOP_ORIGIN,
                "X-FYP-Token": VALID_TOKEN,
                "Content-Type": "application/json",
            }
            payload = json.dumps(
                {"eml_base64": eml_b64, "filename": "suspicious-invoice.eml"}
            ).encode("utf-8")

            s1, _, r1 = _request(
                port,
                "POST",
                "/api/v1/classify-eml",
                headers={**base_hdrs, "Content-Length": str(len(payload))},
                body=payload,
            )
            self.assertEqual(s1, 200)
            d1 = json.loads(r1.decode("utf-8"))

            self.assertRegex(d1["classification_sha256"], r"\A[0-9a-f]{64}\Z")
            self.assertEqual(
                d1["classification_sha256"],
                bridge.compute_classification_sha256(d1["classification"]),
            )
            self.assertEqual(
                list(d1["classification"]["probabilities"].keys()),
                list(bridge.LABELS),
            )

            ev = d1["evidence"]
            self.assertEqual(ev["source"], "eml")
            self.assertEqual(ev["subject"], "Urgent invoice overdue today")
            self.assertEqual(ev["from_display"], "Finance Desk")
            self.assertEqual(ev["from_addr"], "finance@example.com")
            self.assertEqual(ev["reply_to"], "urgent-remittance@external-verify.test")
            self.assertTrue(ev["reply_to_differs"])
            self.assertIn("spf=fail", ev["authentication_results"])
            self.assertEqual(ev["received_count"], 2)
            self.assertTrue(any("attachment" in note.lower() for note in ev["notes"]))

            caveats_text = " ".join(d1["caveats"]).lower()
            self.assertIn("never proof of authorship", caveats_text)
            self.assertIn("not independently verified", caveats_text)

            # Stage 2 commentary verifies cryptographic SHA-256 invariance
            req2 = json.dumps({"analysis_id": d1["analysis_id"]}).encode("utf-8")
            s2, _, r2 = _request(
                port,
                "POST",
                "/api/v1/commentary",
                headers={**base_hdrs, "Content-Length": str(len(req2))},
                body=req2,
            )
            self.assertEqual(s2, 200)
            d2 = json.loads(r2.decode("utf-8"))
            self.assertTrue(d2["verdict_invariant"])
            self.assertEqual(d2["classification_sha256"], d1["classification_sha256"])
            self.assertTrue(d2["commentary"]["ok"])

    def test_classify_eml_validation_and_size_limits(self) -> None:
        self.assertEqual(bridge.MAX_EML_BYTES, 5 * 1024 * 1024)
        self.assertEqual(bridge.MAX_EML_PAYLOAD_BYTES, 7_200_000)
        self.assertIn("Signet Desktop or the Streamlit app", " ".join(bridge.CAVEATS))

        with _RunningBridge(
            token=VALID_TOKEN,
            allow_desktop_origin=True,
            pipeline=FakeWorkbenchPipeline(),
        ) as srv:
            port = srv.server_port
            base_hdrs = {
                "Origin": bridge.DESKTOP_ORIGIN,
                "X-FYP-Token": VALID_TOKEN,
                "Content-Type": "application/json",
            }

            bad_payloads = [
                {"eml_base64": "!!!not-valid-base64!!!"},
                {"eml_base64": ""},
                {"eml_base64": "non-ascii-\u00e9"},
                {"eml_base64": base64.b64encode(b"Subject: Hi\n\nBody").decode("ascii"), "extra": 1},
                {"eml_base64": base64.b64encode(b"Subject: Hi\n\nBody").decode("ascii"), "filename": 123},
                # Malformed MIME boundary triggers InputValidationError -> 400
                {
                    "eml_base64": base64.b64encode(
                        b"Content-Type: multipart/mixed; boundary=abc\r\n\r\nno boundary"
                    ).decode("ascii")
                },
            ]
            for obj in bad_payloads:
                with self.subTest(keys=sorted(obj.keys()), preview=str(obj)[:40]):
                    raw = json.dumps(obj).encode("utf-8")
                    status, _, _ = _request(
                        port,
                        "POST",
                        "/api/v1/classify-eml",
                        headers={**base_hdrs, "Content-Length": str(len(raw))},
                        body=raw,
                    )
                    self.assertEqual(status, 400)

            # Oversized JSON Content-Length (> 7.2 MB) for /api/v1/classify-eml -> 413
            s_big_eml, _, _ = _request(
                port,
                "POST",
                "/api/v1/classify-eml",
                headers={
                    **base_hdrs,
                    "Content-Length": str(bridge.MAX_EML_PAYLOAD_BYTES + 1),
                },
                body=b"",
            )
            self.assertEqual(s_big_eml, 413)

            # /api/v1/classify STILL enforces MAX_PAYLOAD_BYTES (220,000) -> 413
            s_big_txt, _, _ = _request(
                port,
                "POST",
                "/api/v1/classify",
                headers={
                    **base_hdrs,
                    "Content-Length": str(bridge.MAX_PAYLOAD_BYTES + 1),
                },
                body=b"",
            )
            self.assertEqual(s_big_txt, 413)

            # Live decoded raw bytes exceeding 5 MB (within 7.2 MB encoded envelope) -> 413
            over_raw = b"X" * (bridge.MAX_EML_BYTES + 1)
            over_decoded = json.dumps(
                {"eml_base64": base64.b64encode(over_raw).decode("ascii")}
            ).encode("utf-8")
            self.assertLessEqual(len(over_decoded), bridge.MAX_EML_PAYLOAD_BYTES)
            s_decoded_413, _, r_decoded_413 = _request(
                port,
                "POST",
                "/api/v1/classify-eml",
                headers={**base_hdrs, "Content-Length": str(len(over_decoded))},
                body=over_decoded,
            )
            self.assertEqual(s_decoded_413, 413)
            self.assertIn(f"{bridge.MAX_EML_BYTES:,}", json.loads(r_decoded_413.decode("utf-8"))["error"])

    def test_no_print_token_redaction_and_persistent_config_cli_resolution(self) -> None:
        banner_hidden = bridge.format_startup_banner(
            "127.0.0.1",
            8511,
            VALID_TOKEN,
            VALID_EXT_ID,
            True,
            allow_desktop_origin=True,
            print_token=False,
        )
        self.assertNotIn(VALID_TOKEN, banner_hidden)
        self.assertIn("[hidden", banner_hidden)
        self.assertIn(bridge.DESKTOP_ORIGIN, banner_hidden)

        banner_shown = bridge.format_startup_banner(
            "127.0.0.1",
            8511,
            VALID_TOKEN,
            None,
            False,
            allow_desktop_origin=False,
            print_token=True,
        )
        self.assertIn(VALID_TOKEN, banner_shown)

        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = Path(tmp) / "bridge-cfg"
            workbench_config.set_port(8533, cfg_dir)
            workbench_config.set_allowed_extension_id(VALID_EXT_ID, cfg_dir)
            stored = workbench_config.load_existing_config(cfg_dir)
            assert stored is not None

            prev_tok = os.environ.pop("FYP_BRIDGE_TOKEN", None)
            prev_ext = os.environ.pop("FYP_EXTENSION_ID", None)
            try:
                args = bridge.parse_args(
                    [
                        "--use-persistent-config",
                        "--config-dir",
                        str(cfg_dir),
                        "--allow-desktop-origin",
                        "--no-print-token",
                    ]
                )
                self.assertEqual(args.port, bridge.DEFAULT_PORT)
                resolved = bridge.resolve_runtime_settings(args)
                self.assertEqual(resolved["port"], 8533)
                self.assertEqual(resolved["token"], stored["token"])
                self.assertEqual(resolved["allowed_extension_id"], VALID_EXT_ID)
                self.assertTrue(resolved["allow_desktop_origin"])
                self.assertFalse(resolved["print_token"])

                args_override = bridge.parse_args(
                    [
                        "--use-persistent-config",
                        "--config-dir",
                        str(cfg_dir),
                        "--port",
                        "8544",
                    ]
                )
                resolved_override = bridge.resolve_runtime_settings(args_override)
                self.assertEqual(resolved_override["port"], 8544)
            finally:
                if prev_tok is not None:
                    os.environ["FYP_BRIDGE_TOKEN"] = prev_tok
                if prev_ext is not None:
                    os.environ["FYP_EXTENSION_ID"] = prev_ext

    def test_history_endpoints_restricted_to_desktop_origin(self) -> None:
        empty_body = b"{}"

        # 1. With allow_desktop_origin=True, extension and web origins are still refused with 403
        with _RunningBridge(
            token=VALID_TOKEN,
            allow_desktop_origin=True,
            pipeline=FakeWorkbenchPipeline(),
        ) as srv:
            port = srv.server_port
            ext_post_hdrs = {
                "Origin": VALID_EXT_ORIGIN,
                "X-FYP-Token": VALID_TOKEN,
                "Content-Type": "application/json",
                "Content-Length": str(len(empty_body)),
            }
            for path in ("/api/v1/history", "/api/v1/history/clear"):
                with self.subTest(case="ext_post_forbidden", path=path):
                    status, hdrs, raw = _request(
                        port,
                        "POST",
                        path,
                        headers=ext_post_hdrs,
                        body=empty_body,
                    )
                    self.assertEqual(status, 403)
                    self.assertNotIn("access-control-allow-origin", hdrs)
                    self.assertEqual(
                        json.loads(raw.decode("utf-8"))["error"],
                        "Forbidden: session history endpoints are restricted to Signet Desktop.",
                    )

                with self.subTest(case="ext_options_and_get_forbidden", path=path):
                    s_opt, h_opt, _ = _request(
                        port,
                        "OPTIONS",
                        path,
                        headers={"Origin": VALID_EXT_ORIGIN},
                    )
                    self.assertEqual(s_opt, 403)
                    self.assertNotIn("access-control-allow-origin", h_opt)

                    s_get, h_get, _ = _request(
                        port,
                        "GET",
                        path,
                        headers={"Origin": VALID_EXT_ORIGIN, "X-FYP-Token": VALID_TOKEN},
                    )
                    self.assertEqual(s_get, 403)
                    self.assertNotIn("access-control-allow-origin", h_get)

                    s_unauth, h_unauth, _ = _request(
                        port,
                        "POST",
                        path,
                        headers={
                            "Origin": VALID_EXT_ORIGIN,
                            "Content-Type": "application/json",
                            "Content-Length": str(len(empty_body)),
                        },
                        body=empty_body,
                    )
                    self.assertEqual(s_unauth, 403)
                    self.assertNotIn("access-control-allow-origin", h_unauth)

                    s_put, h_put, _ = _request(
                        port,
                        "PUT",
                        path,
                        headers={"Origin": VALID_EXT_ORIGIN, "X-FYP-Token": VALID_TOKEN},
                    )
                    self.assertEqual(s_put, 403)
                    self.assertNotIn("access-control-allow-origin", h_put)

                with self.subTest(case="web_origin_forbidden", path=path):
                    s_web, h_web, _ = _request(
                        port,
                        "POST",
                        path,
                        headers={
                            "Origin": "https://evil.example",
                            "X-FYP-Token": VALID_TOKEN,
                            "Content-Type": "application/json",
                            "Content-Length": str(len(empty_body)),
                        },
                        body=empty_body,
                    )
                    self.assertEqual(s_web, 403)
                    self.assertNotIn("access-control-allow-origin", h_web)

                with self.subTest(case="desktop_options_and_get_405", path=path):
                    s_dopt, h_dopt, _ = _request(
                        port,
                        "OPTIONS",
                        path,
                        headers={"Origin": bridge.DESKTOP_ORIGIN},
                    )
                    self.assertEqual(s_dopt, 204)
                    self.assertEqual(h_dopt.get("access-control-allow-origin"), bridge.DESKTOP_ORIGIN)

                    s_dget, h_dget, _ = _request(
                        port,
                        "GET",
                        path,
                        headers={"Origin": bridge.DESKTOP_ORIGIN, "X-FYP-Token": VALID_TOKEN},
                    )
                    self.assertEqual(s_dget, 405)
                    self.assertEqual(h_dget.get("allow"), "POST, OPTIONS")

                with self.subTest(case="desktop_unknown_keys_400", path=path):
                    extra_body = json.dumps({"unexpected": True}).encode("utf-8")
                    s_bad, _, _ = _request(
                        port,
                        "POST",
                        path,
                        headers={
                            "Origin": bridge.DESKTOP_ORIGIN,
                            "X-FYP-Token": VALID_TOKEN,
                            "Content-Type": "application/json",
                            "Content-Length": str(len(extra_body)),
                        },
                        body=extra_body,
                    )
                    self.assertEqual(s_bad, 400)

            # Invalid token from desktop origin still returns 401
            s_401, _, _ = _request(
                port,
                "POST",
                "/api/v1/history",
                headers={
                    "Origin": bridge.DESKTOP_ORIGIN,
                    "X-FYP-Token": "WrongToken_" + ("0" * 32),
                    "Content-Type": "application/json",
                    "Content-Length": str(len(empty_body)),
                },
                body=empty_body,
            )
            self.assertEqual(s_401, 401)

        # 2. When allow_desktop_origin=False, desktop origin receives 403 with zero CORS headers
        with _RunningBridge(
            token=VALID_TOKEN,
            allow_desktop_origin=False,
            pipeline=FakeWorkbenchPipeline(),
        ) as srv:
            port = srv.server_port
            for method, path, body in (
                ("POST", "/api/v1/history", empty_body),
                ("POST", "/api/v1/history/clear", empty_body),
                ("GET", "/api/v1/history", None),
                ("OPTIONS", "/api/v1/history", None),
            ):
                hdrs = {
                    "Origin": bridge.DESKTOP_ORIGIN,
                    "X-FYP-Token": VALID_TOKEN,
                }
                if body is not None:
                    hdrs["Content-Type"] = "application/json"
                    hdrs["Content-Length"] = str(len(body))
                status, resp_hdrs, _ = _request(port, method, path, headers=hdrs, body=body)
                self.assertEqual(status, 403)
                self.assertNotIn("access-control-allow-origin", resp_hdrs)

    def test_history_unifies_extension_and_desktop_entries_in_ram_and_clears(self) -> None:
        eml_bytes = _build_sample_multipart_eml()
        eml_b64 = base64.b64encode(eml_bytes).decode("ascii")
        empty_body = b"{}"

        with _RunningBridge(
            token=VALID_TOKEN,
            allow_desktop_origin=True,
            pipeline=FakeWorkbenchPipeline(),
        ) as srv:
            port = srv.server_port
            ext_hdrs = {
                "Origin": VALID_EXT_ORIGIN,
                "X-FYP-Token": VALID_TOKEN,
                "Content-Type": "application/json",
            }
            desktop_hdrs = {
                "Origin": bridge.DESKTOP_ORIGIN,
                "X-FYP-Token": VALID_TOKEN,
                "Content-Type": "application/json",
            }

            # 1. Classify 1 text email from Chrome extension origin (no commentary)
            ext_payload = json.dumps(
                {
                    "subject": "Quarterly budget review",
                    "body_text": "Please check the Q4 figures before Friday.",
                }
            ).encode("utf-8")
            s_ext, _, r_ext = _request(
                port,
                "POST",
                "/api/v1/classify",
                headers={**ext_hdrs, "Content-Length": str(len(ext_payload))},
                body=ext_payload,
            )
            self.assertEqual(s_ext, 200)
            d_ext = json.loads(r_ext.decode("utf-8"))

            # 2. Classify 1 .eml file from Signet Desktop origin
            eml_payload = json.dumps(
                {"eml_base64": eml_b64, "filename": "invoice.eml"}
            ).encode("utf-8")
            s_eml, _, r_eml = _request(
                port,
                "POST",
                "/api/v1/classify-eml",
                headers={**desktop_hdrs, "Content-Length": str(len(eml_payload))},
                body=eml_payload,
            )
            self.assertEqual(s_eml, 200)
            d_eml = json.loads(r_eml.decode("utf-8"))

            # 3. Run Stage 2 commentary on the desktop .eml analysis
            cm_payload = json.dumps({"analysis_id": d_eml["analysis_id"]}).encode("utf-8")
            s_cm, _, r_cm = _request(
                port,
                "POST",
                "/api/v1/commentary",
                headers={**desktop_hdrs, "Content-Length": str(len(cm_payload))},
                body=cm_payload,
            )
            self.assertEqual(s_cm, 200)
            d_cm = json.loads(r_cm.decode("utf-8"))
            self.assertTrue(d_cm["verdict_invariant"])
            self.assertTrue(d_cm["commentary"]["ok"])

            # 4. Fetch unified RAM-only session history from Signet Desktop
            s_hist, h_hist, r_hist = _request(
                port,
                "POST",
                "/api/v1/history",
                headers={**desktop_hdrs, "Content-Length": str(len(empty_body))},
                body=empty_body,
            )
            self.assertEqual(s_hist, 200)
            self.assertEqual(h_hist.get("access-control-allow-origin"), bridge.DESKTOP_ORIGIN)
            hist = json.loads(r_hist.decode("utf-8"))
            self.assertEqual(hist["max_entries"], bridge.MAX_CACHE_ENTRIES)
            self.assertEqual(len(hist["entries"]), 2)

            # Newest entry first: desktop .eml with populated commentary
            first = hist["entries"][0]
            self.assertEqual(first["analysis_id"], d_eml["analysis_id"])
            self.assertRegex(first["created_at_utc"], r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
            self.assertEqual(first["source_origin"], "desktop")
            self.assertEqual(first["input_mode"], "eml")
            self.assertEqual(first["filename"], "invoice.eml")
            self.assertEqual(first["classification"], d_eml["classification"])
            self.assertEqual(first["classification_sha256"], d_eml["classification_sha256"])
            self.assertEqual(first["evidence"]["source"], "eml")
            self.assertEqual(first["evidence"]["subject"], "Urgent invoice overdue today")
            self.assertTrue(first["evidence"]["reply_to_differs"])
            self.assertEqual(first["commentary"], d_cm["commentary"])

            # Second entry: extension text email with null commentary
            second = hist["entries"][1]
            self.assertEqual(second["analysis_id"], d_ext["analysis_id"])
            self.assertRegex(second["created_at_utc"], r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
            self.assertEqual(second["source_origin"], "extension")
            self.assertEqual(second["input_mode"], "text")
            self.assertIsNone(second["filename"])
            self.assertEqual(second["classification"], d_ext["classification"])
            self.assertEqual(second["classification_sha256"], d_ext["classification_sha256"])
            self.assertEqual(second["evidence"]["subject"], "Quarterly budget review")
            self.assertIsNone(second["commentary"])

            # Listing again preserves exact order (no LRU mutation)
            _, _, r_hist2 = _request(
                port,
                "POST",
                "/api/v1/history",
                headers={**desktop_hdrs, "Content-Length": str(len(empty_body))},
                body=empty_body,
            )
            hist2 = json.loads(r_hist2.decode("utf-8"))
            self.assertEqual(
                [e["analysis_id"] for e in hist2["entries"]],
                [d_eml["analysis_id"], d_ext["analysis_id"]],
            )

            # 5. Clear session history from RAM
            s_clr, _, r_clr = _request(
                port,
                "POST",
                "/api/v1/history/clear",
                headers={**desktop_hdrs, "Content-Length": str(len(empty_body))},
                body=empty_body,
            )
            self.assertEqual(s_clr, 200)
            clr = json.loads(r_clr.decode("utf-8"))
            self.assertEqual(clr, {"cleared": True, "cleared_count": 2, "remaining": 0})

            # Subsequent history returns empty list with current cache_revision
            s_empty, _, r_empty = _request(
                port,
                "POST",
                "/api/v1/history",
                headers={**desktop_hdrs, "Content-Length": str(len(empty_body))},
                body=empty_body,
            )
            self.assertEqual(s_empty, 200)
            self.assertEqual(
                json.loads(r_empty.decode("utf-8")),
                {
                    "entries": [],
                    "max_entries": bridge.MAX_CACHE_ENTRIES,
                    "cache_revision": srv.cache.revision,
                },
            )

            # Old analysis IDs now return 404 on /api/v1/commentary
            for old_id in (d_eml["analysis_id"], d_ext["analysis_id"]):
                old_body = json.dumps({"analysis_id": old_id}).encode("utf-8")
                s_old, _, _ = _request(
                    port,
                    "POST",
                    "/api/v1/commentary",
                    headers={**desktop_hdrs, "Content-Length": str(len(old_body))},
                    body=old_body,
                )
                self.assertEqual(s_old, 404)

            # Clearing an already empty cache succeeds cleanly with 0 count
            s_clr2, _, r_clr2 = _request(
                port,
                "POST",
                "/api/v1/history/clear",
                headers={**desktop_hdrs, "Content-Length": str(len(empty_body))},
                body=empty_body,
            )
            self.assertEqual(s_clr2, 200)
            self.assertEqual(
                json.loads(r_clr2.decode("utf-8")),
                {"cleared": True, "cleared_count": 0, "remaining": 0},
            )

            # Legacy 2-argument cache.put(result, sha) remains backwards-compatible
            legacy_res = FakeWorkbenchPipeline().analyse_text("Subject: Legacy\nBody", with_commentary=False)
            legacy_sha = bridge.compute_classification_sha256(
                bridge.serialize_classification(legacy_res.classification)
            )
            legacy_id = srv.cache.put(legacy_res, legacy_sha)
            legacy_entries = srv.cache.list_entries()
            self.assertEqual(len(legacy_entries), 1)
            self.assertEqual(legacy_entries[0].analysis_id, legacy_id)
            self.assertEqual(legacy_entries[0].source_origin, "extension")
            self.assertEqual(legacy_entries[0].input_mode, "text")
            self.assertIsNone(legacy_entries[0].filename)
            self.assertIsNone(legacy_entries[0].commentary)
            self.assertRegex(legacy_entries[0].created_at_utc, r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")

        # 6. Commentary is never stored in history if Stage 2 invariance check fails
        class _MutatingPipeline(FakeWorkbenchPipeline):
            def explain(self, result: FakeAnalysisResult) -> FakeCommentary:
                result.classification.verdict = bridge.LEGITIMATE_LABEL
                return super().explain(result)

        with _RunningBridge(
            token=VALID_TOKEN,
            allow_desktop_origin=True,
            pipeline=_MutatingPipeline(),
        ) as srv:
            port = srv.server_port
            desktop_hdrs = {
                "Origin": bridge.DESKTOP_ORIGIN,
                "X-FYP-Token": VALID_TOKEN,
                "Content-Type": "application/json",
            }
            req1 = json.dumps({"subject": "Verify", "body_text": "Body text"}).encode("utf-8")
            s1, _, r1 = _request(
                port,
                "POST",
                "/api/v1/classify",
                headers={**desktop_hdrs, "Content-Length": str(len(req1))},
                body=req1,
            )
            self.assertEqual(s1, 200)
            aid = json.loads(r1.decode("utf-8"))["analysis_id"]

            req2 = json.dumps({"analysis_id": aid}).encode("utf-8")
            s2, _, r2 = _request(
                port,
                "POST",
                "/api/v1/commentary",
                headers={**desktop_hdrs, "Content-Length": str(len(req2))},
                body=req2,
            )
            self.assertEqual(s2, 500)
            self.assertFalse(json.loads(r2.decode("utf-8"))["verdict_invariant"])

            cached = srv.cache.list_entries()
            self.assertEqual(len(cached), 1)
            self.assertIsNone(cached[0].commentary)

    def test_instance_id_and_cache_revision_lifecycle(self) -> None:
        empty_body = b"{}"
        eml_b64 = base64.b64encode(_build_sample_multipart_eml()).decode("ascii")

        # 1. Default instance_id auto-generated; cache_revision tracks classify, commentary, and clear
        with _RunningBridge(
            token=VALID_TOKEN,
            allow_desktop_origin=True,
            pipeline=FakeWorkbenchPipeline(),
        ) as srv:
            port = srv.server_port
            self.assertRegex(srv.instance_id, r"\A[0-9a-f]{32}\Z")
            desktop_hdrs = {
                "Origin": bridge.DESKTOP_ORIGIN,
                "X-FYP-Token": VALID_TOKEN,
                "Content-Type": "application/json",
            }

            def _get_health_get() -> dict:
                s, _, r = _request(
                    port,
                    "GET",
                    "/api/v1/health",
                    headers={"Origin": bridge.DESKTOP_ORIGIN, "X-FYP-Token": VALID_TOKEN},
                )
                self.assertEqual(s, 200)
                return json.loads(r.decode("utf-8"))

            def _get_health_post() -> dict:
                s, _, r = _request(
                    port,
                    "POST",
                    "/api/v1/health",
                    headers={**desktop_hdrs, "Content-Length": str(len(empty_body))},
                    body=empty_body,
                )
                self.assertEqual(s, 200)
                return json.loads(r.decode("utf-8"))

            def _get_history() -> dict:
                s, _, r = _request(
                    port,
                    "POST",
                    "/api/v1/history",
                    headers={**desktop_hdrs, "Content-Length": str(len(empty_body))},
                    body=empty_body,
                )
                self.assertEqual(s, 200)
                return json.loads(r.decode("utf-8"))

            h0_get = _get_health_get()
            h0_post = _get_health_post()
            hist0 = _get_history()
            self.assertEqual(h0_get["instance_id"], srv.instance_id)
            self.assertEqual(h0_post["instance_id"], srv.instance_id)
            self.assertEqual(h0_get["cache_revision"], 0)
            self.assertEqual(h0_post["cache_revision"], 0)
            self.assertEqual(hist0["cache_revision"], 0)

            # Classify text -> revision 1
            cls_body = json.dumps({"subject": "Notice", "body_text": "Hello world"}).encode("utf-8")
            s_cls, _, r_cls = _request(
                port,
                "POST",
                "/api/v1/classify",
                headers={**desktop_hdrs, "Content-Length": str(len(cls_body))},
                body=cls_body,
            )
            self.assertEqual(s_cls, 200)
            aid = json.loads(r_cls.decode("utf-8"))["analysis_id"]
            self.assertEqual(_get_health_get()["cache_revision"], 1)
            self.assertEqual(_get_health_post()["cache_revision"], 1)
            self.assertEqual(_get_history()["cache_revision"], 1)

            # Commentary -> revision 2
            cm_body = json.dumps({"analysis_id": aid}).encode("utf-8")
            s_cm, _, _ = _request(
                port,
                "POST",
                "/api/v1/commentary",
                headers={**desktop_hdrs, "Content-Length": str(len(cm_body))},
                body=cm_body,
            )
            self.assertEqual(s_cm, 200)
            self.assertEqual(_get_health_get()["cache_revision"], 2)
            self.assertEqual(_get_history()["cache_revision"], 2)

            # Classify .eml -> revision 3
            eml_body = json.dumps({"eml_base64": eml_b64, "filename": "sample.eml"}).encode("utf-8")
            s_eml, _, _ = _request(
                port,
                "POST",
                "/api/v1/classify-eml",
                headers={**desktop_hdrs, "Content-Length": str(len(eml_body))},
                body=eml_body,
            )
            self.assertEqual(s_eml, 200)
            self.assertEqual(_get_health_get()["cache_revision"], 3)
            self.assertEqual(_get_history()["cache_revision"], 3)

            # Clear -> revision 4
            s_clr, _, _ = _request(
                port,
                "POST",
                "/api/v1/history/clear",
                headers={**desktop_hdrs, "Content-Length": str(len(empty_body))},
                body=empty_body,
            )
            self.assertEqual(s_clr, 200)
            self.assertEqual(_get_health_get()["cache_revision"], 4)
            self.assertEqual(_get_health_post()["cache_revision"], 4)
            self.assertEqual(_get_history()["cache_revision"], 4)

        # 2. Custom instance_id via constructor, CLI, and env; malformed IDs rejected
        custom_id = "signet_launch-2026_01"
        with _RunningBridge(
            token=VALID_TOKEN,
            allow_desktop_origin=True,
            instance_id=custom_id,
            pipeline=FakeWorkbenchPipeline(),
        ) as srv:
            s_h, _, r_h = _request(
                srv.server_port,
                "GET",
                "/api/v1/health",
                headers={"Origin": bridge.DESKTOP_ORIGIN, "X-FYP-Token": VALID_TOKEN},
            )
            self.assertEqual(s_h, 200)
            self.assertEqual(json.loads(r_h.decode("utf-8"))["instance_id"], custom_id)

        prev_env = os.environ.pop("SIGNET_BRIDGE_INSTANCE_ID", None)
        try:
            args_cli = bridge.parse_args(["--instance-id", custom_id, "--watch-stdin"])
            resolved_cli = bridge.resolve_runtime_settings(args_cli)
            self.assertEqual(resolved_cli["instance_id"], custom_id)
            self.assertTrue(resolved_cli["watch_stdin"])

            os.environ["SIGNET_BRIDGE_INSTANCE_ID"] = "env_instance_99"
            resolved_env = bridge.resolve_runtime_settings(bridge.parse_args([]))
            self.assertEqual(resolved_env["instance_id"], "env_instance_99")
            self.assertFalse(resolved_env["watch_stdin"])

            bad_ids = (
                "",
                "short7",
                "a" * 65,
                "bad space12",
                "bad!symbol1",
                "valid_id1\n",
                "../traversal",
            )
            for bad_id in bad_ids:
                with self.subTest(bad_id=repr(bad_id)):
                    with self.assertRaises(ValueError):
                        bridge.validate_instance_id(bad_id)
                    with self.assertRaises(ValueError):
                        bridge.BridgeServer(
                            host="127.0.0.1",
                            port=0,
                            token=VALID_TOKEN,
                            instance_id=bad_id,
                            pipeline=FakeWorkbenchPipeline(),
                        )
                    with self.assertRaises(ValueError):
                        bridge.resolve_runtime_settings(
                            bridge.parse_args(["--instance-id", bad_id])
                        )
        finally:
            if prev_env is None:
                os.environ.pop("SIGNET_BRIDGE_INSTANCE_ID", None)
            else:
                os.environ["SIGNET_BRIDGE_INSTANCE_ID"] = prev_env

    def test_handle_error_suppresses_disconnect_tracebacks_and_redacts_errors(self) -> None:
        with _RunningBridge(
            token=VALID_TOKEN,
            allow_desktop_origin=True,
            pipeline=FakeWorkbenchPipeline(),
        ) as srv:
            for exc_cls in (
                BrokenPipeError,
                ConnectionResetError,
                ConnectionAbortedError,
                TimeoutError,
            ):
                with self.subTest(exc_cls=exc_cls.__name__):
                    buf = io.StringIO()
                    with mock.patch("sys.stderr", buf):
                        try:
                            raise exc_cls("client disconnected mid-response")
                        except exc_cls:
                            srv.handle_error(None, ("127.0.0.1", 54321))
                    self.assertEqual(buf.getvalue(), "")

            buf = io.StringIO()
            with mock.patch("sys.stderr", buf):
                try:
                    raise RuntimeError("SECRET_BODY_AND_X_FYP_TOKEN")
                except RuntimeError:
                    srv.handle_error(None, ("127.0.0.1", 54321))
            output = buf.getvalue()
            self.assertIn("RuntimeError", output)
            self.assertNotIn("SECRET_BODY_AND_X_FYP_TOKEN", output)
            self.assertNotIn("Traceback", output)

    def test_socket_bound_before_pipeline_and_stdin_watchdog(self) -> None:
        # 1. Busy port fails immediately before build_pipeline() is ever invoked
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied:
            occupied.bind(("127.0.0.1", 0))
            occupied.listen(1)
            busy_port = occupied.getsockname()[1]

            with mock.patch.object(
                bridge,
                "build_pipeline",
                side_effect=AssertionError("build_pipeline must not run when port is busy"),
            ) as mock_build:
                with self.assertRaises(OSError):
                    bridge.BridgeServer(
                        host="127.0.0.1",
                        port=busy_port,
                        token=VALID_TOKEN,
                    )
                mock_build.assert_not_called()

        # 2. Failed build_pipeline() releases the bound socket cleanly
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            free_port = probe.getsockname()[1]

        with mock.patch.object(
            bridge,
            "build_pipeline",
            side_effect=RuntimeError("synthetic pipeline load failure"),
        ):
            with self.assertRaises(RuntimeError):
                bridge.BridgeServer(
                    host="127.0.0.1",
                    port=free_port,
                    token=VALID_TOKEN,
                )

        # Socket must be immediately re-bindable after server_close()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as verify_free:
            verify_free.bind(("127.0.0.1", free_port))

        # 3. Stdin watchdog shuts down the running server cleanly on EOF
        srv = bridge.BridgeServer(
            host="127.0.0.1",
            port=0,
            token=VALID_TOKEN,
            pipeline=FakeWorkbenchPipeline(),
        )
        serve_thread = threading.Thread(
            target=srv.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        serve_thread.start()
        read_fd, write_fd = os.pipe()
        read_stream = os.fdopen(read_fd, "rb", buffering=0)
        try:
            watchdog = bridge._start_stdin_watchdog(srv, stream=read_stream)
            self.assertTrue(serve_thread.is_alive())
            os.close(write_fd)
            write_fd = -1
            serve_thread.join(timeout=3.0)
            watchdog.join(timeout=3.0)
            self.assertFalse(serve_thread.is_alive())
        finally:
            if write_fd != -1:
                os.close(write_fd)
            read_stream.close()
            srv.server_close()

    def test_socket_reuse_policy_and_launcher_hardening(self) -> None:
        self.assertEqual(bridge.BridgeServer.allow_reuse_address, os.name != "nt")

        # Verify Windows server_bind sets SO_EXCLUSIVEADDRUSE before binding
        calls: list[tuple[int, int, int]] = []

        class _FakeSocket:
            def setsockopt(self, level: int, optname: int, value: int) -> None:
                calls.append((level, optname, value))

        dummy_srv = object.__new__(bridge.BridgeServer)
        dummy_srv.socket = _FakeSocket()
        with (
            mock.patch.object(bridge.os, "name", "nt"),
            mock.patch.object(bridge.socket, "SO_EXCLUSIVEADDRUSE", 4242, create=True),
            mock.patch.object(bridge.ThreadingHTTPServer, "server_bind", return_value=None) as super_bind,
        ):
            bridge.BridgeServer.server_bind(dummy_srv)
            super_bind.assert_called_once()
        self.assertEqual(calls, [(socket.SOL_SOCKET, 4242, 1)])

        # Verify launch-windows.ps1 PowerShell 5.1 safety, WindowsApps filtering, and warning pause
        ps1_path = DESKTOP_DIR / "scripts" / "launch-windows.ps1"
        self.assertTrue(ps1_path.is_file())
        ps1_text = ps1_path.read_text(encoding="utf-8")
        self.assertIn("function Test-NativeCommand", ps1_text)
        self.assertIn('$ErrorActionPreference = "Continue"', ps1_text)
        self.assertIn('$ErrorActionPreference = "Stop"', ps1_text)
        self.assertIn("finally", ps1_text)
        self.assertIn(r"*\Microsoft\WindowsApps\*", ps1_text)
        self.assertIn('"python3"', ps1_text)
        self.assertIn("$hadWarnings = $false", ps1_text)
        self.assertIn("Start-Sleep -Seconds 4", ps1_text)
        # Verify Windows npm shim safety (npm.cmd Application instead of npm.ps1 via $npmCmd.Source)
        self.assertIn("function Find-NpmExecutable", ps1_text)
        self.assertIn("Get-Command npm.cmd -CommandType Application", ps1_text)
        self.assertIn("& $npmExe install", ps1_text)
        self.assertNotIn("& $npmCmd.Source", ps1_text)
        setup_ps1_path = REPO_ROOT / "system" / "win11" / "setup-windows11.ps1"
        setup_ps1_text = setup_ps1_path.read_text(encoding="utf-8")
        self.assertIn("function Find-NpmExecutable", setup_ps1_text)
        self.assertIn("Get-Command npm.cmd -CommandType Application", setup_ps1_text)
        self.assertIn("& $npmExe install", setup_ps1_text)
        self.assertNotIn("& $npmCmd.Source", setup_ps1_text)

        # Verify launch-signet.sh captures startup diagnostics privately without discarding to /dev/null
        sh_path = REPO_ROOT / "launch-signet.sh"
        self.assertTrue(sh_path.is_file())
        sh_text = sh_path.read_text(encoding="utf-8")
        self.assertIn("mktemp", sh_text)
        self.assertIn("chmod 600", sh_text)
        self.assertIn("XDG_RUNTIME_DIR:-/tmp", sh_text)
        self.assertIn("sleep 1.2", sh_text)
        self.assertIn('kill -0 "${ELECTRON_PID}"', sh_text)
        self.assertIn("tail -n 25", sh_text)
        self.assertNotIn('nohup "${ELECTRON_BIN}" "${DESKTOP_DIR}" >/dev/null', sh_text)

        # Verify main.js prefers windowless pythonw.exe on Windows to prevent transient CMD flashes
        main_js_text = (DESKTOP_DIR / "main.js").read_text(encoding="utf-8")
        self.assertIn("function preferWindowlessPython", main_js_text)
        self.assertIn('".venv", "Scripts", "pythonw.exe"', main_js_text)
        self.assertLess(
            main_js_text.index('".venv", "Scripts", "pythonw.exe"'),
            main_js_text.index('".venv", "Scripts", "python.exe"'),
        )

    def test_webmail_sender_metadata_display_only_and_never_passed_to_classifier(self) -> None:
        observed_inputs: list[str] = []

        class _RecordingPipeline(FakeWorkbenchPipeline):
            def analyse_text(self, text: str, with_commentary: bool = False):
                observed_inputs.append(text)
                return super().analyse_text(text, with_commentary=with_commentary)

        pipe = _RecordingPipeline()
        with _RunningBridge(
            token=VALID_TOKEN,
            pipeline=pipe,
            allow_desktop_origin=True,
        ) as srv:
            port = srv.server_address[1]
            payload = json.dumps({
                "subject": "Card added to Apple Pay",
                "body_text": "Your card ending 1234 was added to Apple Pay.",
                "sender_display": "Bank Security",
                "sender_email": "alerts@bank.example",
                "source_client": "gmail",
            }).encode("utf-8")
            status, _, raw = _request(
                port,
                "POST",
                "/api/v1/classify",
                headers={
                    "Origin": VALID_EXT_ORIGIN,
                    "X-FYP-Token": VALID_TOKEN,
                    "Content-Type": "application/json",
                    "Content-Length": str(len(payload)),
                },
                body=payload,
            )
            self.assertEqual(status, 200, raw.decode("utf-8", errors="replace"))
            # Classifier MUST receive strictly subject + body (zero sender metadata)
            self.assertEqual(
                observed_inputs,
                ["Subject: Card added to Apple Pay\nYour card ending 1234 was added to Apple Pay."],
            )
            self.assertNotIn("alerts@bank.example", observed_inputs[0])
            self.assertNotIn("Bank Security", observed_inputs[0])

            # Desktop history surfaces the unverified visible webmail sender cleanly
            empty_body = b"{}"
            h_status, _, h_raw = _request(
                port,
                "POST",
                "/api/v1/history",
                headers={
                    "Origin": bridge.DESKTOP_ORIGIN,
                    "X-FYP-Token": VALID_TOKEN,
                    "Content-Type": "application/json",
                    "Content-Length": str(len(empty_body)),
                },
                body=empty_body,
            )
            self.assertEqual(h_status, 200)
            entry = json.loads(h_raw.decode("utf-8"))["entries"][0]
            self.assertEqual(
                entry["webmail_sender"],
                {
                    "from_display": "Bank Security",
                    "from_addr": "alerts@bank.example",
                    "source_client": "gmail",
                },
            )

            # Invalid source_client and oversized sender_email must be rejected with 400
            for bad_payload in (
                {"subject": "Hi", "body_text": "Body", "source_client": "evil_client"},
                {"subject": "Hi", "body_text": "Body", "sender_email": "a" * 260 + "@x.com"},
            ):
                bad_bytes = json.dumps(bad_payload).encode("utf-8")
                b_status, _, _ = _request(
                    port,
                    "POST",
                    "/api/v1/classify",
                    headers={
                        "Origin": VALID_EXT_ORIGIN,
                        "X-FYP-Token": VALID_TOKEN,
                        "Content-Type": "application/json",
                        "Content-Length": str(len(bad_bytes)),
                    },
                    body=bad_bytes,
                )
                self.assertEqual(b_status, 400)


class PreflightDiagnosticsTests(unittest.TestCase):
    def test_preflight_json_schema_and_zero_secret_leakage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = Path(tmp) / "preflight-cfg"
            cfg = workbench_config.load_or_create_config(cfg_dir)
            secret_token = cfg["token"]

            script = str(DESKTOP_DIR / "preflight.py")
            proc_json = subprocess.run(
                [sys.executable, script, "--json", "--config-dir", str(cfg_dir)],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertNotIn(secret_token, proc_json.stdout)
            self.assertNotIn("SIGNET1:", proc_json.stdout)
            self.assertNotIn("FYP1:", proc_json.stdout)
            self.assertNotIn("pairing_code", proc_json.stdout)

            report = json.loads(proc_json.stdout)
            self.assertEqual(report["brand"], "Signet")
            self.assertIn("checked_at_utc", report)
            self.assertIsInstance(report["overall_ready"], bool)
            self.assertIsInstance(report["commentary_ready"], bool)

            expected_checks = {
                "python",
                "dependencies",
                "manifest",
                "ollama",
                "bridge_port",
                "streamlit_port",
                "extension",
                "browsers",
            }
            self.assertEqual(set(report["checks"].keys()), expected_checks)
            self.assertTrue(report["checks"]["extension"]["token_configured"])
            self.assertTrue(report["checks"]["extension"]["config_valid"])
            self.assertNotIn("token", report["checks"]["extension"])

            proc_text = subprocess.run(
                [sys.executable, script, "--config-dir", str(cfg_dir)],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertNotIn(secret_token, proc_text.stdout)
            self.assertIn("Signet Local Preflight Diagnostics", proc_text.stdout)

    def test_preflight_manifest_sha_verification_detects_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            model_dir = root / "candidate_model"
            model_dir.mkdir()
            weights = model_dir / "model.safetensors"
            weights.write_bytes(b"synthetic-weights-bytes")
            cfg_file = model_dir / "config.json"
            cfg_file.write_text("{}", encoding="utf-8")

            manifest = {
                "schema_version": "fyp-freeze-manifest-v1",
                "state": "model_policy_frozen",
                "configuration": "TC-1",
                "label_map": list(preflight.EXPECTED_LABELS),
                "artifact_links": {
                    "model:model.safetensors": {
                        "path": "candidate_model/model.safetensors",
                        "sha256": hashlib.sha256(weights.read_bytes()).hexdigest(),
                    },
                    "model:config.json": {
                        "path": "candidate_model/config.json",
                        "sha256": hashlib.sha256(cfg_file.read_bytes()).hexdigest(),
                    },
                },
            }
            manifest_path = root / "freeze_manifest.json"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

            ok_res = preflight.check_manifest(
                manifest_override=manifest_path,
                verify_sha=True,
            )
            self.assertTrue(ok_res["ok"])
            self.assertTrue(ok_res["sha_verified"])
            self.assertEqual(ok_res["sha_checked_count"], 2)
            self.assertEqual(ok_res["sha_mismatches"], [])

            # Tamper 1 byte and verify SHA check fails closed
            weights.write_bytes(b"synthetic-weights-byte!")
            bad_res = preflight.check_manifest(
                manifest_override=manifest_path,
                verify_sha=True,
            )
            self.assertFalse(bad_res["ok"])
            self.assertFalse(bad_res["sha_verified"])
            self.assertEqual(bad_res["sha_mismatches"], ["candidate_model/model.safetensors"])

    def test_preflight_manifest_blocks_path_traversal_and_missing_model_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Case 1: path traversal outside manifest directory
            traversal_manifest = {
                "schema_version": "fyp-freeze-manifest-v1",
                "state": "model_policy_frozen",
                "configuration": "TC-1",
                "label_map": list(preflight.EXPECTED_LABELS),
                "artifact_links": {
                    "model:model.safetensors": {
                        "path": "../escape/model.safetensors",
                        "sha256": "0" * 64,
                    },
                },
            }
            p_trav = root / "trav_manifest.json"
            p_trav.write_text(json.dumps(traversal_manifest), encoding="utf-8")
            trav_res = preflight.check_manifest(manifest_override=p_trav, verify_sha=False)
            self.assertFalse(trav_res["ok"])
            self.assertIn("model:model.safetensors", trav_res["unsafe_paths"])
            self.assertIsNotNone(trav_res["error"])

            # Case 2: missing model:model.safetensors entry must populate explicit error
            no_model_manifest = {
                "schema_version": "fyp-freeze-manifest-v1",
                "state": "model_policy_frozen",
                "configuration": "TC-1",
                "label_map": list(preflight.EXPECTED_LABELS),
                "artifact_links": {},
            }
            p_nomodel = root / "nomodel_manifest.json"
            p_nomodel.write_text(json.dumps(no_model_manifest), encoding="utf-8")
            nomodel_res = preflight.check_manifest(manifest_override=p_nomodel, verify_sha=False)
            self.assertFalse(nomodel_res["ok"])
            self.assertFalse(nomodel_res["model_dir_exists"])
            self.assertIsNotNone(nomodel_res["error"])

    def test_preflight_manifest_deployment_fallback_and_precedence(self) -> None:
        def _write_minimal_manifest(target_manifest: Path) -> None:
            target_manifest.parent.mkdir(parents=True, exist_ok=True)
            model_dir = target_manifest.parent / "candidate_model"
            model_dir.mkdir(exist_ok=True)
            weights = model_dir / "model.safetensors"
            weights.write_bytes(b"synthetic-weights")
            cfg_file = model_dir / "config.json"
            cfg_file.write_text("{}", encoding="utf-8")
            payload = {
                "schema_version": "fyp-freeze-manifest-v1",
                "state": "model_policy_frozen",
                "configuration": "TC-1",
                "label_map": list(preflight.EXPECTED_LABELS),
                "artifact_links": {
                    "model:model.safetensors": {
                        "path": "candidate_model/model.safetensors",
                        "sha256": hashlib.sha256(weights.read_bytes()).hexdigest(),
                    },
                    "model:config.json": {
                        "path": "candidate_model/config.json",
                        "sha256": hashlib.sha256(cfg_file.read_bytes()).hexdigest(),
                    },
                },
            }
            target_manifest.write_text(json.dumps(payload), encoding="utf-8")

        prev_env = os.environ.pop("PHISHING_FREEZE_MANIFEST", None)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                repo_root = Path(tmp)
                dep_manifest = repo_root / preflight.DEPLOYMENT_FREEZE_MANIFEST_REL
                train_manifest = repo_root / preflight.DEFAULT_FREEZE_MANIFEST_REL

                # 1. Neither manifest exists -> fails cleanly with standard missing message
                missing_res = preflight.check_manifest(repo_root=repo_root, verify_sha=False)
                self.assertFalse(missing_res["ok"])
                self.assertFalse(missing_res["exists"])
                self.assertEqual(missing_res["error"], "Freeze manifest file not found.")

                # 2. Only deployment/classifier manifest exists -> automatic fallback succeeds
                _write_minimal_manifest(dep_manifest)
                self.assertEqual(
                    preflight.resolve_manifest_path(repo_root=repo_root),
                    dep_manifest,
                )
                dep_res = preflight.check_manifest(repo_root=repo_root, verify_sha=True)
                self.assertTrue(dep_res["ok"])
                self.assertTrue(dep_res["sha_verified"])
                self.assertEqual(dep_res["sha_checked_count"], 2)
                self.assertEqual(Path(dep_res["path"]), dep_manifest)

                # 3. Both exist -> training manifest takes precedence over deployment fallback
                _write_minimal_manifest(train_manifest)
                self.assertEqual(
                    preflight.resolve_manifest_path(repo_root=repo_root),
                    train_manifest,
                )

                # 4. Environment variable overrides both; explicit manifest_override overrides env
                env_manifest = repo_root / "custom_env" / "freeze_manifest.json"
                override_manifest = repo_root / "custom_override" / "freeze_manifest.json"
                os.environ["PHISHING_FREEZE_MANIFEST"] = str(env_manifest)
                self.assertEqual(
                    preflight.resolve_manifest_path(repo_root=repo_root),
                    env_manifest,
                )
                self.assertEqual(
                    preflight.resolve_manifest_path(
                        repo_root=repo_root,
                        manifest_override=override_manifest,
                    ),
                    override_manifest,
                )
        finally:
            if prev_env is None:
                os.environ.pop("PHISHING_FREEZE_MANIFEST", None)
            else:
                os.environ["PHISHING_FREEZE_MANIFEST"] = prev_env

        # 5. Verify main.js deployment fallback, windowless Windows Ollama launch, and launch-windows.ps1 binary CPU wheels
        main_js_text = (DESKTOP_DIR / "main.js").read_text(encoding="utf-8")
        self.assertIn("DEPLOYMENT_FREEZE_MANIFEST_PATH", main_js_text)
        self.assertIn("function resolveDefaultFreezeManifestPath", main_js_text)
        self.assertIn('"deployment",\n  "classifier",\n  "freeze_manifest.json"', main_js_text)
        self.assertIn("function resolveOllamaGuiAppExecutable", main_js_text)
        self.assertIn('"ollama app.exe"', main_js_text)
        self.assertIn("detached: false,", main_js_text)
        self.assertIn("--only-binary=:all:", main_js_text)
        ps1_text = (DESKTOP_DIR / "scripts" / "launch-windows.ps1").read_text(encoding="utf-8")
        self.assertIn("https://download.pytorch.org/whl/cpu", ps1_text)
        self.assertIn("--only-binary=:all:", ps1_text)
        self.assertIn("requirements-runtime.txt", ps1_text)

    def test_streamlit_companion_status_read_only_and_zero_secret(self) -> None:
        src_dir = str(Path(__file__).resolve().parent.parent / "src")
        if src_dir not in sys.path:
            sys.path.insert(0, src_dir)
        import app as app_module  # noqa: E402

        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = Path(tmp) / "signet-cfg"
            prev_env = os.environ.get("SIGNET_CONFIG_DIR")
            os.environ["SIGNET_CONFIG_DIR"] = str(cfg_dir)
            try:
                # Read-only: must NOT create config dir or file when absent
                empty_status = app_module._load_companion_status()
                self.assertFalse(empty_status["configured"])
                self.assertFalse(cfg_dir.exists())

                # Create persistent config and verify token is NEVER leaked into status or HTML
                cfg = workbench_config.load_or_create_config(cfg_dir)
                secret_token = cfg["token"]
                workbench_config.set_allowed_extension_id(VALID_EXT_ID, cfg_dir)
                status = app_module._load_companion_status()
                self.assertTrue(status["configured"])
                self.assertEqual(status["port"], cfg["port"])
                self.assertEqual(status["pinned_extension_id"], VALID_EXT_ID)
                self.assertNotIn(secret_token, json.dumps(status))

                rendered = app_module._render_companion_html(status)
                self.assertNotIn(secret_token, rendered)
                self.assertIn("127.0.0.1:8511", rendered)
                self.assertIn("Initialised", rendered)
                self.assertIn("Pinned", rendered)
            finally:
                if prev_env is None:
                    os.environ.pop("SIGNET_CONFIG_DIR", None)
                else:
                    os.environ["SIGNET_CONFIG_DIR"] = prev_env


class RendererContractTests(unittest.TestCase):
    """Verify Signet Desktop renderer UI, WCAG token, IA, and IPC hygiene contracts."""

    @classmethod
    def setUpClass(cls) -> None:
        renderer_dir = DESKTOP_DIR / "renderer"
        cls.index_html = (renderer_dir / "index.html").read_text(encoding="utf-8")
        cls.styles_css = (renderer_dir / "styles.css").read_text(encoding="utf-8")
        cls.app_js = (renderer_dir / "app.js").read_text(encoding="utf-8")
        cls.main_js = (DESKTOP_DIR / "main.js").read_text(encoding="utf-8")
        cls.preload_js = (DESKTOP_DIR / "preload.js").read_text(encoding="utf-8")

    def test_single_canonical_theme_switcher_in_settings_only(self) -> None:
        footer_match = re.search(
            r'<footer class="sidebar-footer">.*?</footer>',
            self.index_html,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(footer_match)
        footer_html = footer_match.group(0)
        self.assertNotIn("theme-switcher", footer_html)
        self.assertNotIn("theme-btn", footer_html)
        self.assertNotIn("data-theme-mode", footer_html)

        settings_match = re.search(
            r'<section id="view-settings".*?</section>',
            self.index_html,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(settings_match)
        settings_html = settings_match.group(0)
        self.assertIn("settings-theme-segmented", settings_html)
        self.assertEqual(
            re.findall(r'data-theme-mode="([^"]+)"', settings_html),
            ["system", "light", "dark"],
        )
        self.assertEqual(len(re.findall(r'data-theme-mode="[^"]+"', self.index_html)), 3)

        self.assertNotIn(".theme-switcher", self.styles_css)
        self.assertNotIn(".theme-btn", self.styles_css)

    def test_fixed_evidence_tab_order_and_single_link_block(self) -> None:
        triage_tabs = re.search(
            r'<div id="evidenceTabList".*?</div>',
            self.index_html,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(triage_tabs)
        self.assertEqual(
            re.findall(r'data-evidence-tab="([^"]+)"', triage_tabs.group(0)),
            ["message", "headers", "scope"],
        )

        history_tabs = re.search(
            r'<div id="historyEvidenceTabList".*?</div>',
            self.index_html,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(history_tabs)
        self.assertEqual(
            re.findall(r'data-history-evidence-tab="([^"]+)"', history_tabs.group(0)),
            ["message", "headers", "scope"],
        )

        self.assertNotIn("tabList.appendChild", self.app_js)
        self.assertEqual(
            len(re.findall(r"(?<!function )buildStaticLinkCheckBlock\(", self.app_js)),
            1,
        )

    def test_wcag_tokens_focus_rings_and_zero_left_stripes_in_styles(self) -> None:
        self.assertNotIn("border-left: 3px solid", self.styles_css)
        self.assertNotIn("border-left-width: 3px", self.styles_css)
        self.assertNotIn("inset 3px 0 0", self.styles_css)
        self.assertNotIn("outline: 1px solid", self.styles_css)
        self.assertIn("outline: 2px solid var(--focus-outline);", self.styles_css)

        light_match = re.search(
            r'html\[data-theme="light"\]\s*\{(.*?)\n\}',
            self.styles_css,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(light_match)
        light_block = light_match.group(1)
        self.assertIn("--accent-on-orange: #11100F;", light_block)
        self.assertIn("--accent-orange-hover: #D45912;", light_block)
        self.assertIn("--accent-orange-text: #B84708;", light_block)
        self.assertIn("--semantic-amber: #945804;", light_block)
        self.assertIn("--shadow-card: none;", light_block)
        self.assertIn("--shadow-pill: none;", light_block)

        for violet in FORBIDDEN_VIOLET_HEXES:
            self.assertNotIn(violet, self.styles_css.lower())

    def test_extension_folder_in_chrome_setup_and_ipc_hygiene(self) -> None:
        chrome_setup_match = re.search(
            r'<div id="chromeSetupCard".*?</div>\s*</div>\s*</section>',
            self.index_html,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(chrome_setup_match)
        chrome_setup_html = chrome_setup_match.group(0)
        self.assertIn('id="btnOpenExtFolder"', chrome_setup_html)
        self.assertIn('id="chromeSetupFeedback"', chrome_setup_html)
        self.assertEqual(len(re.findall(r'id="btnOpenExtFolder"', self.index_html)), 1)

        self.assertNotIn("quitApp", self.preload_js)
        self.assertNotIn("signet:quitApp", self.main_js)
        self.assertIn("Open Streamlit Workbench (:8501)", self.main_js)
        self.assertNotIn("Open Part 2 Streamlit App (:8501)", self.main_js)

    def test_pre_ipc_placeholders_and_typography_hygiene(self) -> None:
        self.assertNotIn("0.80 / 0.50 / 0.00", self.index_html)
        self.assertIn("Loading operating thresholds…", self.index_html)
        self.assertNotIn("...", self.index_html)
        self.assertIn('id="extBridgeRecovery"', self.index_html)
        self.assertIn('id="logsPausedBadge"', self.index_html)
        self.assertIn(
            'title="Includes app, python, browser, and Streamlit events"',
            self.index_html,
        )
        self.assertIn('"Stop Streamlit"', self.app_js)
        self.assertIn("createVerdictStatusIcon", self.app_js)
        self.assertIn("createCheckStatusIcon", self.app_js)
        # Clear Triage resets right-hand result panel cleanly back to Standby without wiping History
        reset_fn_match = re.search(
            r"function resetTriageResultToStandby\(\)\s*\{.*?\n  \}",
            self.app_js,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(reset_fn_match)
        reset_body = reset_fn_match.group(0)
        self.assertIn("state.triageRunId += 1;", reset_body)
        self.assertIn("state.commentaryRunId += 1;", reset_body)
        self.assertIn("state.currentAnalysis = null;", reset_body)
        self.assertIn("state.currentAnalysisCommentary = null;", reset_body)
        self.assertIn("triageResult.hidden = true;", reset_body)
        self.assertIn("triageEmpty.hidden = false;", reset_body)
        self.assertNotIn("historyEntries", reset_body)
        clear_btn_match = re.search(
            r'byId\("btnClearInput"\)\.addEventListener\("click",\s*\(\)\s*=>\s*\{.*?\n    \}\);',
            self.app_js,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(clear_btn_match)
        self.assertIn("resetTriageResultToStandby();", clear_btn_match.group(0))
        clear_eml_match = re.search(
            r'byId\("btnClearEml"\)\.addEventListener\("click",\s*\(\)\s*=>\s*\{.*?\n    \}\);',
            self.app_js,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(clear_eml_match)
        self.assertIn("resetTriageResultToStandby();", clear_eml_match.group(0))

    def test_borderline_review_fixture_uses_verified_abstention_text(self) -> None:
        fixture_match = re.search(
            r'Object\.freeze\(\{\s*id:\s*"borderline-review".*?\}\),',
            self.app_js,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(fixture_match)
        fixture_block = fixture_match.group(0)
        self.assertIn('label: "Borderline message (manual review)"', fixture_block)
        self.assertIn('meta: "Short ambiguous billing note"', fixture_block)
        self.assertIn('mode: "paste"', fixture_block)
        self.assertIn('subject: "Schedule and billing note"', fixture_block)
        self.assertIn(
            'Please confirm the change to your account before Thursday.',
            fixture_block,
        )
        self.assertNotIn(
            "Following up on the vendor form we discussed last week",
            self.app_js,
        )

    def test_desktop_renderer_stale_verdict_resets_runtime(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node runtime not found on PATH")

        js = r"""
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const appJsPath = process.argv[1];
const APP_SRC = fs.readFileSync(appJsPath, "utf8");

function makeEl(tag = "div", id = "") {
  const classes = new Set();
  const listeners = new Map();
  const attrs = id ? { id } : {};
  const el = {
    tagName: tag.toUpperCase(),
    id,
    value: "",
    textContent: "",
    hidden: false,
    disabled: false,
    checked: false,
    title: "",
    type: "",
    tabIndex: 0,
    scrollTop: 0,
    scrollHeight: 0,
    clientHeight: 0,
    dataset: {},
    style: {},
    children: [],
    parentElement: null,
    get firstChild() { return this.children[0] || null; },
    get className() { return Array.from(classes).join(" "); },
    set className(v) { classes.clear(); String(v || "").split(/\s+/).filter(Boolean).forEach((c) => classes.add(c)); },
    classList: {
      add(...xs) { xs.forEach((x) => classes.add(x)); },
      remove(...xs) { xs.forEach((x) => classes.delete(x)); },
      toggle(x, f) { const want = f === undefined ? !classes.has(x) : Boolean(f); if (want) classes.add(x); else classes.delete(x); return want; },
      contains(x) { return classes.has(x); }
    },
    setAttribute(k, v) { attrs[k] = String(v); },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null; },
    removeAttribute(k) { delete attrs[k]; },
    appendChild(c) { if (c && typeof c === "object") c.parentElement = this; this.children.push(c); return c; },
    removeChild(c) { const idx = this.children.indexOf(c); if (idx >= 0) this.children.splice(idx, 1); return c; },
    replaceChildren(...cs) { this.children = [...cs]; },
    contains(other) { return other === this || this.children.includes(other); },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    focus() {},
    scrollIntoView() {},
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    async trigger(type, ev = {}) {
      for (const fn of (listeners.get(type) || [])) {
        await fn(ev);
      }
    }
  };
  return el;
}

const idMap = new Map();
function byId(id) {
  if (!idMap.has(id)) idMap.set(id, makeEl("div", id));
  return idMap.get(id);
}

byId("triageResult").hidden = true;
byId("triageEmpty").hidden = false;
byId("triageError").hidden = true;
byId("emlInputPanel").hidden = true;
byId("emlFileInfo").hidden = true;
byId("chkCommentary").checked = false;

const sampleResponse = {
  analysis_id: "desk-run-1",
  classification_sha256: "c".repeat(64),
  classification: {
    verdict: "phishing with higher AI-text resemblance",
    display_verdict: "phishing with higher AI-text resemblance",
    confidence: 0.99,
    overall_phishing_probability: 0.99,
    phishing_subclass_margin: 0.97,
    trained: true,
    temperature: 1.2,
    legitimate_threshold: 0.8,
    phishing_threshold: 0.5,
    subclass_margin_threshold: 0.0,
    decision_reason: "phishing_threshold_and_subclass_margin_met",
    latency_ms: 15,
    probabilities: {
      "legitimate email": 0.01,
      "phishing with lower AI-text resemblance": 0.01,
      "phishing with higher AI-text resemblance": 0.98
    }
  },
  evidence: { source: "text", subject: "Subj", body_text: "Body" },
  caveats: []
};

const copiedSummaries = [];
let nextPickEmlResult = null;
let pickEmlShouldReject = false;

const apiMock = {
  getState: async () => ({
    platform: "linux",
    bridgeStatus: "ready",
    port: 8511,
    health: {
      trained: true,
      temperature: 1.2,
      legitimate_threshold: 0.8,
      phishing_threshold: 0.5,
      subclass_margin_threshold: 0.0
    },
    settings: { themeMode: "system", closeToTray: false, commentaryModel: "auto", defaultCommentary: false }
  }),
  getTheme: async () => ({ mode: "system", resolved: "dark" }),
  health: async () => ({ ok: true, health: { trained: true } }),
  classifyText: async () => sampleResponse,
  classifyEml: async () => ({ ...sampleResponse, evidence: { source: "eml", subject: "EmlSubj", body_text: "EmlBody" } }),
  pickEmlFile: async () => {
    if (pickEmlShouldReject) throw new Error("Picker failure");
    return nextPickEmlResult;
  },
  getHistory: async () => ({ ok: true, entries: [], revision: 1 }),
  getLogs: async () => ({ ok: true, entries: [] }),
  copyText: async (text) => { copiedSummaries.push(text); return { ok: true }; },
  onThemeChanged: () => () => {},
  onLogEntry: () => () => {},
  onBridgeState: () => () => {},
  onTaskOutput: () => () => {}
};

const doc = {
  readyState: "complete",
  visibilityState: "visible",
  activeElement: null,
  documentElement: makeEl("html"),
  getElementById: (id) => byId(id),
  createElement: (tag) => makeEl(tag),
  createElementNS: (_ns, tag) => makeEl(tag),
  createTextNode: (t) => ({ textContent: String(t) }),
  querySelectorAll: () => [],
  querySelector: () => null,
  addEventListener: () => {}
};

const win = {
  signet: apiMock,
  localStorage: { getItem: () => null, setItem: () => {} },
  matchMedia: () => ({ matches: false, addEventListener: () => {} }),
  setTimeout: () => 1,
  clearTimeout: () => {},
  setInterval: () => 1,
  clearInterval: () => {},
  addEventListener: () => {},
  btoa: (s) => Buffer.from(s, "binary").toString("base64")
};

const ctx = vm.createContext({
  window: win,
  document: doc,
  navigator: { clipboard: { writeText: async () => {} } },
  localStorage: win.localStorage,
  TextEncoder,
  Uint8Array,
  btoa: win.btoa,
  setTimeout: win.setTimeout,
  clearTimeout: win.clearTimeout,
  setInterval: win.setInterval,
  clearInterval: win.clearInterval
});

vm.runInContext(APP_SRC, ctx);

(async () => {
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));

  async function runPasteAnalysis() {
    await byId("modePasteBtn").trigger("click");
    byId("subjectInput").value = "Invoice notice";
    byId("bodyInput").value = "Please review urgent payment instructions.";
    await byId("bodyInput").trigger("input");
    await byId("btnAnalyse").trigger("click");
    await new Promise((r) => setImmediate(r));
  }

  async function runEmlAnalysis(filename = "one.eml") {
    await byId("modeEmlBtn").trigger("click");
    nextPickEmlResult = { filename, size: 120, eml_base64: Buffer.from("From: a@example.test\r\n\r\nHi").toString("base64") };
    pickEmlShouldReject = false;
    await byId("emlDropzone").trigger("click");
    await new Promise((r) => setImmediate(r));
    await byId("btnAnalyse").trigger("click");
    await new Promise((r) => setImmediate(r));
  }

  // 1. Baseline paste analysis shows result and allows copy
  await runPasteAnalysis();
  const baselineResultVisible = !byId("triageResult").hidden && byId("triageEmpty").hidden;
  await byId("btnCopyTriageSummary").trigger("click");
  const copiesBaseline = copiedSummaries.length;

  // 2. Manual edit on #subjectInput resets to Standby and blocks copy
  byId("subjectInput").value = "Edited subject";
  await byId("subjectInput").trigger("input");
  const afterSubjectEditStandby = byId("triageResult").hidden && !byId("triageEmpty").hidden && byId("btnCopyTriageSummary").disabled;
  await byId("btnCopyTriageSummary").trigger("click");
  const copiesAfterSubjectEdit = copiedSummaries.length;

  // 3. Manual edit on #bodyInput resets to Standby
  await runPasteAnalysis();
  byId("bodyInput").value = "Edited body text";
  await byId("bodyInput").trigger("input");
  const afterBodyEditStandby = byId("triageResult").hidden && !byId("triageEmpty").hidden && byId("btnCopyTriageSummary").disabled;

  // 4. Switching Paste -> .eml resets to Standby
  await runPasteAnalysis();
  await byId("modeEmlBtn").trigger("click");
  const afterSwitchToEmlStandby = byId("triageResult").hidden && !byId("triageEmpty").hidden;

  // 5. Switching .eml -> Paste resets to Standby
  await runEmlAnalysis("first.eml");
  const emlResultVisible = !byId("triageResult").hidden;
  await byId("modePasteBtn").trigger("click");
  const afterSwitchToPasteStandby = byId("triageResult").hidden && !byId("triageEmpty").hidden;

  // 6. Picking a new valid .eml via handleBrowseEml resets prior verdict to Standby
  await runEmlAnalysis("first.eml");
  nextPickEmlResult = { filename: "second.eml", size: 140, eml_base64: Buffer.from("From: b@example.test\r\n\r\nHello").toString("base64") };
  await byId("emlDropzone").trigger("click");
  await new Promise((r) => setImmediate(r));
  const afterPickNewEmlStandby = byId("triageResult").hidden && !byId("triageEmpty").hidden && byId("emlFileName").textContent === "second.eml";

  // 7. Picking an invalid .eml (error response) resets prior verdict & clears loaded EML
  await runEmlAnalysis("valid.eml");
  nextPickEmlResult = { error: "Selected .eml exceeds 5 MB limit." };
  await byId("emlDropzone").trigger("click");
  await new Promise((r) => setImmediate(r));
  const afterPickInvalidEmlStandby = byId("triageResult").hidden && !byId("triageEmpty").hidden && byId("emlFileInfo").hidden && !byId("triageError").hidden;

  // 8. Dropping a new valid .eml resets prior verdict to Standby
  await runEmlAnalysis("before-drop.eml");
  const validDroppedFile = {
    name: "dropped.eml",
    size: 42,
    arrayBuffer: async () => Uint8Array.from(Buffer.from("From: c@example.test\r\n\r\nDropped")).buffer
  };
  await byId("emlDropzone").trigger("drop", {
    preventDefault() {},
    stopPropagation() {},
    dataTransfer: { files: [validDroppedFile] }
  });
  await new Promise((r) => setImmediate(r));
  const afterDropValidEmlStandby = byId("triageResult").hidden && !byId("triageEmpty").hidden && byId("emlFileName").textContent === "dropped.eml";

  // 9. Dropping an invalid non-.eml file resets prior verdict & clears loaded EML
  await runEmlAnalysis("before-bad-drop.eml");
  await byId("emlDropzone").trigger("drop", {
    preventDefault() {},
    stopPropagation() {},
    dataTransfer: { files: [{ name: "notes.txt", size: 12 }] }
  });
  await new Promise((r) => setImmediate(r));
  const afterDropInvalidFileStandby = byId("triageResult").hidden && !byId("triageEmpty").hidden && byId("emlFileInfo").hidden && !byId("triageError").hidden;

  process.stdout.write(JSON.stringify({
    baselineResultVisible,
    copiesBaseline,
    afterSubjectEditStandby,
    copiesAfterSubjectEdit,
    afterBodyEditStandby,
    afterSwitchToEmlStandby,
    emlResultVisible,
    afterSwitchToPasteStandby,
    afterPickNewEmlStandby,
    afterPickInvalidEmlStandby,
    afterDropValidEmlStandby,
    afterDropInvalidFileStandby,
  }));
})();
"""
        proc = subprocess.run(
            [node_bin, "-e", js, str(DESKTOP_DIR / "renderer" / "app.js")],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"Node desktop renderer test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )
        res = json.loads(proc.stdout)
        self.assertTrue(res["baselineResultVisible"])
        self.assertEqual(res["copiesBaseline"], 1)
        self.assertTrue(res["afterSubjectEditStandby"])
        self.assertEqual(res["copiesAfterSubjectEdit"], 1)
        self.assertTrue(res["afterBodyEditStandby"])
        self.assertTrue(res["afterSwitchToEmlStandby"])
        self.assertTrue(res["emlResultVisible"])
        self.assertTrue(res["afterSwitchToPasteStandby"])
        self.assertTrue(res["afterPickNewEmlStandby"])
        self.assertTrue(res["afterPickInvalidEmlStandby"])
        self.assertTrue(res["afterDropValidEmlStandby"])
        self.assertTrue(res["afterDropInvalidFileStandby"])

    def test_desktop_renderer_unsupported_non_english_script_verdict_and_summary_runtime(
        self,
    ) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node runtime not found on PATH")

        js = r"""
"use strict";
const fs = require("node:fs");
const vm = require("node:vm");

const appJsPath = process.argv[1];
const APP_SRC = fs.readFileSync(appJsPath, "utf8");

function makeEl(tag = "div", id = "") {
  const classes = new Set();
  const listeners = new Map();
  const attrs = id ? { id } : {};
  return {
    tagName: tag.toUpperCase(),
    id,
    value: "",
    textContent: "",
    hidden: false,
    disabled: false,
    checked: false,
    title: "",
    type: "",
    tabIndex: 0,
    scrollTop: 0,
    scrollHeight: 0,
    clientHeight: 0,
    dataset: {},
    style: {},
    children: [],
    parentElement: null,
    get firstChild() { return this.children[0] || null; },
    get className() { return Array.from(classes).join(" "); },
    set className(v) { classes.clear(); String(v || "").split(/\s+/).filter(Boolean).forEach((c) => classes.add(c)); },
    classList: {
      add(...xs) { xs.forEach((x) => classes.add(x)); },
      remove(...xs) { xs.forEach((x) => classes.delete(x)); },
      toggle(x, f) { const want = f === undefined ? !classes.has(x) : Boolean(f); if (want) classes.add(x); else classes.delete(x); return want; },
      contains(x) { return classes.has(x); }
    },
    setAttribute(k, v) { attrs[k] = String(v); },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null; },
    removeAttribute(k) { delete attrs[k]; },
    appendChild(c) { if (c && typeof c === "object") c.parentElement = this; this.children.push(c); return c; },
    removeChild(c) { const idx = this.children.indexOf(c); if (idx >= 0) this.children.splice(idx, 1); return c; },
    replaceChildren(...cs) { this.children = [...cs]; },
    contains(other) { return other === this || this.children.includes(other); },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    focus() {},
    scrollIntoView() {},
    addEventListener(type, fn) { if (!listeners.has(type)) listeners.set(type, []); listeners.get(type).push(fn); },
    async trigger(type, ev = {}) { for (const fn of (listeners.get(type) || [])) await fn(ev); }
  };
}

const idMap = new Map();
const byId = (id) => { if (!idMap.has(id)) idMap.set(id, makeEl("div", id)); return idMap.get(id); };
byId("triageResult").hidden = true;
byId("triageEmpty").hidden = false;
byId("chkCommentary").checked = false;

const copied = [];
const nonLatinResp = {
  analysis_id: "desk-nonlatin-1",
  classification_sha256: "e".repeat(64),
  classification: {
    verdict: "uncertain/manual review",
    display_verdict: "uncertain/manual review",
    confidence: 0.97,
    overall_phishing_probability: 0.97,
    phishing_subclass_margin: 0.95,
    trained: true,
    temperature: 1.2,
    legitimate_threshold: 0.8,
    phishing_threshold: 0.5,
    subclass_margin_threshold: 0.0,
    decision_reason: "unsupported_non_english_script",
    latency_ms: 14,
    probabilities: {
      "legitimate email": 0.03,
      "phishing with lower AI-text resemblance": 0.96,
      "phishing with higher AI-text resemblance": 0.01
    }
  },
  evidence: { source: "text", subject: "会议通知", body_text: "请于周四参加团队季度评审会议。" },
  caveats: []
};

const win = {
  signet: {
    getState: async () => ({
      platform: "linux",
      bridgeStatus: "ready",
      port: 8511,
      health: { trained: true, temperature: 1.2, legitimate_threshold: 0.8, phishing_threshold: 0.5, subclass_margin_threshold: 0.0 },
      settings: { themeMode: "system", closeToTray: false, commentaryModel: "auto", defaultCommentary: false }
    }),
    getTheme: async () => ({ mode: "system", resolved: "dark" }),
    health: async () => ({ ok: true, health: { trained: true } }),
    classifyText: async () => nonLatinResp,
    getHistory: async () => ({ ok: true, entries: [], revision: 1 }),
    getLogs: async () => ({ ok: true, entries: [] }),
    copyText: async (text) => { copied.push(text); return { ok: true }; },
    onThemeChanged: () => () => {},
    onLogEntry: () => () => {},
    onBridgeState: () => () => {},
    onTaskOutput: () => () => {}
  },
  localStorage: { getItem: () => null, setItem: () => {} },
  matchMedia: () => ({ matches: false, addEventListener: () => {} }),
  setTimeout: () => 1,
  clearTimeout: () => {},
  setInterval: () => 1,
  clearInterval: () => {},
  addEventListener: () => {},
  btoa: (s) => Buffer.from(s, "binary").toString("base64")
};

const ctx = vm.createContext({
  window: win,
  document: {
    readyState: "complete",
    visibilityState: "visible",
    activeElement: null,
    documentElement: makeEl("html"),
    getElementById: byId,
    createElement: (tag) => makeEl(tag),
    createElementNS: (_ns, tag) => makeEl(tag),
    createTextNode: (t) => ({ textContent: String(t) }),
    querySelectorAll: () => [],
    querySelector: () => null,
    addEventListener: () => {}
  },
  navigator: { clipboard: { writeText: async () => {} } },
  localStorage: win.localStorage,
  TextEncoder,
  Uint8Array,
  btoa: win.btoa,
  setTimeout: win.setTimeout,
  clearTimeout: win.clearTimeout,
  setInterval: win.setInterval,
  clearInterval: win.clearInterval
});

vm.runInContext(APP_SRC, ctx);

(async () => {
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  byId("subjectInput").value = "会议通知";
  byId("bodyInput").value = "请于周四参加团队季度评审会议。";
  await byId("bodyInput").trigger("input");
  await byId("btnAnalyse").trigger("click");
  await new Promise((r) => setImmediate(r));
  await byId("btnCopyTriageSummary").trigger("click");
  process.stdout.write(JSON.stringify({
    subcopy: byId("verdictSubcopy").textContent,
    subcopyHidden: byId("verdictSubcopy").hidden,
    summary: copied[0] || ""
  }));
})();
"""
        proc = subprocess.run(
            [node_bin, "-e", js, str(DESKTOP_DIR / "renderer" / "app.js")],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"Node non-Latin desktop test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )
        res = json.loads(proc.stdout)
        expected_subcopy = (
            "Predominantly non-Latin script was detected. "
            "The classifier is trained on English emails only, so this message "
            "was routed to manual review without forcing a label."
        )
        self.assertFalse(res["subcopyHidden"])
        self.assertEqual(res["subcopy"], expected_subcopy)
        self.assertNotIn("Neither the legitimate threshold", res["subcopy"])
        self.assertIn(
            "Abstention reason: predominantly non-Latin script detected (English-only classifier)",
            res["summary"],
        )

    def test_desktop_electron_version_and_package_lock_integrity(self) -> None:
        pkg_path = DESKTOP_DIR / "package.json"
        lock_path = DESKTOP_DIR / "package-lock.json"
        self.assertTrue(pkg_path.is_file())
        self.assertTrue(lock_path.is_file(), "Missing system/desktop/package-lock.json")

        pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
        lock = json.loads(lock_path.read_text(encoding="utf-8"))

        electron_spec = str(pkg.get("devDependencies", {}).get("electron", ""))
        m_spec = re.match(r"^\^?(\d+)\.(\d+)\.(\d+)$", electron_spec)
        self.assertIsNotNone(m_spec, f"Unexpected electron version spec: {electron_spec!r}")
        spec_major = int(m_spec.group(1))
        self.assertGreaterEqual(
            spec_major,
            43,
            f"Electron major {spec_major} must be an upstream-supported release (>=43, not EOL 35).",
        )

        self.assertGreaterEqual(int(lock.get("lockfileVersion", 0)), 3)
        self.assertEqual(lock.get("name"), pkg.get("name"))
        self.assertEqual(lock.get("version"), pkg.get("version"))
        packages = lock.get("packages", {})
        self.assertIn("node_modules/electron", packages)
        self.assertIn("node_modules/electron-builder", packages)
        locked_electron = str(packages["node_modules/electron"].get("version", ""))
        m_locked = re.match(r"^(\d+)\.(\d+)\.(\d+)$", locked_electron)
        self.assertIsNotNone(m_locked, f"Unexpected locked electron version: {locked_electron!r}")
        self.assertEqual(int(m_locked.group(1)), spec_major)

        # Ensure lockfile contains no pairing tokens or secret keys
        def _has_secret_key(obj) -> bool:
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if isinstance(k, str) and k.lower() == "token":
                        return True
                    if _has_secret_key(v):
                        return True
            elif isinstance(obj, list):
                return any(_has_secret_key(item) for item in obj)
            elif isinstance(obj, str):
                return obj.startswith(("SIGNET1:", "FYP1:"))
            return False

        self.assertFalse(_has_secret_key(lock))
        gitignore_text = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertIn("system/desktop/node_modules/", gitignore_text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
