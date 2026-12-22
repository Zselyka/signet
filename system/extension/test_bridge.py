# -*- coding: utf-8 -*-
"""Security, schema, verdict-invariance and MV3 tests for system/extension/."""
from __future__ import annotations

from dataclasses import dataclass
import http.client
import json
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import unittest

_EXT_DIR = Path(__file__).resolve().parent
_SRC_DIR = _EXT_DIR.parent / "src"
for _p in (str(_EXT_DIR), str(_SRC_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import bridge  # noqa: E402
from email_input import InputValidationError, from_pasted_text  # noqa: E402

VALID_EXT_ID = "a" * 32
OTHER_EXT_ID = "b" * 32
VALID_ORIGIN = f"chrome-extension://{VALID_EXT_ID}"
OTHER_ORIGIN = f"chrome-extension://{OTHER_EXT_ID}"
VALID_TOKEN = "T" * 40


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
    latency_ms: float = 14.2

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


class FakePipeline:
    """Fast deterministic fake pipeline requiring no weights or Ollama."""

    def __init__(
        self,
        *,
        classification_factory=None,
        explain_handler=None,
    ):
        self.classifier = FakeClassifierMeta()
        self.commentary_model = "llama3.1:8b"
        self.last_combined_text: str | None = None
        self.last_evidence = None
        self._classification_factory = classification_factory or self._default_classification
        self._explain_handler = explain_handler or self._default_explain

    @staticmethod
    def _default_classification(_evidence) -> FakeClassification:
        return FakeClassification(
            probabilities={
                bridge.LEGITIMATE_LABEL: 0.04,
                bridge.LOWER_RESEMBLANCE_LABEL: 0.14,
                bridge.HIGHER_RESEMBLANCE_LABEL: 0.82,
            },
            verdict=bridge.HIGHER_RESEMBLANCE_LABEL,
            confidence=0.96,
            overall_phishing_probability=0.96,
            phishing_subclass_margin=0.7083,
            trained=True,
            temperature=1.20,
            legitimate_threshold=0.80,
            phishing_threshold=0.50,
            subclass_margin_threshold=0.00,
            decision_reason="phishing_threshold_and_subclass_margin_met",
            latency_ms=11.4,
        )

    @staticmethod
    def _default_explain(_result: FakeAnalysisResult) -> FakeCommentary:
        return FakeCommentary(
            text=(
                "The subject uses urgency-related wording. "
                "The body includes payment-related wording. "
                "Check payment details through a trusted contact before making any payment."
            ),
            refused=False,
            model="llama3.1:8b",
            latency_s=1.25,
            tokens_per_s=18.5,
            error=None,
        )

    def analyse_text(self, text: str, with_commentary: bool = False) -> FakeAnalysisResult:
        assert with_commentary is False, "Bridge stage 1 must never invoke commentary."
        self.last_combined_text = text
        evidence = from_pasted_text(text)
        self.last_evidence = evidence
        return FakeAnalysisResult(
            evidence=evidence,
            classification=self._classification_factory(evidence),
            commentary=None,
        )

    def explain(self, result: FakeAnalysisResult) -> FakeCommentary:
        return self._explain_handler(result)


class _RunningBridge:
    """Context manager running BridgeServer on an ephemeral 127.0.0.1 port."""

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
    include_default_host: bool = True,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        hdrs = dict(headers or {})
        if include_default_host and not any(k.lower() == "host" for k in hdrs):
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


class ValidationUnitTests(unittest.TestCase):
    def test_non_loopback_bind_hosts_refused(self) -> None:
        for bad_host in ("0.0.0.0", "192.168.1.5", "example.com", "localhost", "::1", "", "127.0.0.1 "):
            with self.subTest(bad_host=bad_host):
                with self.assertRaises(ValueError):
                    bridge.validate_bind_host(bad_host)
        self.assertEqual(bridge.validate_bind_host("127.0.0.1"), "127.0.0.1")

    def test_short_or_malformed_token_refused(self) -> None:
        for bad_token in ("", "short", "a" * 31, "a" * 32 + "\n", "a" * 16 + " " + "b" * 16):
            with self.subTest(bad_token=repr(bad_token)):
                with self.assertRaises(ValueError):
                    bridge.validate_token(bad_token)
        self.assertEqual(bridge.validate_token(VALID_TOKEN), VALID_TOKEN)

    def test_malformed_extension_id_refused(self) -> None:
        bad_ids = (
            "",
            "a" * 31,
            "a" * 33,
            "A" * 32,
            "q" * 32,
            "1" * 32,
            "a" * 32 + "\n",
            "chrome-extension://" + "a" * 32,
        )
        for bad_id in bad_ids:
            with self.subTest(bad_id=repr(bad_id)):
                with self.assertRaises(ValueError):
                    bridge.validate_extension_id(bad_id)
        self.assertEqual(bridge.validate_extension_id(VALID_EXT_ID), VALID_EXT_ID)

    def test_port_validation_and_request_timeout(self) -> None:
        self.assertEqual(bridge.validate_port(0, allow_ephemeral=True), 0)
        self.assertEqual(bridge.validate_port(8511, allow_ephemeral=False), 8511)
        for bad_port in (-1, 0, 80, 1023, 65536, True):
            with self.subTest(bad_port=bad_port):
                with self.assertRaises(ValueError):
                    bridge.validate_port(bad_port, allow_ephemeral=False)
        self.assertEqual(bridge.BridgeRequestHandler.timeout, 30)


class BridgeSecurityHttpTests(unittest.TestCase):
    def _assert_defensive_headers(self, headers: dict[str, str]) -> None:
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(headers.get("cache-control"), "no-store")
        self.assertEqual(headers.get("referrer-policy"), "no-referrer")

    def test_spoofed_or_missing_host_header_rejected_403(self) -> None:
        with _RunningBridge(token=VALID_TOKEN, pipeline=FakePipeline()) as srv:
            port = srv.server_port
            bad_hosts = [
                f"evil.example:{port}",
                f"localhost:{port}",
                "127.0.0.1:9999",
                "127.0.0.1",
            ]
            for bad_host in bad_hosts:
                with self.subTest(bad_host=bad_host):
                    status, hdrs, _ = _request(
                        port,
                        "GET",
                        "/api/v1/health",
                        headers={
                            "Host": bad_host,
                            "Origin": VALID_ORIGIN,
                            "X-FYP-Token": VALID_TOKEN,
                        },
                        include_default_host=False,
                    )
                    self.assertEqual(status, 403)
                    self.assertNotIn("access-control-allow-origin", hdrs)
                    self._assert_defensive_headers(hdrs)

            # Raw HTTP/1.1 request completely omitting Host header
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                raw_req = (
                    "GET /api/v1/health HTTP/1.1\r\n"
                    f"Origin: {VALID_ORIGIN}\r\n"
                    f"X-FYP-Token: {VALID_TOKEN}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                sock.sendall(raw_req)
                raw_resp = b""
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    raw_resp += chunk
            self.assertTrue(raw_resp.startswith(b"HTTP/1.1 403 "))
            self.assertNotIn(b"Access-Control-Allow-Origin", raw_resp)

    def test_web_origins_rejected_on_get_post_and_options_without_cors(self) -> None:
        with _RunningBridge(token=VALID_TOKEN, pipeline=FakePipeline()) as srv:
            port = srv.server_port
            bad_origins = [
                "https://evil.example",
                "http://localhost:3000",
                "http://127.0.0.1:8501",
                "file://",
                "null",
                "chrome-extension://short",
                "chrome-extension://" + "z" * 32,
                None,
            ]
            body = json.dumps({"subject": "Hello", "body_text": "Test"}).encode("utf-8")
            method_targets = (
                ("GET", "/api/v1/health", None),
                ("POST", "/api/v1/classify", body),
                ("OPTIONS", "/api/v1/classify", None),
            )
            for bad_origin in bad_origins:
                for method, path, payload in method_targets:
                    with self.subTest(origin=bad_origin, method=method, path=path):
                        hdrs = {"X-FYP-Token": VALID_TOKEN}
                        if payload is not None:
                            hdrs["Content-Type"] = "application/json"
                            hdrs["Content-Length"] = str(len(payload))
                        if bad_origin is not None:
                            hdrs["Origin"] = bad_origin
                        status, resp_hdrs, _ = _request(
                            port,
                            method,
                            path,
                            headers=hdrs,
                            body=payload,
                        )
                        self.assertEqual(status, 403)
                        self.assertNotIn("access-control-allow-origin", resp_hdrs)
                        self.assertNotIn("access-control-allow-methods", resp_hdrs)
                        self._assert_defensive_headers(resp_hdrs)

            # Valid OPTIONS preflight returns 204 with exact CORS headers
            status, resp_hdrs, raw = _request(
                port,
                "OPTIONS",
                "/api/v1/classify",
                headers={"Origin": VALID_ORIGIN},
            )
            self.assertEqual(status, 204)
            self.assertEqual(raw, b"")
            self.assertEqual(resp_hdrs.get("access-control-allow-origin"), VALID_ORIGIN)
            self.assertEqual(resp_hdrs.get("vary"), "Origin")
            self.assertEqual(resp_hdrs.get("access-control-allow-methods"), "GET, POST, OPTIONS")
            self.assertEqual(
                resp_hdrs.get("access-control-allow-headers"),
                "Content-Type, X-FYP-Token",
            )
            self.assertEqual(resp_hdrs.get("access-control-max-age"), "600")
            self._assert_defensive_headers(resp_hdrs)

    def test_pinned_extension_id_enforced(self) -> None:
        with _RunningBridge(
            token=VALID_TOKEN,
            allowed_extension_id=VALID_EXT_ID,
            pipeline=FakePipeline(),
        ) as srv:
            port = srv.server_port
            status_ok, hdrs_ok, raw_ok = _request(
                port,
                "GET",
                "/api/v1/health",
                headers={"Origin": VALID_ORIGIN, "X-FYP-Token": VALID_TOKEN},
            )
            self.assertEqual(status_ok, 200)
            self.assertEqual(hdrs_ok.get("access-control-allow-origin"), VALID_ORIGIN)
            health = json.loads(raw_ok.decode("utf-8"))
            self.assertTrue(health["pinned_extension_id"])

            status_rej, hdrs_rej, _ = _request(
                port,
                "GET",
                "/api/v1/health",
                headers={"Origin": OTHER_ORIGIN, "X-FYP-Token": VALID_TOKEN},
            )
            self.assertEqual(status_rej, 403)
            self.assertNotIn("access-control-allow-origin", hdrs_rej)

            status_opt_rej, hdrs_opt_rej, _ = _request(
                port,
                "OPTIONS",
                "/api/v1/classify",
                headers={"Origin": OTHER_ORIGIN},
            )
            self.assertEqual(status_opt_rej, 403)
            self.assertNotIn("access-control-allow-origin", hdrs_opt_rej)

    def test_missing_or_wrong_token_rejected_401_on_all_routes(self) -> None:
        with _RunningBridge(token=VALID_TOKEN, pipeline=FakePipeline()) as srv:
            port = srv.server_port
            body = json.dumps({"subject": "Hi", "body_text": "Body"}).encode("utf-8")
            cases = [
                ("GET", "/api/v1/health", None),
                ("POST", "/api/v1/health", b"{}"),
                ("POST", "/api/v1/classify", body),
                ("POST", "/api/v1/commentary", json.dumps({"analysis_id": "abc"}).encode("utf-8")),
            ]
            for method, path, payload in cases:
                for token_val in (None, "", "wrong-token-" + "x" * 30):
                    with self.subTest(method=method, path=path, token=token_val):
                        hdrs = {"Origin": VALID_ORIGIN}
                        if payload is not None:
                            hdrs["Content-Type"] = "application/json"
                            hdrs["Content-Length"] = str(len(payload))
                        if token_val is not None:
                            hdrs["X-FYP-Token"] = token_val
                        status, resp_hdrs, _ = _request(
                            port,
                            method,
                            path,
                            headers=hdrs,
                            body=payload,
                        )
                        self.assertEqual(status, 401)
                        self._assert_defensive_headers(resp_hdrs)

    def test_payload_size_content_type_and_schema_validation(self) -> None:
        with _RunningBridge(token=VALID_TOKEN, pipeline=FakePipeline()) as srv:
            port = srv.server_port
            base_hdrs = {"Origin": VALID_ORIGIN, "X-FYP-Token": VALID_TOKEN}

            # 1. Oversized Content-Length rejected with 413 before reading body
            status, hdrs, _ = _request(
                port,
                "POST",
                "/api/v1/classify",
                headers={
                    **base_hdrs,
                    "Content-Type": "application/json",
                    "Content-Length": str(bridge.MAX_PAYLOAD_BYTES + 1),
                },
                body=b"",
            )
            self.assertEqual(status, 413)
            self._assert_defensive_headers(hdrs)

            # 2. Missing Content-Length rejected with 411
            status, _, _ = _request(
                port,
                "POST",
                "/api/v1/classify",
                headers={**base_hdrs, "Content-Type": "application/json"},
                body=None,
            )
            self.assertEqual(status, 411)

            # 3. Transfer-Encoding rejected with 400
            status, _, _ = _request(
                port,
                "POST",
                "/api/v1/classify",
                headers={
                    **base_hdrs,
                    "Content-Type": "application/json",
                    "Transfer-Encoding": "chunked",
                    "Content-Length": "2",
                },
                body=b"{}",
            )
            self.assertEqual(status, 400)

            # 4. Non-JSON Content-Type rejected with 415
            txt_body = b'{"subject":"Hi","body_text":"Body"}'
            status, _, _ = _request(
                port,
                "POST",
                "/api/v1/classify",
                headers={
                    **base_hdrs,
                    "Content-Type": "text/plain",
                    "Content-Length": str(len(txt_body)),
                },
                body=txt_body,
            )
            self.assertEqual(status, 415)

            # 5. Bad JSON / unknown keys / non-string fields / empty input -> 400
            bad_bodies = [
                b"\xff\xfe",
                b"{not json",
                b'["not", "object"]',
                json.dumps({"subject": "Hi", "extra": "nope"}).encode("utf-8"),
                json.dumps({"subject": 123, "body_text": "Body"}).encode("utf-8"),
                json.dumps({"subject": "Hi", "body_text": ["list"]}).encode("utf-8"),
                json.dumps({"subject": "   ", "body_text": "\n"}).encode("utf-8"),
                json.dumps({}).encode("utf-8"),
            ]
            for raw in bad_bodies:
                with self.subTest(raw=raw[:40]):
                    status, _, _ = _request(
                        port,
                        "POST",
                        "/api/v1/classify",
                        headers={
                            **base_hdrs,
                            "Content-Type": "application/json",
                            "Content-Length": str(len(raw)),
                        },
                        body=raw,
                    )
                    self.assertEqual(status, 400)

            # 6. Unknown key on /api/v1/commentary -> 400
            bad_cm = json.dumps({"analysis_id": "abc", "verdict": "legitimate email"}).encode("utf-8")
            status, _, _ = _request(
                port,
                "POST",
                "/api/v1/commentary",
                headers={
                    **base_hdrs,
                    "Content-Type": "application/json",
                    "Content-Length": str(len(bad_cm)),
                },
                body=bad_cm,
            )
            self.assertEqual(status, 400)

    def test_post_health_endpoint_contract(self) -> None:
        with _RunningBridge(
            token=VALID_TOKEN,
            allowed_extension_id=VALID_EXT_ID,
            pipeline=FakePipeline(),
        ) as srv:
            port = srv.server_port
            base_hdrs = {
                "Origin": VALID_ORIGIN,
                "X-FYP-Token": VALID_TOKEN,
                "Content-Type": "application/json",
            }

            # Valid empty JSON object -> 200
            empty_body = b"{}"
            s_ok, h_ok, raw_ok = _request(
                port,
                "POST",
                "/api/v1/health",
                headers={**base_hdrs, "Content-Length": str(len(empty_body))},
                body=empty_body,
            )
            self.assertEqual(s_ok, 200)
            self.assertEqual(h_ok.get("access-control-allow-origin"), VALID_ORIGIN)
            self._assert_defensive_headers(h_ok)
            health = json.loads(raw_ok.decode("utf-8"))
            self.assertEqual(health["status"], "ok")
            self.assertEqual(health["version"], "v1")
            self.assertTrue(health["trained"])
            self.assertTrue(health["pinned_extension_id"])
            self.assertAlmostEqual(health["temperature"], 1.20)
            self.assertAlmostEqual(health["legitimate_threshold"], 0.80)
            self.assertAlmostEqual(health["phishing_threshold"], 0.50)
            self.assertAlmostEqual(health["subclass_margin_threshold"], 0.00)

            # Unknown key -> 400
            extra_body = json.dumps({"x": 1}).encode("utf-8")
            s_bad, _, _ = _request(
                port,
                "POST",
                "/api/v1/health",
                headers={**base_hdrs, "Content-Length": str(len(extra_body))},
                body=extra_body,
            )
            self.assertEqual(s_bad, 400)

    def test_malformed_content_length_and_adversarial_json_rejected_cleanly(self) -> None:
        with _RunningBridge(token=VALID_TOKEN, pipeline=FakePipeline()) as srv:
            port = srv.server_port
            base_hdrs = {
                "Origin": VALID_ORIGIN,
                "X-FYP-Token": VALID_TOKEN,
                "Content-Type": "application/json",
            }

            # 1. Negative Content-Length -> 400
            s_neg, h_neg, _ = _request(
                port,
                "POST",
                "/api/v1/classify",
                headers={**base_hdrs, "Content-Length": "-5"},
                body=b"",
            )
            self.assertEqual(s_neg, 400)
            self._assert_defensive_headers(h_neg)

            # 2. Huge digit-string Content-Length (5000 digits) -> 413 without int() overflow
            s_huge, h_huge, _ = _request(
                port,
                "POST",
                "/api/v1/classify",
                headers={**base_hdrs, "Content-Length": "9" * 5000},
                body=b"",
            )
            self.assertEqual(s_huge, 413)
            self._assert_defensive_headers(h_huge)

            # 3. Duplicate Content-Length header via raw socket -> 400
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                raw_req = (
                    "POST /api/v1/classify HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"Origin: {VALID_ORIGIN}\r\n"
                    f"X-FYP-Token: {VALID_TOKEN}\r\n"
                    "Content-Type: application/json\r\n"
                    "Content-Length: 2\r\n"
                    "Content-Length: 2\r\n"
                    "Connection: close\r\n\r\n"
                    "{}"
                ).encode("ascii")
                sock.sendall(raw_req)
                raw_resp = b""
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    raw_resp += chunk
            self.assertTrue(raw_resp.startswith(b"HTTP/1.1 400 "))

            # 4. NaN / Infinity JSON constants and deeply nested JSON -> 400
            nested_json = (('{"a":' * 1500) + "1" + ("}" * 1500)).encode("ascii")
            adversarial_bodies = [
                b'{"subject": NaN, "body_text": "x"}',
                b'{"subject": Infinity, "body_text": "x"}',
                b'{"subject": -Infinity, "body_text": "x"}',
                nested_json,
            ]
            for raw in adversarial_bodies:
                with self.subTest(body_len=len(raw), prefix=raw[:24]):
                    s_adv, h_adv, _ = _request(
                        port,
                        "POST",
                        "/api/v1/classify",
                        headers={**base_hdrs, "Content-Length": str(len(raw))},
                        body=raw,
                    )
                    self.assertEqual(s_adv, 400)
                    self._assert_defensive_headers(h_adv)

    def test_unsupported_methods_and_query_string_rejected(self) -> None:
        with _RunningBridge(token=VALID_TOKEN, pipeline=FakePipeline()) as srv:
            port = srv.server_port
            hdrs = {"Origin": VALID_ORIGIN, "X-FYP-Token": VALID_TOKEN}

            # Query string on /api/v1/health rejected as unknown path (no token-in-URL)
            s_q, _, _ = _request(port, "GET", f"/api/v1/health?token={VALID_TOKEN}", headers=hdrs)
            self.assertEqual(s_q, 404)

            # Unsupported HTTP methods return 405 after Origin/Host check
            for method in ("PUT", "DELETE", "PATCH"):
                s_m, m_hdrs, _ = _request(port, method, "/api/v1/classify", headers=hdrs)
                self.assertEqual(s_m, 405)
                self.assertIn("GET", m_hdrs.get("allow", ""))
                self._assert_defensive_headers(m_hdrs)

            # RFC 9110 HEAD returns 405 (valid origin) and 403 (bad origin) with empty body
            s_head, head_hdrs, head_body = _request(port, "HEAD", "/api/v1/health", headers=hdrs)
            self.assertEqual(s_head, 405)
            self.assertEqual(head_body, b"")
            self.assertEqual(head_hdrs.get("content-length"), "0")
            self._assert_defensive_headers(head_hdrs)

            s_head_bad, head_bad_hdrs, head_bad_body = _request(
                port,
                "HEAD",
                "/api/v1/health",
                headers={"Origin": "https://evil.example", "X-FYP-Token": VALID_TOKEN},
            )
            self.assertEqual(s_head_bad, 403)
            self.assertEqual(head_bad_body, b"")
            self.assertNotIn("access-control-allow-origin", head_bad_hdrs)

            # Wrong method on valid endpoint
            s_wrong, _, _ = _request(port, "GET", "/api/v1/classify", headers=hdrs)
            self.assertEqual(s_wrong, 405)

            # Unknown path returns 404
            s_404, _, _ = _request(port, "GET", "/api/v1/does-not-exist", headers=hdrs)
            self.assertEqual(s_404, 404)


class BridgeWorkflowAndInvarianceTests(unittest.TestCase):
    def test_two_stage_classify_and_commentary_invariance(self) -> None:
        pipe = FakePipeline()
        with _RunningBridge(token=VALID_TOKEN, pipeline=pipe) as srv:
            port = srv.server_port
            base_hdrs = {
                "Origin": VALID_ORIGIN,
                "X-FYP-Token": VALID_TOKEN,
                "Content-Type": "application/json",
            }

            # Health endpoint
            h_status, h_hdrs, h_raw = _request(
                port,
                "GET",
                "/api/v1/health",
                headers={"Origin": VALID_ORIGIN, "X-FYP-Token": VALID_TOKEN},
            )
            self.assertEqual(h_status, 200)
            self.assertEqual(h_hdrs.get("x-content-type-options"), "nosniff")
            health = json.loads(h_raw.decode("utf-8"))
            self.assertEqual(health["status"], "ok")
            self.assertEqual(health["version"], "v1")
            self.assertTrue(health["trained"])
            self.assertFalse(health["pinned_extension_id"])
            self.assertAlmostEqual(health["temperature"], 1.20)
            self.assertAlmostEqual(health["legitimate_threshold"], 0.80)
            self.assertAlmostEqual(health["phishing_threshold"], 0.50)
            self.assertAlmostEqual(health["subclass_margin_threshold"], 0.00)

            # Stage 1: classify with multiline subject (verifies newline sanitisation)
            req1 = json.dumps({
                "subject": "Urgent invoice\r\naccount changed",
                "body_text": "Please wire payment today to the new bank account.",
            }).encode("utf-8")
            c_status, _, c_raw = _request(
                port,
                "POST",
                "/api/v1/classify",
                headers={**base_hdrs, "Content-Length": str(len(req1))},
                body=req1,
            )
            self.assertEqual(c_status, 200)
            c_data = json.loads(c_raw.decode("utf-8"))

            self.assertEqual(pipe.last_evidence.subject, "Urgent invoice account changed")
            self.assertIn("Please wire payment today", pipe.last_evidence.body_text)

            analysis_id = c_data["analysis_id"]
            self.assertIsInstance(analysis_id, str)
            self.assertGreaterEqual(len(analysis_id), 16)

            sha = c_data["classification_sha256"]
            self.assertRegex(sha, r"\A[0-9a-f]{64}\Z")
            self.assertEqual(sha, bridge.compute_classification_sha256(c_data["classification"]))

            clf = c_data["classification"]
            self.assertEqual(clf["verdict"], bridge.HIGHER_RESEMBLANCE_LABEL)
            self.assertEqual(clf["display_verdict"], bridge.HIGHER_RESEMBLANCE_LABEL)
            self.assertEqual(list(clf["probabilities"].keys()), list(bridge.LABELS))
            self.assertAlmostEqual(clf["overall_phishing_probability"], 0.96)
            self.assertAlmostEqual(clf["legitimate_threshold"], 0.80)
            self.assertAlmostEqual(clf["phishing_threshold"], 0.50)
            self.assertAlmostEqual(clf["subclass_margin_threshold"], 0.00)

            caveats_joined = " ".join(c_data["caveats"]).lower()
            self.assertIn("never proof of authorship", caveats_joined)
            self.assertIn("smtp", caveats_joined)
            self.assertIn("authentication-results", caveats_joined)

            # Stage 2: commentary referencing frozen analysis_id
            req2 = json.dumps({"analysis_id": analysis_id}).encode("utf-8")
            m_status, _, m_raw = _request(
                port,
                "POST",
                "/api/v1/commentary",
                headers={**base_hdrs, "Content-Length": str(len(req2))},
                body=req2,
            )
            self.assertEqual(m_status, 200)
            m_data = json.loads(m_raw.decode("utf-8"))
            self.assertEqual(m_data["analysis_id"], analysis_id)
            self.assertEqual(m_data["classification_sha256"], sha)
            self.assertTrue(m_data["verdict_invariant"])
            self.assertTrue(m_data["commentary"]["ok"])
            self.assertFalse(m_data["commentary"]["refused"])
            self.assertIsNone(m_data["commentary"]["error"])
            self.assertEqual(m_data["commentary"]["model"], "llama3.1:8b")

            # Unknown analysis_id -> 404
            req_missing = json.dumps({"analysis_id": "nonexistent-id-12345"}).encode("utf-8")
            u_status, _, _ = _request(
                port,
                "POST",
                "/api/v1/commentary",
                headers={**base_hdrs, "Content-Length": str(len(req_missing))},
                body=req_missing,
            )
            self.assertEqual(u_status, 404)

    def test_commentary_failures_preserve_verdict_invariance(self) -> None:
        class ReadTimeout(TimeoutError):
            pass

        failure_handlers = [
            ("timeout_exception", lambda _r: (_ for _ in ()).throw(ReadTimeout("timed out"))),
            ("connection_error", lambda _r: (_ for _ in ()).throw(ConnectionError("ollama down"))),
            (
                "returned_error",
                lambda _r: FakeCommentary(
                    text="",
                    refused=False,
                    model="llama3.1:8b",
                    latency_s=0.12,
                    tokens_per_s=None,
                    error="Commentary unavailable: ConnectionError",
                ),
            ),
            (
                "model_refusal",
                lambda _r: FakeCommentary(
                    text="",
                    refused=True,
                    model="llama3.1:8b",
                    latency_s=0.45,
                    tokens_per_s=12.0,
                    error=None,
                ),
            ),
        ]
        for label, handler in failure_handlers:
            with self.subTest(case=label):
                pipe = FakePipeline(explain_handler=handler)
                with _RunningBridge(token=VALID_TOKEN, pipeline=pipe) as srv:
                    port = srv.server_port
                    hdrs = {
                        "Origin": VALID_ORIGIN,
                        "X-FYP-Token": VALID_TOKEN,
                        "Content-Type": "application/json",
                    }
                    b1 = json.dumps({"subject": "Notice", "body_text": "Account update"}).encode("utf-8")
                    s1, _, r1 = _request(
                        port,
                        "POST",
                        "/api/v1/classify",
                        headers={**hdrs, "Content-Length": str(len(b1))},
                        body=b1,
                    )
                    self.assertEqual(s1, 200)
                    d1 = json.loads(r1.decode("utf-8"))

                    b2 = json.dumps({"analysis_id": d1["analysis_id"]}).encode("utf-8")
                    s2, _, r2 = _request(
                        port,
                        "POST",
                        "/api/v1/commentary",
                        headers={**hdrs, "Content-Length": str(len(b2))},
                        body=b2,
                    )
                    self.assertEqual(s2, 200)
                    d2 = json.loads(r2.decode("utf-8"))
                    self.assertTrue(d2["verdict_invariant"])
                    self.assertEqual(d2["classification_sha256"], d1["classification_sha256"])
                    self.assertFalse(d2["commentary"]["ok"])
                    if label == "model_refusal":
                        self.assertTrue(d2["commentary"]["refused"])
                    else:
                        self.assertIsNotNone(d2["commentary"]["error"])

    def test_invariance_guard_fails_closed_if_verdict_mutated(self) -> None:
        def mutating_explain(res: FakeAnalysisResult) -> FakeCommentary:
            res.classification.verdict = bridge.LEGITIMATE_LABEL
            return FakeCommentary(
                text="Tampered",
                refused=False,
                model="llama3.1:8b",
                latency_s=0.1,
                tokens_per_s=10.0,
                error=None,
            )

        pipe = FakePipeline(explain_handler=mutating_explain)
        with _RunningBridge(token=VALID_TOKEN, pipeline=pipe) as srv:
            port = srv.server_port
            hdrs = {
                "Origin": VALID_ORIGIN,
                "X-FYP-Token": VALID_TOKEN,
                "Content-Type": "application/json",
            }
            b1 = json.dumps({"subject": "Test", "body_text": "Body"}).encode("utf-8")
            _, _, r1 = _request(
                port,
                "POST",
                "/api/v1/classify",
                headers={**hdrs, "Content-Length": str(len(b1))},
                body=b1,
            )
            d1 = json.loads(r1.decode("utf-8"))
            b2 = json.dumps({"analysis_id": d1["analysis_id"]}).encode("utf-8")
            s2, _, r2 = _request(
                port,
                "POST",
                "/api/v1/commentary",
                headers={**hdrs, "Content-Length": str(len(b2))},
                body=b2,
            )
            self.assertEqual(s2, 500)
            d2 = json.loads(r2.decode("utf-8"))
            self.assertFalse(d2["verdict_invariant"])

    def test_uncertain_abstention_passes_through_faithfully(self) -> None:
        abstention_cases = [
            (
                "no_operating_threshold_met",
                FakeClassification(
                    probabilities={
                        bridge.LEGITIMATE_LABEL: 0.56,
                        bridge.LOWER_RESEMBLANCE_LABEL: 0.24,
                        bridge.HIGHER_RESEMBLANCE_LABEL: 0.20,
                    },
                    verdict=bridge.UNCERTAIN_OUTCOME,
                    confidence=0.56,
                    overall_phishing_probability=0.44,
                    phishing_subclass_margin=0.0909,
                    decision_reason="no_operating_threshold_met",
                ),
            ),
            (
                "phishing_subclass_margin_not_met",
                FakeClassification(
                    probabilities={
                        bridge.LEGITIMATE_LABEL: 0.10,
                        bridge.LOWER_RESEMBLANCE_LABEL: 0.45,
                        bridge.HIGHER_RESEMBLANCE_LABEL: 0.45,
                    },
                    verdict=bridge.UNCERTAIN_OUTCOME,
                    confidence=0.90,
                    overall_phishing_probability=0.90,
                    phishing_subclass_margin=0.0,
                    subclass_margin_threshold=0.15,
                    decision_reason="phishing_subclass_margin_not_met",
                ),
            ),
        ]
        for reason, clf_obj in abstention_cases:
            with self.subTest(reason=reason):
                pipe = FakePipeline(classification_factory=lambda _ev, obj=clf_obj: obj)
                with _RunningBridge(token=VALID_TOKEN, pipeline=pipe) as srv:
                    port = srv.server_port
                    body = json.dumps({"subject": "Check", "body_text": "Ambiguous text"}).encode("utf-8")
                    status, _, raw = _request(
                        port,
                        "POST",
                        "/api/v1/classify",
                        headers={
                            "Origin": VALID_ORIGIN,
                            "X-FYP-Token": VALID_TOKEN,
                            "Content-Type": "application/json",
                            "Content-Length": str(len(body)),
                        },
                        body=body,
                    )
                    self.assertEqual(status, 200)
                    data = json.loads(raw.decode("utf-8"))
                    clf = data["classification"]
                    self.assertEqual(clf["verdict"], bridge.UNCERTAIN_OUTCOME)
                    self.assertEqual(clf["display_verdict"], bridge.UNCERTAIN_OUTCOME)
                    self.assertEqual(clf["decision_reason"], reason)
                    self.assertEqual(list(clf["probabilities"].keys()), list(bridge.LABELS))

    def test_bounded_ram_cache_eviction_and_input_validation_error(self) -> None:
        pipe = FakePipeline()
        with _RunningBridge(token=VALID_TOKEN, pipeline=pipe, max_cache_entries=2) as srv:
            port = srv.server_port
            hdrs = {
                "Origin": VALID_ORIGIN,
                "X-FYP-Token": VALID_TOKEN,
                "Content-Type": "application/json",
            }
            ids = []
            for idx in range(3):
                body = json.dumps({"subject": f"S{idx}", "body_text": f"B{idx}"}).encode("utf-8")
                s, _, r = _request(
                    port,
                    "POST",
                    "/api/v1/classify",
                    headers={**hdrs, "Content-Length": str(len(body))},
                    body=body,
                )
                self.assertEqual(s, 200)
                ids.append(json.loads(r.decode("utf-8"))["analysis_id"])

            self.assertEqual(len(srv.cache), 2)
            # First ID was evicted -> 404
            b_old = json.dumps({"analysis_id": ids[0]}).encode("utf-8")
            s_old, _, _ = _request(
                port,
                "POST",
                "/api/v1/commentary",
                headers={**hdrs, "Content-Length": str(len(b_old))},
                body=b_old,
            )
            self.assertEqual(s_old, 404)

            # Exceeding MAX_PASTED_CHARS (200,000) within MAX_PAYLOAD_BYTES (220,000) triggers 400
            too_many_chars = json.dumps({"body_text": "a" * 200_005}).encode("utf-8")
            self.assertLessEqual(len(too_many_chars), bridge.MAX_PAYLOAD_BYTES)
            s_val, _, r_val = _request(
                port,
                "POST",
                "/api/v1/classify",
                headers={**hdrs, "Content-Length": str(len(too_many_chars))},
                body=too_many_chars,
            )
            self.assertEqual(s_val, 400)
            self.assertIn("200,000", json.loads(r_val.decode("utf-8"))["error"])


class ChromeExtensionStaticSecurityTests(unittest.TestCase):
    MV3_DIR = _EXT_DIR / "chrome-mv3"

    def test_manifest_least_privilege_mv3(self) -> None:
        manifest_path = self.MV3_DIR / "manifest.json"
        self.assertTrue(manifest_path.is_file())
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

        self.assertEqual(manifest["manifest_version"], 3)
        self.assertIn("Signet", manifest["name"])
        self.assertIn("Signet", manifest["action"]["default_title"])
        self.assertEqual(manifest["permissions"], ["activeTab", "scripting", "storage"])
        self.assertEqual(manifest["host_permissions"], ["http://127.0.0.1/*"])
        self.assertEqual(manifest.get("background"), {"service_worker": "background.js"})
        self.assertEqual(
            manifest.get("content_scripts"),
            [
                {
                    "matches": [
                        "https://mail.google.com/*",
                        "https://outlook.live.com/*",
                        "https://outlook.office.com/*",
                        "https://outlook.office365.com/*",
                        "https://outlook.cloud.microsoft/*",
                    ],
                    "js": ["inmail.js"],
                    "run_at": "document_idle",
                }
            ],
        )
        self.assertEqual(manifest["action"]["default_popup"], "popup.html")
        self.assertEqual(
            manifest["content_security_policy"]["extension_pages"],
            "default-src 'self'; script-src 'self'; object-src 'self'; "
            "style-src 'self'; img-src 'self'; connect-src http://127.0.0.1:*",
        )

        raw_text = manifest_path.read_text(encoding="utf-8")
        for forbidden in ("<all_urls>", "cookies", "webRequest", "https://*/*", "http://*/*"):
            self.assertNotIn(forbidden, raw_text)

    def test_background_service_worker_token_isolation_and_invariance(self) -> None:
        bg_path = self.MV3_DIR / "background.js"
        self.assertTrue(bg_path.is_file())
        bg_text = bg_path.read_text(encoding="utf-8")

        for forbidden in (
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function",
        ):
            self.assertNotIn(forbidden, bg_text)

        # Sender allowlist checks extension ID, security origin, and exact 5 official webmail origins
        self.assertIn("sender.id !== chrome.runtime.id", bg_text)
        self.assertIn("sender.origin !== parsed.origin", bg_text)
        for origin in (
            "https://mail.google.com",
            "https://outlook.live.com",
            "https://outlook.office.com",
            "https://outlook.office365.com",
            "https://outlook.cloud.microsoft",
        ):
            self.assertIn(origin, bg_text)

        # MV3 service worker keep-alive heartbeat with guaranteed clearInterval cleanup
        self.assertIn("getPlatformInfo", bg_text)
        self.assertIn("clearInterval", bg_text)

        # All network calls target strictly http://127.0.0.1:<port>/api/v1/* via POST
        self.assertIn("http://127.0.0.1:", bg_text)
        self.assertIn("/api/v1/health", bg_text)
        self.assertIn("/api/v1/classify", bg_text)
        self.assertIn("/api/v1/commentary", bg_text)
        self.assertNotRegex(bg_text, r"fetch\(\s*['\"]https?://")

        # FYP_GET_INMAIL_PREFS returns strictly non-secret booleans (never bridgeToken)
        prefs_match = re.search(
            r'if \(message\.type === "FYP_GET_INMAIL_PREFS"\) \{(.*?)\n    \}',
            bg_text,
            re.DOTALL,
        )
        self.assertIsNotNone(prefs_match)
        prefs_block = prefs_match.group(1)
        self.assertIn("configured: Boolean(cfg.bridgeToken)", prefs_block)
        self.assertIn("autoAnalyseWebmail", prefs_block)
        self.assertIn("autoIncludeCommentary", prefs_block)
        self.assertNotRegex(prefs_block, r"\btoken\s*:")
        self.assertNotRegex(prefs_block, r"\bbridgeToken\s*:")

        # Fail-closed verdict invariance & 64-char SHA-256 verification
        self.assertIn("payload.verdict_invariant !== true", bg_text)
        self.assertIn("payload.classification_sha256 !== expectedSha", bg_text)
        self.assertIn("/^[0-9a-f]{64}$/", bg_text)
        for label in bridge.LABELS:
            self.assertIn(label, bg_text)
        self.assertIn(bridge.UNCERTAIN_OUTCOME, bg_text)

        # AbortController timeouts on every fetch with Signet Desktop guidance
        self.assertIn("AbortController", bg_text)
        self.assertIn("AbortError", bg_text)
        self.assertIn("clearTimeout", bg_text)
        self.assertIn("Local request timed out.", bg_text)
        self.assertIn("15000", bg_text)
        self.assertIn("30000", bg_text)
        self.assertIn("190000", bg_text)
        self.assertNotIn("--allowed-extension-id", bg_text)
        self.assertNotIn("bridge.py", bg_text)

    def test_inmail_js_closed_shadow_dom_isolation_and_contract(self) -> None:
        inmail_path = self.MV3_DIR / "inmail.js"
        self.assertTrue(inmail_path.is_file())
        inmail_text = inmail_path.read_text(encoding="utf-8")

        self.assertIn('attachShadow({ mode: "closed" })', inmail_text)
        self.assertIn("chrome.runtime.sendMessage", inmail_text)
        self.assertIn("FYP_GET_INMAIL_PREFS", inmail_text)
        self.assertIn("FYP_CLASSIFY", inmail_text)
        self.assertIn("FYP_COMMENTARY", inmail_text)
        self.assertIn("prefs.autoAnalyseWebmail === true", inmail_text)
        self.assertIn("candidate.contains(node)", inmail_text)
        self.assertIn('firstVisibleElement([".a3s.aiL", ".a3s"])', inmail_text)
        for host in (
            "mail.google.com",
            "outlook.live.com",
            "outlook.office.com",
            "outlook.office365.com",
            "outlook.cloud.microsoft",
        ):
            self.assertIn(f'host === "{host}"', inmail_text)
        self.assertIn("[id^='UniqueMessageBody']", inmail_text)
        self.assertIn("#F37021", inmail_text)
        self.assertIn('title.textContent = "Signet"', inmail_text)
        self.assertIn('panel.setAttribute("aria-label", "Signet Local Phishing Analysis")', inmail_text)
        self.assertNotIn("transform: rotate(45deg);", inmail_text)
        self.assertIn("0 0 18 18", inmail_text)
        self.assertIn("pa-mark-seal", inmail_text)
        self.assertIn("9,6.7 11.8,9.5 9,12.3 6.2,9.5", inmail_text)
        self.assertIn("createElementNS", inmail_text)
        self.assertIn("Signet Desktop or the Streamlit app", inmail_text)

        # Host-adaptive Light / Dark + Signet v4 visual craft contract
        self.assertIn('data-theme="light"', inmail_text)
        self.assertIn("prefers-color-scheme: light", inmail_text)
        self.assertIn("color-scheme: dark;", inmail_text)
        self.assertIn("color-scheme: light;", inmail_text)
        self.assertIn("prefers-reduced-motion: reduce", inmail_text)
        self.assertIn("themeObserver = new MutationObserver", inmail_text)
        self.assertIn("Copy summary", inmail_text)
        self.assertIn("Extracted links (", inmail_text)
        self.assertIn("createStatusSvg", inmail_text)
        self.assertIn("#FAF8F5", inmail_text)
        self.assertIn("#E56216", inmail_text)
        self.assertIn("--pa-bar-bg: #EFECE6;", inmail_text)
        self.assertIn("Retry commentary", inmail_text)
        self.assertIn("advisory only", inmail_text)
        self.assertIn("Classification unchanged.", inmail_text)
        self.assertIn("Subclass margin", inmail_text)
        self.assertIn("Local Llama commentary", inmail_text)
        self.assertNotIn("text-transform: uppercase", inmail_text.lower())
        self.assertNotIn('createElement("hr")', inmail_text)
        self.assertNotIn("border-top: 2px solid #F37021", inmail_text)
        self.assertNotIn("border-left: 3px solid", inmail_text)

        for forbidden in (
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function",
            "fetch(",
            "XMLHttpRequest",
            "bridgeToken",
            "chrome.storage",
            "https://",
            "@import",
        ):
            self.assertNotIn(forbidden, inmail_text)
        self.assertNotIn(
            "http://",
            inmail_text.replace('"http://www.w3.org/2000/svg"', ""),
        )

        for violet in ("#7C3AED", "#8B5CF6", "#A855F7", "#9333EA", "#6D28D9", "#C084FC", "#A78BFA"):
            self.assertNotIn(violet.lower(), inmail_text.lower())

        for label in bridge.LABELS:
            self.assertIn(label, inmail_text)
        self.assertIn(bridge.UNCERTAIN_OUTCOME, inmail_text)
        self.assertIn("never proof of authorship", inmail_text)
        self.assertIn("raw SMTP and Authentication-Results headers", inmail_text)
        # Outlook multi-message thread sender scoping
        self.assertIn("OUTLOOK_MESSAGE_CONTAINER_SELECTOR", inmail_text)
        self.assertIn("listOtherOutlookBodies", inmail_text)
        self.assertIn("isInsideSiblingOutlookItem", inmail_text)
        self.assertIn("findOutlookSenderInContainer", inmail_text)

    def test_popup_inmail_opt_in_controls_default_off(self) -> None:
        html_text = (self.MV3_DIR / "popup.html").read_text(encoding="utf-8")
        auto_analyse_tag = re.search(r'<input[^>]*id="auto-analyse-checkbox"[^>]*>', html_text)
        auto_cm_tag = re.search(r'<input[^>]*id="auto-commentary-checkbox"[^>]*>', html_text)
        self.assertIsNotNone(auto_analyse_tag)
        self.assertIsNotNone(auto_cm_tag)
        self.assertNotIn("checked", auto_analyse_tag.group(0))
        self.assertNotIn("checked", auto_cm_tag.group(0))
        self.assertIn("disabled", auto_cm_tag.group(0))

        js_text = (self.MV3_DIR / "popup.js").read_text(encoding="utf-8")
        self.assertIn("autoAnalyseWebmail: false", js_text)
        self.assertIn("autoIncludeCommentary: false", js_text)
        self.assertIn("safeItems.autoAnalyseWebmail === true", js_text)
        self.assertIn("safeItems.autoIncludeCommentary === true", js_text)

    def test_popup_js_dom_safety_and_offline_bounds(self) -> None:
        js_text = (self.MV3_DIR / "popup.js").read_text(encoding="utf-8")
        for forbidden in (
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function",
            "https://",
            "--allowed-extension-id",
            "bridge.py",
        ):
            self.assertNotIn(forbidden, js_text)
        self.assertIn("http://127.0.0.1:", js_text)
        self.assertIn("http://127.0.0.1:8501", js_text)
        self.assertIn("/_stcore/health", js_text)
        self.assertIn('callBridge("/api/v1/health", "POST"', js_text)
        self.assertIn("function parsePairingCode(", js_text)
        self.assertIn("function validateClassificationPayload(", js_text)
        self.assertIn("AbortController", js_text)
        self.assertIn("AbortError", js_text)
        self.assertIn("clearTimeout", js_text)
        self.assertIn("Local request timed out.", js_text)
        self.assertIn("Retry commentary", js_text)
        self.assertIn("advisory only", js_text)
        self.assertIn("Classification unchanged.", js_text)
        self.assertIn("Copy summary", js_text)
        self.assertIn("Extracted links (", js_text)
        self.assertIn("createStatusSvg", js_text)
        self.assertIn("No open webmail message detected. Extracted visible page text.", js_text)
        self.assertIn("SIGNET1", js_text)
        self.assertIn("FYP1", js_text)
        self.assertIn("chrome.tabs.create", js_text)
        for label in bridge.LABELS:
            self.assertIn(label, js_text)
        self.assertIn(bridge.UNCERTAIN_OUTCOME, js_text)
        # Clear button resets stale verdict, commentary, and copy-summary state
        self.assertIn("function clearResultState()", js_text)
        clear_fn_match = re.search(
            r"function handleClearInput\(\)\s*\{.*?\n  \}",
            js_text,
            re.DOTALL,
        )
        self.assertIsNotNone(clear_fn_match)
        self.assertIn("clearResultState();", clear_fn_match.group(0))
        clear_state_match = re.search(
            r"function clearResultState\(\)\s*\{.*?\n  \}",
            js_text,
            re.DOTALL,
        )
        self.assertIsNotNone(clear_state_match)
        self.assertIn("activeRequestSeq += 1;", clear_state_match.group(0))
        self.assertIn("currentSummaryState = null;", clear_state_match.group(0))
        self.assertIn("els.resultSection.hidden = true;", clear_state_match.group(0))

    def test_popup_signet_quick_pair_and_dashboard_controls(self) -> None:
        html_text = (self.MV3_DIR / "popup.html").read_text(encoding="utf-8")
        self.assertIn("<span>Signet</span>", html_text)
        self.assertIn("<svg", html_text)
        self.assertNotIn("http://www.w3.org/", html_text)

        pair_input = re.search(r'<input[^>]*id="pairing-code-input"[^>]*>', html_text)
        pair_btn = re.search(r'<button[^>]*id="apply-pairing-btn"[^>]*>', html_text)
        dash_btn = re.search(r'<button[^>]*id="open-dashboard-btn"[^>]*>', html_text)
        self.assertIsNotNone(pair_input)
        self.assertIsNotNone(pair_btn)
        self.assertIsNotNone(dash_btn)
        self.assertIn('placeholder="SIGNET1:8511:..."', pair_input.group(0))
        self.assertIn("Open Streamlit workbench (127.0.0.1:8501)", dash_btn.group(0))
        self.assertIn('id="popup-health-dot"', html_text)
        self.assertIn('id="clear-input-btn"', html_text)
        self.assertIn("Pair bridge", html_text)
        self.assertIn("Analyse text", html_text)

        js_text = (self.MV3_DIR / "popup.js").read_text(encoding="utf-8")
        self.assertIn("handleApplyPairing", js_text)
        self.assertIn("handleOpenDashboard", js_text)
        self.assertIn("Paired with Signet on 127.0.0.1:", js_text)
        self.assertIn('els.pairingCodeInput.value = ""', js_text)

    def test_extractors_js_read_only_and_offline(self) -> None:
        ext_js = (self.MV3_DIR / "extractors.js").read_text(encoding="utf-8")
        for forbidden in (
            "fetch(",
            "XMLHttpRequest",
            "innerHTML",
            "outerHTML",
            "eval(",
            "https://",
            "__fypExtractEmail",
        ):
            self.assertNotIn(forbidden, ext_js)
        self.assertIn("lastVisibleElementWithText", ext_js)
        self.assertIn(".ii.gt", ext_js)
        self.assertIn('source: "generic"', ext_js)
        # Outlook multi-message thread sender scoping
        self.assertIn("OUTLOOK_MESSAGE_CONTAINER_SELECTOR", ext_js)
        self.assertIn("listOtherOutlookBodies", ext_js)
        self.assertIn("isInsideSiblingOutlookItem", ext_js)
        self.assertIn("findOutlookSenderInContainer", ext_js)

    def test_popup_html_and_css_offline_and_hermes_palette(self) -> None:
        html_text = (self.MV3_DIR / "popup.html").read_text(encoding="utf-8")
        self.assertNotIn("https://", html_text)
        self.assertNotRegex(html_text, r"<script(?![^>]*\bsrc=)")
        self.assertNotRegex(html_text, r'\sstyle="')
        self.assertNotIn("<hr", html_text.lower())

        css_text = (self.MV3_DIR / "popup.css").read_text(encoding="utf-8")
        self.assertNotIn("@import", css_text)
        self.assertNotIn("http://", css_text)
        self.assertNotIn("https://", css_text)
        self.assertIn("#F37021", css_text)
        self.assertIn("@media (prefers-color-scheme: light)", css_text)
        self.assertIn("#FAF8F5", css_text)
        self.assertIn("#E56216", css_text)
        self.assertIn("prefers-reduced-motion: reduce", css_text)
        self.assertIn("outline: 2px solid var(--pa-focus-outline);", css_text)
        self.assertIn("--pa-orange-text: #B84708;", css_text)
        self.assertIn("--pa-on-orange: #11100F;", css_text)
        self.assertNotIn("border-left: 3px solid", css_text)
        self.assertNotIn("text-transform: uppercase", css_text.lower())
        self.assertNotIn("border-top: 2px solid var(--pa-orange)", css_text)
        for violet in ("#7C3AED", "#8B5CF6", "#A855F7", "#9333EA", "#6D28D9", "#C084FC", "#A78BFA"):
            self.assertNotIn(violet.lower(), css_text.lower())

    def test_png_icons_valid_and_exact_dimensions(self) -> None:
        for size in (16, 48, 128):
            icon_path = self.MV3_DIR / "icons" / f"icon{size}.png"
            self.assertTrue(icon_path.is_file(), f"Missing icon: {icon_path}")
            data = icon_path.read_bytes()
            self.assertTrue(data.startswith(b"\x89PNG\r\n\x1a\n"), f"Invalid PNG header: {icon_path}")
            self.assertEqual(data[12:16], b"IHDR")
            width, height = struct.unpack(">II", data[16:24])
            self.assertEqual((width, height), (size, size))


class ExtensionNodeRuntimeDomTests(unittest.TestCase):
    """Real Node.js runtime DOM & UI tests for extractors.js, inmail.js, and popup.js."""

    MV3_DIR = _EXT_DIR / "chrome-mv3"

    @classmethod
    def _run_node(cls, script: str) -> dict:
        node_bin = shutil.which("node")
        if not node_bin:
            raise unittest.SkipTest("node runtime not found on PATH")
        proc = subprocess.run(
            [node_bin, "-e", script, str(cls.MV3_DIR)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            raise AssertionError(
                f"Node runtime test failed (exit {proc.returncode}):\n"
                f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        return json.loads(proc.stdout)

    def test_outlook_sender_logic_synced_between_extractors_and_inmail(self) -> None:
        ext_src = (self.MV3_DIR / "extractors.js").read_text(encoding="utf-8")
        inmail_src = (self.MV3_DIR / "inmail.js").read_text(encoding="utf-8")

        block_re = re.compile(
            r"(  const OUTLOOK_PANE_BOUNDARY_SELECTOR =.*?  function extractOutlookSender\(bodyEl\) \{.*?\n  \})",
            re.DOTALL,
        )
        ext_match = block_re.search(ext_src)
        inmail_match = block_re.search(inmail_src)
        self.assertIsNotNone(ext_match, "Missing Outlook sender block in extractors.js")
        self.assertIsNotNone(inmail_match, "Missing Outlook sender block in inmail.js")

        normalised_inmail = (
            inmail_match.group(1)
            .replace("senderDisplay", "sender_display")
            .replace("senderEmail", "sender_email")
        )
        self.assertEqual(
            ext_match.group(1),
            normalised_inmail,
            "extractOutlookSender logic drifted between extractors.js and inmail.js",
        )

    def test_outlook_thread_sender_binding_runtime_dom_extractors_and_inmail(self) -> None:
        js = r"""
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const mv3Dir = process.argv[1];
const EXTRACTORS_SRC = fs.readFileSync(path.join(mv3Dir, "extractors.js"), "utf8");
const INMAIL_SRC = fs.readFileSync(path.join(mv3Dir, "inmail.js"), "utf8");

function makeClassList(el) {
  const getList = () => (el.attrs.class || "").split(/\s+/).filter(Boolean);
  const setList = (arr) => { el.attrs.class = Array.from(new Set(arr)).join(" "); };
  return {
    add(...names) { setList([...getList(), ...names]); },
    remove(...names) { setList(getList().filter((c) => !names.includes(c))); },
    toggle(name, force) {
      const list = getList();
      const has = list.includes(name);
      const want = force === undefined ? !has : Boolean(force);
      if (want && !has) setList([...list, name]);
      if (!want && has) setList(list.filter((c) => c !== name));
      return want;
    },
    contains(name) { return getList().includes(name); }
  };
}

class MockNode {
  constructor(tag, attrs = {}, text = "", opts = {}) {
    this.nodeType = tag === "#text" ? 3 : 1;
    this.tagName = tag.toUpperCase();
    this.attrs = { ...attrs };
    this._text = text;
    this.children = [];
    this.parentElement = null;
    this.parentNode = null;
    this.visible = opts.visible !== undefined ? opts.visible : true;
    this.hidden = false;
    this.disabled = false;
    this.checked = false;
    this.value = "";
    this.type = attrs.type || "";
    this.style = {};
    this.listeners = new Map();
    this.docOrder = -1;
    this.shadowRoot = null;
    this.classList = makeClassList(this);
  }
  get className() { return this.attrs.class || ""; }
  set className(v) { this.attrs.class = String(v || ""); }
  get isConnected() {
    let cur = this;
    while (cur.parentNode) cur = cur.parentNode;
    return cur.tagName === "HTML";
  }
  append(...kids) {
    for (const k of kids) this.appendChild(k);
    return this;
  }
  appendChild(child) {
    if (child.parentNode) {
      const idx = child.parentNode.children.indexOf(child);
      if (idx >= 0) child.parentNode.children.splice(idx, 1);
    }
    child.parentElement = this.nodeType === 1 ? this : null;
    child.parentNode = this;
    this.children.push(child);
    return child;
  }
  insertBefore(newNode, refNode) {
    if (!refNode) return this.appendChild(newNode);
    const idx = this.children.indexOf(refNode);
    if (idx < 0) return this.appendChild(newNode);
    newNode.parentElement = this.nodeType === 1 ? this : null;
    newNode.parentNode = this;
    this.children.splice(idx, 0, newNode);
    return newNode;
  }
  replaceChildren(...nodes) {
    for (const c of this.children) {
      c.parentElement = null;
      c.parentNode = null;
    }
    this.children = [];
    this._text = "";
    for (const n of nodes) this.appendChild(n);
  }
  remove() {
    if (this.parentNode) {
      const idx = this.parentNode.children.indexOf(this);
      if (idx >= 0) this.parentNode.children.splice(idx, 1);
      this.parentNode = null;
      this.parentElement = null;
    }
  }
  attachShadow(_init) {
    const root = new MockNode("#shadow-root");
    root.nodeType = 11;
    this._closedShadow = root;
    return root;
  }
  setAttribute(name, val) { this.attrs[name] = String(val); }
  hasAttribute(name) { return Object.prototype.hasOwnProperty.call(this.attrs, name); }
  removeAttribute(name) { delete this.attrs[name]; }
  getAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name] : null;
  }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }
  dispatchEvent(type, ev = {}) {
    const fns = this.listeners.get(type) || [];
    for (const fn of fns) fn(ev);
  }
  get innerText() {
    if (!this.visible || this.hidden) return "";
    let out = this._text;
    for (const c of this.children) {
      const t = c.innerText;
      if (t) out += (out ? "\n" : "") + t;
    }
    return out;
  }
  set textContent(v) {
    this.children = [];
    this._text = String(v ?? "");
  }
  get textContent() {
    let out = this._text;
    for (const c of this.children) out += c.textContent;
    return out;
  }
  getBoundingClientRect() {
    return this.visible && !this.hidden ? { width: 400, height: 40 } : { width: 0, height: 0 };
  }
  contains(other) {
    let cur = other;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentElement;
    }
    return false;
  }
  matches(selectorList) {
    const parts = selectorList.split(",").map((s) => s.trim()).filter(Boolean);
    return parts.some((sel) => matchesCompound(this, sel));
  }
  closest(selectorList) {
    let cur = this;
    while (cur) {
      if (cur.nodeType === 1 && cur.matches(selectorList)) return cur;
      cur = cur.parentElement;
    }
    return null;
  }
  querySelectorAll(selectorList) {
    const parts = selectorList.split(",").map((s) => s.trim()).filter(Boolean);
    const results = [];
    const seen = new Set();
    const walk = (node) => {
      for (const c of node.children) {
        if (c.nodeType === 1 && !seen.has(c) && parts.some((sel) => matchesDescendant(c, sel, this))) {
          seen.add(c);
          results.push(c);
        }
        walk(c);
      }
    };
    walk(this);
    return results;
  }
  querySelector(selectorList) { return this.querySelectorAll(selectorList)[0] || null; }
  compareDocumentPosition(other) {
    if (this === other) return 0;
    return this.docOrder < other.docOrder ? 4 : 2;
  }
}

function matchesSimple(el, sel) {
  let rem = sel;
  const tagMatch = rem.match(/^([a-zA-Z0-9]+)/);
  if (tagMatch) {
    if (el.tagName !== tagMatch[1].toUpperCase()) return false;
    rem = rem.slice(tagMatch[1].length);
  }
  while (rem.length > 0) {
    if (rem.startsWith(".")) {
      const m = rem.match(/^\.([A-Za-z0-9_-]+)/);
      if (!m) return false;
      const cls = (el.getAttribute("class") || "").split(/\s+/).filter(Boolean);
      if (!cls.includes(m[1])) return false;
      rem = rem.slice(m[0].length);
    } else if (rem.startsWith("[")) {
      const m = rem.match(/^\[([A-Za-z0-9_-]+)(?:([\^*]?)=['"]([^'"]*)['"])?\]/);
      if (!m) return false;
      const [, attr, op, val] = m;
      const actual = el.getAttribute(attr);
      if (actual === null) return false;
      if (op === "") { if (actual !== val) return false; }
      else if (op === "^") { if (!actual.startsWith(val)) return false; }
      else if (op === "*") { if (!actual.includes(val)) return false; }
      rem = rem.slice(m[0].length);
    } else {
      return false;
    }
  }
  return true;
}

function splitSelectorTokens(sel) {
  const tokens = [];
  let cur = "";
  let inBracket = 0;
  let quote = null;
  for (const ch of sel.trim()) {
    if (quote) { cur += ch; if (ch === quote) quote = null; }
    else if (ch === "'" || ch === '"') { quote = ch; cur += ch; }
    else if (ch === "[") { inBracket += 1; cur += ch; }
    else if (ch === "]") { inBracket = Math.max(0, inBracket - 1); cur += ch; }
    else if (/\s/.test(ch) && inBracket === 0) { if (cur) { tokens.push(cur); cur = ""; } }
    else { cur += ch; }
  }
  if (cur) tokens.push(cur);
  return tokens;
}

function matchesCompound(el, sel) {
  const tokens = splitSelectorTokens(sel);
  if (tokens.length === 1) return matchesSimple(el, tokens[0]);
  return matchesDescendant(el, sel, null);
}

function matchesDescendant(el, sel, scopeRoot) {
  const tokens = splitSelectorTokens(sel);
  if (!matchesSimple(el, tokens[tokens.length - 1])) return false;
  let cur = el.parentElement;
  let idx = tokens.length - 2;
  while (idx >= 0) {
    let matched = false;
    while (cur && cur !== scopeRoot) {
      if (matchesSimple(cur, tokens[idx])) {
        matched = true;
        cur = cur.parentElement;
        break;
      }
      cur = cur.parentElement;
    }
    if (!matched) return false;
    idx -= 1;
  }
  return true;
}

function assignOrder(root) {
  let idx = 0;
  const walk = (n) => {
    n.docOrder = idx++;
    for (const c of n.children) walk(c);
  };
  walk(root);
}

function runExtractor(rootBody) {
  const html = new MockNode("html").append(rootBody);
  assignOrder(html);
  const doc = {
    body: rootBody,
    documentElement: html,
    title: "Outlook",
    querySelectorAll: (s) => html.querySelectorAll(s),
    querySelector: (s) => html.querySelector(s),
  };
  const win = {
    location: { hostname: "outlook.office.com", href: "https://outlook.office.com/mail/" },
    getComputedStyle: (el) => ({
      display: el.visible && !el.hidden ? "block" : "none",
      visibility: el.visible && !el.hidden ? "visible" : "hidden",
      backgroundColor: "rgb(255, 255, 255)",
    }),
    getSelection: () => "",
  };
  const ctx = vm.createContext({ window: win, document: doc, Node: { DOCUMENT_POSITION_FOLLOWING: 4 } });
  return vm.runInContext(EXTRACTORS_SRC, ctx);
}

async function runInmail(rootBody) {
  const html = new MockNode("html").append(rootBody);
  assignOrder(html);
  let capturedClassify = null;
  let capturedShadow = null;
  const origAttachShadow = MockNode.prototype.attachShadow;
  const doc = {
    readyState: "complete",
    body: rootBody,
    documentElement: html,
    title: "Outlook",
    createElement: (tag) => {
      const node = new MockNode(tag);
      node.attachShadow = (init) => {
        const s = origAttachShadow.call(node, init);
        capturedShadow = s;
        return s;
      };
      return node;
    },
    createElementNS: (_ns, tag) => new MockNode(tag),
    createTextNode: (t) => new MockNode("#text", {}, t),
    querySelectorAll: (s) => html.querySelectorAll(s),
    querySelector: (s) => html.querySelector(s),
    addEventListener: () => {},
  };
  const win = {
    location: { hostname: "outlook.office.com", href: "https://outlook.office.com/mail/" },
    getComputedStyle: (el) => ({
      display: el.visible && !el.hidden ? "block" : "none",
      visibility: el.visible && !el.hidden ? "visible" : "hidden",
      backgroundColor: "rgb(255, 255, 255)",
    }),
    matchMedia: () => ({ matches: false, addEventListener: () => {} }),
    setTimeout: () => 1,
    clearTimeout: () => {},
    addEventListener: () => {},
  };
  const chromeMock = {
    runtime: {
      lastError: null,
      sendMessage: (payload, cb) => {
        if (payload.type === "FYP_GET_INMAIL_PREFS") {
          cb({ ok: true, prefs: { configured: true, autoAnalyseWebmail: true, autoIncludeCommentary: false } });
          return;
        }
        if (payload.type === "FYP_CLASSIFY") {
          capturedClassify = payload;
          cb({ ok: false, error: "stopped-for-unit-test" });
          return;
        }
        cb({ ok: false });
      }
    }
  };
  class FakeMutationObserver {
    observe() {}
    disconnect() {}
  }
  const ctx = vm.createContext({
    window: win,
    document: doc,
    chrome: chromeMock,
    navigator: { clipboard: { writeText: async () => {} } },
    MutationObserver: FakeMutationObserver,
    Node: { DOCUMENT_POSITION_FOLLOWING: 4 },
  });
  vm.runInContext(INMAIL_SRC, ctx);
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  if (!capturedClassify && capturedShadow) {
    const btn = capturedShadow.querySelector(".pa-btn-primary");
    if (btn) btn.dispatchEvent("click");
    await new Promise((r) => setImmediate(r));
  }
  return {
    sender_email: (capturedClassify && capturedClassify.sender_email) || "",
    sender_display: (capturedClassify && capturedClassify.sender_display) || "",
    body_text: (capturedClassify && capturedClassify.body_text) || "",
  };
}

const scenarios = [
  {
    name: "multi_sender_data_item_id",
    build: () => {
      const pane = new MockNode("div", { "data-app-section": "ConversationContainer" }).append(
        new MockNode("div", { role: "heading", "aria-level": "2" }, "Invoice thread"),
        new MockNode("div", { "data-item-id": "m1" }).append(
          new MockNode("span", { "data-testid": "SenderPersona" }, "Alice <alice@old.example>"),
          new MockNode("div", { "aria-label": "Message body" }, "Old message body")
        ),
        new MockNode("div", { "data-item-id": "m2" }).append(
          new MockNode("span", { "data-testid": "SenderPersona" }, "Bob <bob@new.example>"),
          new MockNode("div", { "aria-label": "Message body" }, "Latest message body")
        )
      );
      return new MockNode("body").append(new MockNode("div", { role: "main" }).append(pane));
    },
    expectEmail: "bob@new.example",
  },
  {
    name: "collapsed_listitem_plus_expanded_latest",
    build: () => {
      const pane = new MockNode("div", { "data-app-section": "ConversationContainer" }).append(
        new MockNode("div", { role: "heading", "aria-level": "2" }, "Thread"),
        new MockNode("div", { role: "listitem", "aria-expanded": "false" }).append(
          new MockNode("span", { "data-testid": "SenderPersona" }, "Alice <alice@old.example>")
        ),
        new MockNode("div", { role: "listitem", "aria-expanded": "true" }).append(
          new MockNode("span", { "data-testid": "SenderPersona" }, "Bob <bob@new.example>"),
          new MockNode("div", { "aria-label": "Message body" }, "Latest body")
        )
      );
      return new MockNode("body").append(new MockNode("div", { role: "main" }).append(pane));
    },
    expectEmail: "bob@new.example",
  },
  {
    name: "data_item_id_senderless_latest",
    build: () => {
      const pane = new MockNode("div", { "data-app-section": "ConversationContainer" }).append(
        new MockNode("div", { role: "heading", "aria-level": "2" }, "Thread"),
        new MockNode("div", { "data-item-id": "m1" }).append(
          new MockNode("span", { "data-testid": "SenderPersona" }, "Alice <alice@old.example>"),
          new MockNode("div", { "aria-label": "Message body" }, "Old body")
        ),
        new MockNode("div", { "data-item-id": "m2" }).append(
          new MockNode("div", { "aria-label": "Message body" }, "Latest body without sender")
        )
      );
      return new MockNode("body").append(new MockNode("div", { role: "main" }).append(pane));
    },
    expectEmail: "",
  },
  {
    name: "aria_label_message_without_aria_expanded_senderless_latest",
    build: () => {
      const pane = new MockNode("div", { "data-app-section": "ConversationContainer" }).append(
        new MockNode("div", { role: "heading", "aria-level": "2" }, "Thread"),
        new MockNode("div", { "aria-label": "Message 1" }).append(
          new MockNode("span", { "data-testid": "SenderPersona" }, "Alice <alice@old.example>")
        ),
        new MockNode("div", { "aria-label": "Message 2" }).append(
          new MockNode("div", { "aria-label": "Message body" }, "Latest body no sender")
        )
      );
      return new MockNode("body").append(new MockNode("div", { role: "main" }).append(pane));
    },
    expectEmail: "",
  },
  {
    name: "flat_pane_collapsed_row_plus_expanded_row_with_sender",
    build: () => {
      const pane = new MockNode("div", { "data-app-section": "ConversationContainer" }).append(
        new MockNode("div", { role: "heading", "aria-level": "2" }, "Flat thread"),
        new MockNode("div", { class: "collapsed-row" }).append(
          new MockNode("span", { title: "alice@old.example" }, "Alice")
        ),
        new MockNode("div", { class: "expanded-row" }).append(
          new MockNode("span", { title: "bob@new.example" }, "Bob"),
          new MockNode("div", { "aria-label": "Message body" }, "Latest flat body")
        )
      );
      return new MockNode("body").append(new MockNode("div", { role: "main" }).append(pane));
    },
    expectEmail: "bob@new.example",
  },
  {
    name: "flat_pane_collapsed_older_senderpersona_plus_senderless_latest",
    build: () => {
      const pane = new MockNode("div", { "data-app-section": "ConversationContainer" }).append(
        new MockNode("div", { role: "heading", "aria-level": "2" }, "Flat thread"),
        new MockNode("div", { class: "collapsed-row" }).append(
          new MockNode("span", { "data-testid": "SenderPersona" }, "Alice <alice@old.example>")
        ),
        new MockNode("div", { class: "expanded-row" }).append(
          new MockNode("div", { "aria-label": "Message body" }, "Latest flat body missing sender")
        )
      );
      return new MockNode("body").append(new MockNode("div", { role: "main" }).append(pane));
    },
    expectEmail: "",
  },
  {
    name: "flat_pane_unwrapped_collapsed_aria_expanded_false_senderpersona",
    build: () => {
      const pane = new MockNode("div", { "data-app-section": "ConversationContainer" }).append(
        new MockNode("div", { role: "heading", "aria-level": "2" }, "Flat thread"),
        new MockNode("div", { "aria-expanded": "false" }).append(
          new MockNode("span", { "data-testid": "SenderPersona" }, "Alice <alice@old.example>")
        ),
        new MockNode("div", { "aria-label": "Message body" }, "Latest direct body")
      );
      return new MockNode("body").append(new MockNode("div", { role: "main" }).append(pane));
    },
    expectEmail: "",
  },
  {
    name: "purely_flat_sibling_span_title_at_multi",
    build: () => {
      const pane = new MockNode("div", { "data-app-section": "ConversationContainer" }).append(
        new MockNode("div", { role: "heading", "aria-level": "2" }, "Flat thread"),
        new MockNode("span", { title: "alice@old.example" }, "Alice"),
        new MockNode("span", { title: "bob@new.example" }, "Bob"),
        new MockNode("div", { "aria-label": "Message body" }, "Latest body")
      );
      return new MockNode("body").append(new MockNode("div", { role: "main" }).append(pane));
    },
    expectEmail: "",
  },
  {
    name: "purely_flat_sibling_span_title_at_single",
    build: () => {
      const pane = new MockNode("div", { "data-app-section": "ConversationContainer" }).append(
        new MockNode("div", { role: "heading", "aria-level": "2" }, "Flat thread"),
        new MockNode("span", { title: "alice@old.example" }, "Alice"),
        new MockNode("div", { "aria-label": "Message body" }, "Latest body")
      );
      return new MockNode("body").append(new MockNode("div", { role: "main" }).append(pane));
    },
    expectEmail: "",
  },
  {
    name: "purely_flat_ambiguous_multi_senderpersona",
    build: () => {
      const pane = new MockNode("div", { "data-app-section": "ConversationContainer" }).append(
        new MockNode("div", { role: "heading", "aria-level": "2" }, "Flat thread"),
        new MockNode("span", { "data-testid": "SenderPersona" }, "Alice <alice@old.example>"),
        new MockNode("span", { "data-testid": "SenderPersona" }, "Bob <bob@mid.example>"),
        new MockNode("div", { "aria-label": "Message body" }, "Latest body")
      );
      return new MockNode("body").append(new MockNode("div", { role: "main" }).append(pane));
    },
    expectEmail: "",
  },
  {
    name: "valid_message_header_and_contents_subparts_not_misclassified",
    build: () => {
      const pane = new MockNode("div", { "data-app-section": "ConversationContainer" }).append(
        new MockNode("div", { role: "heading", "aria-level": "2" }, "Single message"),
        new MockNode("div", { "data-item-id": "m1" }).append(
          new MockNode("div", { "aria-label": "Message header" }).append(
            new MockNode("span", { "data-testid": "SenderPersona" }, "Alice <alice@valid.example>")
          ),
          new MockNode("div", { "aria-label": "Message contents" }).append(
            new MockNode("div", { "aria-label": "Message body" }, "Valid single message body")
          )
        )
      );
      return new MockNode("body").append(new MockNode("div", { role: "main" }).append(pane));
    },
    expectEmail: "alice@valid.example",
  },
  {
    name: "valid_single_flat_reading_pane_senderpersona",
    build: () => {
      const pane = new MockNode("div", { "aria-label": "Reading Pane" }).append(
        new MockNode("div", { role: "heading", "aria-level": "2" }, "Single flat"),
        new MockNode("span", { "data-testid": "SenderPersona" }, "Alice <alice@single.example>"),
        new MockNode("div", { "aria-label": "Message body" }, "Single flat body")
      );
      return new MockNode("body").append(new MockNode("div", { role: "main" }).append(pane));
    },
    expectEmail: "alice@single.example",
  },
];

(async () => {
  const results = [];
  for (const sc of scenarios) {
    const extRes = runExtractor(sc.build());
    const inmailRes = await runInmail(sc.build());
    results.push({
      name: sc.name,
      expectEmail: sc.expectEmail,
      extractorsEmail: extRes.sender_email,
      inmailEmail: inmailRes.sender_email,
    });
  }
  process.stdout.write(JSON.stringify({ results }));
})();
"""
        data = self._run_node(js)
        self.assertEqual(len(data["results"]), 12)
        for item in data["results"]:
            with self.subTest(scenario=item["name"]):
                self.assertEqual(
                    item["extractorsEmail"],
                    item["expectEmail"],
                    f"extractors.js mismatch for {item['name']}",
                )
                self.assertEqual(
                    item["inmailEmail"],
                    item["expectEmail"],
                    f"inmail.js mismatch for {item['name']}",
                )

    def test_popup_js_stale_verdict_clears_on_edit_extract_failure_and_bad_config_runtime(
        self,
    ) -> None:
        js = r"""
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const mv3Dir = process.argv[1];
const POPUP_SRC = fs.readFileSync(path.join(mv3Dir, "popup.js"), "utf8");

function makeEl(id = "") {
  const classes = new Set();
  const listeners = new Map();
  const el = {
    id,
    value: "",
    textContent: "",
    hidden: false,
    disabled: false,
    checked: false,
    title: "",
    className: "",
    children: [],
    style: {},
    attrs: {},
    classList: {
      add(...xs) { xs.forEach((x) => classes.add(x)); },
      remove(...xs) { xs.forEach((x) => classes.delete(x)); },
      toggle(x, f) { const want = f === undefined ? !classes.has(x) : Boolean(f); if (want) classes.add(x); else classes.delete(x); return want; },
      contains(x) { return classes.has(x); }
    },
    setAttribute(k, v) { this.attrs[k] = String(v); },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; },
    appendChild(c) { this.children.push(c); return c; },
    replaceChildren(...cs) { this.children = [...cs]; },
    focus() {},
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

const byIdMap = new Map();
function getEl(id) {
  if (!byIdMap.has(id)) byIdMap.set(id, makeEl(id));
  return byIdMap.get(id);
}

for (const id of [
  "prototype-tag", "popup-health-dot", "open-dashboard-btn", "settings-toggle",
  "notice-callout", "settings-panel", "main-panel", "unpaired-hint", "open-settings-hint-btn",
  "pairing-code-input", "apply-pairing-btn", "port-input", "token-input",
  "extension-id-value", "copy-id-btn", "auto-analyse-checkbox", "auto-commentary-label",
  "auto-commentary-checkbox", "test-conn-btn", "save-settings-btn", "settings-status",
  "extract-analyse-btn", "extract-only-btn", "extract-meta", "extract-note",
  "subject-input", "body-input", "commentary-checkbox", "clear-input-btn",
  "analyse-input-btn", "error-callout", "result-section", "prototype-warning",
  "copy-summary-btn", "verdict-callout", "telemetry-strip", "probability-table",
  "links-slot", "commentary-card", "commentary-heading", "commentary-box"
]) {
  getEl(id);
}
getEl("settings-panel").hidden = true;
getEl("result-section").hidden = true;
getEl("error-callout").hidden = true;
getEl("commentary-checkbox").checked = false;

const docListeners = new Map();
const doc = {
  getElementById: (id) => getEl(id),
  createElement: (tag) => makeEl(tag),
  createElementNS: (_ns, tag) => makeEl(tag),
  createTextNode: (t) => ({ textContent: String(t) }),
  addEventListener: (type, fn) => {
    if (!docListeners.has(type)) docListeners.set(type, []);
    docListeners.get(type).push(fn);
  }
};

const validToken = "T".repeat(40);
const clipboardWrites = [];
let tabUrlToReturn = "https://mail.google.com/mail/u/0/#inbox";
let executeScriptShouldFail = false;

const chromeMock = {
  runtime: { id: "a".repeat(32) },
  storage: {
    local: {
      get: (_keys, cb) => cb({ bridgePort: 8511, bridgeToken: validToken, autoAnalyseWebmail: false, autoIncludeCommentary: false }),
      set: (_obj, cb) => cb && cb()
    }
  },
  tabs: {
    query: async () => [{ id: 7, url: tabUrlToReturn }],
    create: () => {}
  },
  scripting: {
    executeScript: async () => {
      if (executeScriptShouldFail) throw new Error("Inject failed");
      return [{ result: { source: "gmail", subject: "Subj", body_text: "Body", truncated: false } }];
    }
  }
};

const sampleClassification = {
  analysis_id: "an-1234567890abcdef",
  classification_sha256: "a".repeat(64),
  classification: {
    verdict: "phishing with higher AI-text resemblance",
    display_verdict: "phishing with higher AI-text resemblance",
    confidence: 0.98,
    overall_phishing_probability: 0.98,
    phishing_subclass_margin: 0.91,
    trained: true,
    temperature: 1.2,
    legitimate_threshold: 0.8,
    phishing_threshold: 0.5,
    subclass_margin_threshold: 0.0,
    decision_reason: "phishing_threshold_and_subclass_margin_met",
    latency_ms: 14,
    probabilities: {
      "legitimate email": 0.02,
      "phishing with lower AI-text resemblance": 0.04,
      "phishing with higher AI-text resemblance": 0.94
    }
  }
};

const fetchMock = async (url) => {
  if (url.endsWith("/api/v1/health")) {
    return { ok: true, status: 200, json: async () => ({ trained: true }) };
  }
  if (url.endsWith("/api/v1/classify")) {
    return { ok: true, status: 200, json: async () => sampleClassification };
  }
  return { ok: false, status: 404, json: async () => ({ error: "not found" }) };
};

const win = {
  setTimeout: (fn) => { void fn; return 1; },
  clearTimeout: () => {}
};

const ctx = vm.createContext({
  window: win,
  document: doc,
  chrome: chromeMock,
  navigator: { clipboard: { writeText: async (t) => { clipboardWrites.push(t); } } },
  fetch: fetchMock,
  AbortController,
  setTimeout: win.setTimeout,
  clearTimeout: win.clearTimeout,
});

vm.runInContext(POPUP_SRC, ctx);

(async () => {
  for (const fn of (docListeners.get("DOMContentLoaded") || [])) {
    await fn();
  }

  async function runValidAnalysis() {
    getEl("port-input").value = "8511";
    getEl("token-input").value = validToken;
    getEl("subject-input").value = "Urgent payroll";
    getEl("body-input").value = "Please verify your account.";
    await getEl("analyse-input-btn").trigger("click");
  }

  // 1. Baseline analysis renders result and allows Copy summary
  await runValidAnalysis();
  const baselineVisible = !getEl("result-section").hidden;
  const baselineCopyEnabled = !getEl("copy-summary-btn").disabled;
  await getEl("copy-summary-btn").trigger("click");
  const baselineCopies = clipboardWrites.length;

  // 2. Manual edit on #subject-input clears result and blocks Copy summary
  getEl("subject-input").value = "Edited subject";
  await getEl("subject-input").trigger("input");
  const afterSubjectEditHidden = getEl("result-section").hidden;
  const afterSubjectEditCopyDisabled = getEl("copy-summary-btn").disabled;
  const afterSubjectEditVerdictEmpty = getEl("verdict-callout").children.length === 0;
  await getEl("copy-summary-btn").trigger("click");
  const copiesAfterSubjectEdit = clipboardWrites.length;

  // 3. Manual edit on #body-input clears result and blocks Copy summary
  await runValidAnalysis();
  getEl("body-input").value = "Edited body";
  await getEl("body-input").trigger("input");
  const afterBodyEditHidden = getEl("result-section").hidden;
  const afterBodyEditCopyDisabled = getEl("copy-summary-btn").disabled;
  await getEl("copy-summary-btn").trigger("click");
  const copiesAfterBodyEdit = clipboardWrites.length;

  // 4. Failed handleExtractOnly() clears previous result
  await runValidAnalysis();
  executeScriptShouldFail = true;
  await getEl("extract-only-btn").trigger("click");
  const afterExtractOnlyFailHidden = getEl("result-section").hidden;
  const afterExtractOnlyFailHasErr = !getEl("error-callout").hidden;
  await getEl("copy-summary-btn").trigger("click");
  const copiesAfterExtractOnlyFail = clipboardWrites.length;

  // 5. Failed handleExtractAndAnalyse() on chrome:// tab clears previous result
  executeScriptShouldFail = false;
  await runValidAnalysis();
  tabUrlToReturn = "chrome://extensions";
  await getEl("extract-analyse-btn").trigger("click");
  const afterExtractAnalyseFailHidden = getEl("result-section").hidden;
  const afterExtractAnalyseFailHasErr = !getEl("error-callout").hidden;

  // 6. Invalid config in runTwoStageAnalysis() clears previous result
  tabUrlToReturn = "https://mail.google.com/mail/u/0/#inbox";
  await runValidAnalysis();
  getEl("token-input").value = "";
  await getEl("analyse-input-btn").trigger("click");
  const afterBadConfigHidden = getEl("result-section").hidden;
  const afterBadConfigSettingsOpen = !getEl("settings-panel").hidden;
  await getEl("copy-summary-btn").trigger("click");
  const copiesAfterBadConfig = clipboardWrites.length;

  process.stdout.write(JSON.stringify({
    baselineVisible,
    baselineCopyEnabled,
    baselineCopies,
    afterSubjectEditHidden,
    afterSubjectEditCopyDisabled,
    afterSubjectEditVerdictEmpty,
    copiesAfterSubjectEdit,
    afterBodyEditHidden,
    afterBodyEditCopyDisabled,
    copiesAfterBodyEdit,
    afterExtractOnlyFailHidden,
    afterExtractOnlyFailHasErr,
    copiesAfterExtractOnlyFail,
    afterExtractAnalyseFailHidden,
    afterExtractAnalyseFailHasErr,
    afterBadConfigHidden,
    afterBadConfigSettingsOpen,
    copiesAfterBadConfig,
  }));
})();
"""
        res = self._run_node(js)
        self.assertTrue(res["baselineVisible"])
        self.assertTrue(res["baselineCopyEnabled"])
        self.assertEqual(res["baselineCopies"], 1)
        self.assertTrue(res["afterSubjectEditHidden"])
        self.assertTrue(res["afterSubjectEditCopyDisabled"])
        self.assertTrue(res["afterSubjectEditVerdictEmpty"])
        self.assertEqual(res["copiesAfterSubjectEdit"], 1)
        self.assertTrue(res["afterBodyEditHidden"])
        self.assertTrue(res["afterBodyEditCopyDisabled"])
        self.assertEqual(res["copiesAfterBodyEdit"], 1)
        self.assertTrue(res["afterExtractOnlyFailHidden"])
        self.assertTrue(res["afterExtractOnlyFailHasErr"])
        self.assertEqual(res["copiesAfterExtractOnlyFail"], 1)
        self.assertTrue(res["afterExtractAnalyseFailHidden"])
        self.assertTrue(res["afterExtractAnalyseFailHasErr"])
        self.assertTrue(res["afterBadConfigHidden"])
        self.assertTrue(res["afterBadConfigSettingsOpen"])
        self.assertEqual(res["copiesAfterBadConfig"], 1)

    def test_inmail_js_reanalyse_and_failure_clear_stale_verdict_runtime(self) -> None:
        js = r"""
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const mv3Dir = process.argv[1];
const INMAIL_SRC = fs.readFileSync(path.join(mv3Dir, "inmail.js"), "utf8");

function makeClassList(el) {
  const getList = () => (el.attrs.class || "").split(/\s+/).filter(Boolean);
  const setList = (arr) => { el.attrs.class = Array.from(new Set(arr)).join(" "); };
  return {
    add(...names) { setList([...getList(), ...names]); },
    remove(...names) { setList(getList().filter((c) => !names.includes(c))); },
    toggle(name, force) {
      const list = getList();
      const has = list.includes(name);
      const want = force === undefined ? !has : Boolean(force);
      if (want && !has) setList([...list, name]);
      if (!want && has) setList(list.filter((c) => c !== name));
      return want;
    },
    contains(name) { return getList().includes(name); }
  };
}

class MockNode {
  constructor(tag, attrs = {}, text = "") {
    this.nodeType = tag === "#text" ? 3 : 1;
    this.tagName = tag.toUpperCase();
    this.attrs = { ...attrs };
    this._text = text;
    this.children = [];
    this.parentElement = null;
    this.parentNode = null;
    this.visible = true;
    this.hidden = false;
    this.disabled = false;
    this.checked = false;
    this.type = "";
    this.style = {};
    this.listeners = new Map();
    this.classList = makeClassList(this);
  }
  get className() { return this.attrs.class || ""; }
  set className(v) { this.attrs.class = String(v || ""); }
  get isConnected() { return true; }
  append(...kids) { kids.forEach((k) => this.appendChild(k)); return this; }
  appendChild(c) { c.parentElement = this.nodeType === 1 ? this : null; c.parentNode = this; this.children.push(c); return c; }
  insertBefore(n, ref) {
    const idx = this.children.indexOf(ref);
    if (idx < 0) return this.appendChild(n);
    n.parentElement = this.nodeType === 1 ? this : null;
    n.parentNode = this;
    this.children.splice(idx, 0, n);
    return n;
  }
  replaceChildren(...ns) { this.children = []; this._text = ""; ns.forEach((n) => this.appendChild(n)); }
  remove() {}
  attachShadow() { const s = new MockNode("#shadow-root"); s.nodeType = 11; return s; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  hasAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k); }
  getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; }
  addEventListener(type, fn) { if (!this.listeners.has(type)) this.listeners.set(type, []); this.listeners.get(type).push(fn); }
  async trigger(type, ev = {}) { for (const fn of (this.listeners.get(type) || [])) await fn(ev); }
  get innerText() {
    if (!this.visible || this.hidden) return "";
    let out = this._text;
    for (const c of this.children) { const t = c.innerText; if (t) out += (out ? "\n" : "") + t; }
    return out;
  }
  set textContent(v) { this.children = []; this._text = String(v ?? ""); }
  get textContent() { let out = this._text; for (const c of this.children) out += c.textContent; return out; }
  getBoundingClientRect() { return { width: 400, height: 40 }; }
  contains(other) { let cur = other; while (cur) { if (cur === this) return true; cur = cur.parentElement; } return false; }
  matches(selList) {
    return selList.split(",").map((s) => s.trim()).filter(Boolean).some((sel) => {
      if (sel.startsWith(".")) return (this.attrs.class || "").split(/\s+/).includes(sel.slice(1));
      const m = sel.match(/^\[([A-Za-z0-9_-]+)(?:([\^*]?)=['"]([^'"]*)['"])?\]$/);
      if (!m) return false;
      const actual = this.getAttribute(m[1]);
      if (actual === null) return false;
      if (m[2] === "") return actual === m[3];
      if (m[2] === "^") return actual.startsWith(m[3]);
      if (m[2] === "*") return actual.includes(m[3]);
      return true;
    });
  }
  closest(selList) { let cur = this; while (cur) { if (cur.nodeType === 1 && cur.matches(selList)) return cur; cur = cur.parentElement; } return null; }
  querySelectorAll(selList) {
    const out = [];
    const walk = (node) => {
      for (const c of node.children) {
        if (c.nodeType === 1 && c.matches(selList)) out.push(c);
        walk(c);
      }
    };
    walk(this);
    return out;
  }
  querySelector(selList) { return this.querySelectorAll(selList)[0] || null; }
  compareDocumentPosition() { return 4; }
}

const msgWrap = new MockNode("div", { "data-item-id": "m1" }).append(
  new MockNode("div", { "aria-label": "Message body" }, "Urgent invoice update required today.")
);
const body = new MockNode("body").append(
  new MockNode("div", { "data-app-section": "ConversationContainer" }).append(msgWrap)
);
const html = new MockNode("html").append(body);

let shadow = null;
const clipboardWrites = [];
let classifyCallCount = 0;
let pendingReanalyseCb = null;

const stage1OkA = {
  ok: true,
  data: {
    analysis_id: "inmail-run-1",
    classification_sha256: "b".repeat(64),
    classification: {
      verdict: "phishing with lower AI-text resemblance",
      display_verdict: "phishing with lower AI-text resemblance",
      confidence: 0.95,
      overall_phishing_probability: 0.95,
      phishing_subclass_margin: 0.88,
      trained: true,
      temperature: 1.2,
      legitimate_threshold: 0.8,
      phishing_threshold: 0.5,
      subclass_margin_threshold: 0.0,
      decision_reason: "phishing_threshold_and_subclass_margin_met",
      latency_ms: 12,
      probabilities: {
        "legitimate email": 0.05,
        "phishing with lower AI-text resemblance": 0.90,
        "phishing with higher AI-text resemblance": 0.05
      }
    }
  }
};

const doc = {
  readyState: "complete",
  body,
  documentElement: html,
  title: "Outlook",
  createElement: (tag) => {
    const n = new MockNode(tag);
    n.attachShadow = () => { shadow = new MockNode("#shadow-root"); shadow.nodeType = 11; return shadow; };
    return n;
  },
  createElementNS: (_ns, tag) => new MockNode(tag),
  createTextNode: (t) => new MockNode("#text", {}, t),
  querySelectorAll: (s) => html.querySelectorAll(s),
  querySelector: (s) => html.querySelector(s),
  addEventListener: () => {}
};

const win = {
  location: { hostname: "outlook.office.com", href: "https://outlook.office.com/mail/" },
  getComputedStyle: () => ({ display: "block", visibility: "visible", backgroundColor: "rgb(255, 255, 255)" }),
  matchMedia: () => ({ matches: false, addEventListener: () => {} }),
  setTimeout: () => 1,
  clearTimeout: () => {},
  addEventListener: () => {}
};

const chromeMock = {
  runtime: {
    lastError: null,
    sendMessage: (payload, cb) => {
      if (payload.type === "FYP_GET_INMAIL_PREFS") {
        cb({ ok: true, prefs: { configured: true, autoAnalyseWebmail: false, autoIncludeCommentary: false } });
        return;
      }
      if (payload.type === "FYP_CLASSIFY") {
        classifyCallCount += 1;
        if (classifyCallCount === 1) {
          cb(stage1OkA);
          return;
        }
        // Hold second call (Re-analyse) in flight so we can inspect UI mid-flight!
        pendingReanalyseCb = cb;
        return;
      }
      cb({ ok: false });
    }
  }
};

class FakeMutationObserver { observe() {} disconnect() {} }
const ctx = vm.createContext({
  window: win,
  document: doc,
  chrome: chromeMock,
  navigator: { clipboard: { writeText: async (t) => { clipboardWrites.push(t); } } },
  MutationObserver: FakeMutationObserver,
  Node: { DOCUMENT_POSITION_FOLLOWING: 4 }
});

vm.runInContext(INMAIL_SRC, ctx);

(async () => {
  await new Promise((r) => setImmediate(r));
  const analyseBtn = shadow.querySelector(".pa-btn-primary");
  const llamaChk = shadow.querySelector(".pa-check");
  const resultWrap = shadow.querySelector(".pa-result-stack");
  const statusCallout = shadow.querySelector(".pa-banner");
  const verdictCallout = shadow.querySelector(".pa-verdict-card");
  const copyBtns = shadow.querySelectorAll(".pa-ghost-link");
  const copySummaryBtn = copyBtns[0];

  // Disable commentary so Stage 1 finishes synchronously
  llamaChk.checked = false;

  // 1. Initial Analyse renders verdict and enables Copy summary
  await analyseBtn.trigger("click");
  await new Promise((r) => setImmediate(r));
  const afterRun1ResultVisible = !resultWrap.hidden;
  const afterRun1CopyEnabled = !copySummaryBtn.disabled;
  const afterRun1BtnText = analyseBtn.textContent;
  await copySummaryBtn.trigger("click");
  const copiesAfterRun1 = clipboardWrites.length;

  // 2. Click Re-analyse -> while in flight, previous resultWrap MUST be hidden,
  //    verdict cleared, Copy summary disabled, and clicking Copy summary MUST be a no-op
  await analyseBtn.trigger("click");
  await new Promise((r) => setImmediate(r));
  const inFlightResultHidden = resultWrap.hidden;
  const inFlightVerdictEmpty = verdictCallout.children.length === 0;
  const inFlightCopyDisabled = copySummaryBtn.disabled;
  await copySummaryBtn.trigger("click");
  const copiesDuringInFlight = clipboardWrites.length;

  // 3. Resolve Re-analyse with failure -> showStatusNotice shows error, keeps result hidden,
  //    Copy summary disabled, and ui.currentAnalysis nulled (copy remains a no-op)
  pendingReanalyseCb({ ok: false, error: "Local bridge unavailable" });
  await new Promise((r) => setImmediate(r));
  const afterFailureResultHidden = resultWrap.hidden;
  const afterFailureStatusVisible = !statusCallout.hidden;
  const afterFailureStatusText = statusCallout.textContent;
  const afterFailureCopyDisabled = copySummaryBtn.disabled;
  await copySummaryBtn.trigger("click");
  const copiesAfterFailure = clipboardWrites.length;

  process.stdout.write(JSON.stringify({
    afterRun1ResultVisible,
    afterRun1CopyEnabled,
    afterRun1BtnText,
    copiesAfterRun1,
    inFlightResultHidden,
    inFlightVerdictEmpty,
    inFlightCopyDisabled,
    copiesDuringInFlight,
    afterFailureResultHidden,
    afterFailureStatusVisible,
    afterFailureStatusText,
    afterFailureCopyDisabled,
    copiesAfterFailure,
  }));
})();
"""
        res = self._run_node(js)
        self.assertTrue(res["afterRun1ResultVisible"])
        self.assertTrue(res["afterRun1CopyEnabled"])
        self.assertEqual(res["afterRun1BtnText"], "Re-analyse")
        self.assertEqual(res["copiesAfterRun1"], 1)
        self.assertTrue(res["inFlightResultHidden"])
        self.assertTrue(res["inFlightVerdictEmpty"])
        self.assertTrue(res["inFlightCopyDisabled"])
        self.assertEqual(res["copiesDuringInFlight"], 1)
        self.assertTrue(res["afterFailureResultHidden"])
        self.assertTrue(res["afterFailureStatusVisible"])
        self.assertIn("Local bridge unavailable", res["afterFailureStatusText"])
        self.assertTrue(res["afterFailureCopyDisabled"])
        self.assertEqual(res["copiesAfterFailure"], 1)

    def test_extension_unsupported_non_english_script_verdict_and_summary_runtime(self) -> None:
        js = r"""
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const mv3Dir = process.argv[1];
const POPUP_SRC = fs.readFileSync(path.join(mv3Dir, "popup.js"), "utf8");
const INMAIL_SRC = fs.readFileSync(path.join(mv3Dir, "inmail.js"), "utf8");

const nonLatinPayload = {
  analysis_id: "non-latin-run-1",
  classification_sha256: "d".repeat(64),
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
    latency_ms: 13,
    probabilities: {
      "legitimate email": 0.03,
      "phishing with lower AI-text resemblance": 0.96,
      "phishing with higher AI-text resemblance": 0.01
    }
  }
};

function makeEl(id = "") {
  const classes = new Set();
  const listeners = new Map();
  const el = {
    id,
    value: "",
    _text: "",
    hidden: false,
    disabled: false,
    checked: false,
    title: "",
    children: [],
    style: {},
    attrs: {},
    get className() { return Array.from(classes).join(" "); },
    set className(v) { classes.clear(); String(v || "").split(/\s+/).filter(Boolean).forEach((c) => classes.add(c)); },
    set textContent(v) { this.children = []; this._text = String(v ?? ""); },
    get textContent() { return this._text + this.children.map((c) => c.textContent || "").join(""); },
    classList: {
      add(...xs) { xs.forEach((x) => classes.add(x)); },
      remove(...xs) { xs.forEach((x) => classes.delete(x)); },
      toggle(x, f) { const want = f === undefined ? !classes.has(x) : Boolean(f); if (want) classes.add(x); else classes.delete(x); return want; },
      contains(x) { return classes.has(x); }
    },
    setAttribute(k, v) { this.attrs[k] = String(v); },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; },
    appendChild(c) { this.children.push(c); return c; },
    replaceChildren(...cs) { this.children = [...cs]; this._text = ""; },
    focus() {},
    addEventListener(type, fn) { if (!listeners.has(type)) listeners.set(type, []); listeners.get(type).push(fn); },
    async trigger(type, ev = {}) { for (const fn of (listeners.get(type) || [])) await fn(ev); },
    findByClass(cls) {
      if (classes.has(cls)) return this;
      for (const c of this.children) {
        if (c && typeof c.findByClass === "function") {
          const hit = c.findByClass(cls);
          if (hit) return hit;
        }
      }
      return null;
    }
  };
  return el;
}

async function runPopupCheck() {
  const byIdMap = new Map();
  const getEl = (id) => { if (!byIdMap.has(id)) byIdMap.set(id, makeEl(id)); return byIdMap.get(id); };
  getEl("settings-panel").hidden = true;
  getEl("result-section").hidden = true;
  getEl("error-callout").hidden = true;
  getEl("commentary-checkbox").checked = false;
  const docListeners = new Map();
  const clipboardWrites = [];
  const validToken = "T".repeat(40);
  const ctx = vm.createContext({
    window: { setTimeout: () => 1, clearTimeout: () => {} },
    document: {
      getElementById: getEl,
      createElement: (tag) => makeEl(tag),
      createElementNS: (_ns, tag) => makeEl(tag),
      createTextNode: (t) => ({ textContent: String(t) }),
      addEventListener: (type, fn) => { if (!docListeners.has(type)) docListeners.set(type, []); docListeners.get(type).push(fn); }
    },
    chrome: {
      runtime: { id: "a".repeat(32) },
      storage: { local: { get: (_k, cb) => cb({ bridgePort: 8511, bridgeToken: validToken, autoAnalyseWebmail: false, autoIncludeCommentary: false }), set: (_o, cb) => cb && cb() } },
      tabs: { query: async () => [], create: () => {} },
      scripting: { executeScript: async () => [] }
    },
    navigator: { clipboard: { writeText: async (t) => clipboardWrites.push(t) } },
    fetch: async (url) => ({
      ok: true,
      status: 200,
      json: async () => (url.endsWith("/health") ? { trained: true } : nonLatinPayload)
    }),
    AbortController,
    setTimeout: () => 1,
    clearTimeout: () => {}
  });
  vm.runInContext(POPUP_SRC, ctx);
  for (const fn of (docListeners.get("DOMContentLoaded") || [])) await fn();
  getEl("port-input").value = "8511";
  getEl("token-input").value = validToken;
  getEl("subject-input").value = "项目会议通知";
  getEl("body-input").value = "请于周四上午十点参加团队季度评审会议。";
  await getEl("analyse-input-btn").trigger("click");
  await getEl("copy-summary-btn").trigger("click");
  const subcopyNode = getEl("verdict-callout").findByClass("pa-verdict-subcopy");
  return {
    subcopy: subcopyNode ? subcopyNode.textContent : "",
    summary: clipboardWrites[0] || ""
  };
}

async function runInmailCheck() {
  function makeInmailNode(tag, attrs = {}, text = "") {
    const n = makeEl(tag);
    n.nodeType = tag === "#text" ? 3 : 1;
    n.tagName = tag.toUpperCase();
    n.attrs = { ...attrs };
    n._text = text;
    n.visible = true;
    n.parentElement = null;
    n.parentNode = null;
    n.isConnected = true;
    n.append = (...ks) => { ks.forEach((k) => n.appendChild(k)); return n; };
    const origAppend = n.appendChild.bind(n);
    n.appendChild = (c) => { c.parentElement = n.nodeType === 1 ? n : null; c.parentNode = n; return origAppend(c); };
    n.insertBefore = (c, ref) => {
      const idx = n.children.indexOf(ref);
      c.parentElement = n.nodeType === 1 ? n : null;
      c.parentNode = n;
      if (idx < 0) n.children.push(c); else n.children.splice(idx, 0, c);
      return c;
    };
    n.remove = () => {};
    n.hasAttribute = (k) => Object.prototype.hasOwnProperty.call(n.attrs, k);
    Object.defineProperty(n, "innerText", {
      get() {
        if (!n.visible || n.hidden) return "";
        let out = n._text;
        for (const c of n.children) { const t = c.innerText || ""; if (t) out += (out ? "\n" : "") + t; }
        return out;
      }
    });
    n.getBoundingClientRect = () => ({ width: 400, height: 40 });
    n.contains = (o) => { let cur = o; while (cur) { if (cur === n) return true; cur = cur.parentElement; } return false; };
    n.matches = (selList) => selList.split(",").map((s) => s.trim()).filter(Boolean).some((sel) => {
      if (sel.startsWith(".")) return n.classList.contains(sel.slice(1));
      const m = sel.match(/^\[([A-Za-z0-9_-]+)(?:([\^*]?)=['"]([^'"]*)['"])?\]$/);
      if (!m) return false;
      const actual = n.getAttribute(m[1]);
      if (actual === null) return false;
      if (m[2] === "") return actual === m[3];
      if (m[2] === "^") return actual.startsWith(m[3]);
      if (m[2] === "*") return actual.includes(m[3]);
      return true;
    });
    n.closest = (selList) => { let cur = n; while (cur) { if (cur.nodeType === 1 && cur.matches(selList)) return cur; cur = cur.parentElement; } return null; };
    n.querySelectorAll = (selList) => {
      const out = [];
      const walk = (node) => { for (const c of node.children) { if (c.nodeType === 1 && c.matches(selList)) out.push(c); walk(c); } };
      walk(n);
      return out;
    };
    n.querySelector = (selList) => n.querySelectorAll(selList)[0] || null;
    n.compareDocumentPosition = () => 4;
    return n;
  }

  const msgWrap = makeInmailNode("div", { "data-item-id": "m1" }).append(
    makeInmailNode("div", { "aria-label": "Message body" }, "请于周四上午十点参加团队季度评审会议。")
  );
  const body = makeInmailNode("body").append(
    makeInmailNode("div", { "data-app-section": "ConversationContainer" }).append(msgWrap)
  );
  const html = makeInmailNode("html").append(body);
  let shadow = null;
  const clipboardWrites = [];
  const ctx = vm.createContext({
    window: {
      location: { hostname: "outlook.office.com", href: "https://outlook.office.com/mail/" },
      getComputedStyle: () => ({ display: "block", visibility: "visible", backgroundColor: "rgb(255, 255, 255)" }),
      matchMedia: () => ({ matches: false, addEventListener: () => {} }),
      setTimeout: () => 1,
      clearTimeout: () => {},
      addEventListener: () => {}
    },
    document: {
      readyState: "complete",
      body,
      documentElement: html,
      title: "Outlook",
      createElement: (tag) => {
        const el = makeInmailNode(tag);
        el.attachShadow = () => { shadow = makeInmailNode("#shadow-root"); shadow.nodeType = 11; return shadow; };
        return el;
      },
      createElementNS: (_ns, tag) => makeInmailNode(tag),
      createTextNode: (t) => makeInmailNode("#text", {}, t),
      querySelectorAll: (s) => html.querySelectorAll(s),
      querySelector: (s) => html.querySelector(s),
      addEventListener: () => {}
    },
    chrome: {
      runtime: {
        lastError: null,
        sendMessage: (payload, cb) => {
          if (payload.type === "FYP_GET_INMAIL_PREFS") {
            cb({ ok: true, prefs: { configured: true, autoAnalyseWebmail: false, autoIncludeCommentary: false } });
            return;
          }
          if (payload.type === "FYP_CLASSIFY") {
            cb({ ok: true, data: nonLatinPayload });
            return;
          }
          cb({ ok: false });
        }
      }
    },
    navigator: { clipboard: { writeText: async (t) => clipboardWrites.push(t) } },
    MutationObserver: class { observe() {} disconnect() {} },
    Node: { DOCUMENT_POSITION_FOLLOWING: 4 }
  });
  vm.runInContext(INMAIL_SRC, ctx);
  await new Promise((r) => setImmediate(r));
  shadow.querySelector(".pa-check").checked = false;
  await shadow.querySelector(".pa-btn-primary").trigger("click");
  await new Promise((r) => setImmediate(r));
  await shadow.querySelectorAll(".pa-ghost-link")[0].trigger("click");
  const subcopyNode = shadow.querySelector(".pa-verdict-subcopy");
  return {
    subcopy: subcopyNode ? subcopyNode.textContent : "",
    summary: clipboardWrites[0] || ""
  };
}

(async () => {
  const popup = await runPopupCheck();
  const inmail = await runInmailCheck();
  process.stdout.write(JSON.stringify({ popup, inmail }));
})();
"""
        res = self._run_node(js)
        expected_subcopy = (
            "Predominantly non-Latin script was detected. "
            "The classifier is trained on English emails only, so this message "
            "was routed to manual review without forcing a label."
        )
        expected_reason_line = (
            "Abstention reason: predominantly non-Latin script detected (English-only classifier)"
        )
        for surface in ("popup", "inmail"):
            with self.subTest(surface=surface):
                self.assertEqual(res[surface]["subcopy"], expected_subcopy)
                self.assertNotIn("Neither the legitimate threshold", res[surface]["subcopy"])
                self.assertIn(expected_reason_line, res[surface]["summary"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
