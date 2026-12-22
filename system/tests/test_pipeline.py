# -*- coding: utf-8 -*-
"""Smoke tests for the Part 2 pipeline skeleton.

Run:  py -m pytest system/tests -q        (from the repo root)
      py system/tests/test_pipeline.py    (no pytest needed)

Commentary tests need a running Ollama with llama3.1:8b; they skip if the
service is unreachable so the suite still passes on a clean machine.
"""
import base64
import http.server
import os
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
sys.path.insert(0, SRC)

import requests  # noqa: E402

import commentary as commentary_module  # noqa: E402
from classifier import (  # noqa: E402
    Classification,
    DISPLAY,
    HIGHER_RESEMBLANCE_LABEL,
    LABELS,
    LEGITIMATE_LABEL,
    LOWER_RESEMBLANCE_LABEL,
    UNCERTAIN_OUTCOME,
    DistilBertClassifier,
    decide_from_probabilities,
)
from commentary import _require_loopback_endpoint, generate  # noqa: E402
from email_input import (  # noqa: E402
    MAX_EML_BYTES,
    MAX_HEADER_CHARS,
    NON_LATIN_SCRIPT_NOTE,
    InputValidationError,
    from_eml_bytes,
    from_pasted_text,
)
from pipeline import (  # noqa: E402
    Pipeline,
    UNSUPPORTED_NON_ENGLISH_SCRIPT_REASON,
    is_predominantly_non_latin_script,
)

SAMPLE_EML = b"""From: "PayPal Support" <service@pp-secure-account.net>
Reply-To: billing@other-domain.example
To: user@example.com
Subject: Your account will be suspended in 24 hours
Authentication-Results: mx.example.com; spf=fail; dkim=none; dmarc=fail
Received: from a.example.com by mx.example.com; Mon, 1 Jan 2026 00:00:00 +0000
Content-Type: text/plain; charset="utf-8"

Verify your password and billing details at http://pp-secure-account.net/verify
"""


def _ollama_up() -> bool:
    try:
        return requests.get("http://localhost:11434/api/tags", timeout=2).ok
    except requests.RequestException:
        return False


class TestEmailInput(unittest.TestCase):
    def test_pasted_splits_subject(self):
        ev = from_pasted_text("Subject: Hello there\nBody line one.")
        self.assertEqual(ev.subject, "Hello there")
        self.assertEqual(ev.body_text, "Body line one.")
        self.assertEqual(ev.source, "pasted")

    def test_pasted_without_subject_is_all_body(self):
        ev = from_pasted_text("Just a body.")
        self.assertEqual(ev.subject, "")
        self.assertIn("Just a body", ev.body_text)

    def test_pasted_exposes_no_header_evidence(self):
        """Thesis Figure 1: pasted input carries subject and body only."""
        ev = from_pasted_text("Subject: X\nY")
        self.assertEqual(ev.from_addr, "")
        self.assertEqual(ev.authentication_results, "")

    def test_eml_extracts_header_evidence(self):
        ev = from_eml_bytes(SAMPLE_EML)
        self.assertEqual(ev.source, "eml")
        self.assertEqual(ev.from_display, "PayPal Support")
        self.assertEqual(ev.from_addr, "service@pp-secure-account.net")
        self.assertEqual(ev.reply_to, "billing@other-domain.example")
        self.assertIn("spf=fail", ev.authentication_results)
        self.assertEqual(ev.received_count, 1)

    def test_summary_lines_flag_reply_to_mismatch(self):
        lines = "\n".join(from_eml_bytes(SAMPLE_EML).summary_lines())
        self.assertIn("Reply-To differs", lines)
        self.assertIn("Authentication-Results", lines)
        self.assertIn("not independently verified", lines)

    def test_reply_to_without_sender_does_not_report_a_mismatch(self):
        evidence = from_eml_bytes(b"Reply-To: reply@example.invalid\r\n\r\nMessage")
        self.assertEqual(evidence.reply_to, "reply@example.invalid")
        self.assertFalse(evidence.reply_to_differs)
        self.assertNotIn("Reply-To differs", "\n".join(evidence.summary_lines()))

    def test_oversized_eml_is_rejected(self):
        with self.assertRaisesRegex(InputValidationError, "exceeds"):
            from_eml_bytes(b"x" * (MAX_EML_BYTES + 1))

    def test_unknown_charset_is_rejected_safely(self):
        raw = b"""Subject: unsupported charset
Content-Type: text/plain; charset="x-unknown-charset"
Content-Transfer-Encoding: base64

SGVsbG8=
"""
        with self.assertRaisesRegex(InputValidationError, "character encoding"):
            from_eml_bytes(raw)

    def test_oversized_header_is_rejected(self):
        raw = (
            b"Subject: "
            + b"x" * (MAX_HEADER_CHARS + 1)
            + b"\nContent-Type: text/plain; charset=utf-8\n\nshort body"
        )
        with self.assertRaisesRegex(InputValidationError, "header length"):
            from_eml_bytes(raw)

    def test_malformed_multipart_is_rejected(self):
        raw = b"""Subject: malformed
Content-Type: multipart/mixed; boundary="open"

--open
Content-Type: text/plain

body without a closing boundary
"""
        with self.assertRaisesRegex(InputValidationError, "malformed MIME"):
            from_eml_bytes(raw)

    def test_pasted_empty_and_whitespace_rejected_but_subject_only_allowed(self):
        for empty_sample in ("", "   ", "\r\n\t  ", "Subject:   \n   "):
            with self.subTest(sample=repr(empty_sample)):
                with self.assertRaises(InputValidationError):
                    from_pasted_text(empty_sample)
        ev = from_pasted_text("Subject: Urgent invoice reminder")
        self.assertEqual(ev.subject, "Urgent invoice reminder")
        self.assertEqual(ev.body_text, "")

    def test_eml_without_readable_body_text_is_rejected(self):
        cases = {
            "empty_bytes": b"",
            "whitespace_only": b"   \r\n\t  ",
            "header_only_no_subject": b"From: sender@example.org\r\nTo: user@example.org\r\n\r\n",
            "header_only_with_subject": (
                b"From: sender@example.org\r\n"
                b"Subject: Urgent invoice overdue\r\n"
                b"Content-Type: text/plain; charset=utf-8\r\n\r\n   \r\n"
            ),
            "image_only": (
                b"From: sender@example.org\r\n"
                b"Subject: Scan attached\r\n"
                b"Content-Type: image/png\r\n"
                b"Content-Transfer-Encoding: base64\r\n\r\n"
                b"iVBORw0KGgo=\r\n"
            ),
            "attachment_only_with_subject": (
                b"From: billing@example.org\r\n"
                b"Subject: Urgent invoice PDF attached\r\n"
                b"MIME-Version: 1.0\r\n"
                b"Content-Type: multipart/mixed; boundary=\"ATT\"\r\n\r\n"
                b"--ATT\r\n"
                b"Content-Type: application/pdf; name=\"invoice.pdf\"\r\n"
                b"Content-Disposition: attachment; filename=\"invoice.pdf\"\r\n\r\n"
                b"%PDF-1.4\r\n"
                b"--ATT--\r\n"
            ),
            "html_image_only": (
                b"From: promo@example.org\r\n"
                b"Subject: Action required\r\n"
                b"Content-Type: text/html; charset=utf-8\r\n\r\n"
                b"<html><body><a href=\"https://verify.example\"><img src=\"cid:img1\"/></a></body></html>\r\n"
            ),
            "html_nbsp_and_image_only": (
                b"From: promo@example.org\r\n"
                b"Subject: Action required\r\n"
                b"Content-Type: text/html; charset=utf-8\r\n\r\n"
                b"<html><body>&nbsp; &#160; <img src=\"cid:img1\"/></body></html>\r\n"
            ),
        }
        for name, raw in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(InputValidationError) as ctx:
                    from_eml_bytes(raw)
                if name != "empty_bytes":
                    msg = str(ctx.exception).lower()
                    self.assertIn("readable message body text", msg)
                    self.assertIn("attachments and images are not inspected", msg)

    def test_zero_width_and_invisible_format_only_inputs_are_rejected(self):
        for invisible_paste in (
            "\u200b\u200c\ufeff",
            "\u200d\u2060\u00ad\u200e\u200f",
            "Subject: \u200b\ufeff\n\u200c\u200d",
            "\x00\x07\x1f",
        ):
            with self.subTest(pasted=repr(invisible_paste)):
                with self.assertRaises(InputValidationError):
                    from_pasted_text(invisible_paste)

        invisible_emls = {
            "plain_zero_width_only": (
                "From: sender@example.org\r\n"
                "Subject: Urgent invoice\r\n"
                "Content-Type: text/plain; charset=utf-8\r\n\r\n"
                "\u200b\u200c\ufeff\r\n"
            ).encode("utf-8"),
            "html_zero_width_entities_and_image": (
                b"From: promo@example.org\r\n"
                b"Subject: Action required\r\n"
                b"Content-Type: text/html; charset=utf-8\r\n\r\n"
                b"<html><body><p>&#8203;&zwnj;&zwj;&shy;</p><img src=\"cid:1\"></body></html>\r\n"
            ),
            "html_raw_zero_width_and_image": (
                "From: promo@example.org\r\n"
                "Subject: Action required\r\n"
                "Content-Type: text/html; charset=utf-8\r\n\r\n"
                "<html><body><p>\u200b\u200c\ufeff</p><img src=\"cid:1\"></body></html>\r\n"
            ).encode("utf-8"),
        }
        for name, raw in invisible_emls.items():
            with self.subTest(eml=name):
                with self.assertRaises(InputValidationError) as ctx:
                    from_eml_bytes(raw)
                msg = str(ctx.exception).lower()
                self.assertIn("readable message body text", msg)
                self.assertIn("attachments and images are not inspected", msg)

    def test_corrupt_base64_eml_body_is_rejected_and_valid_base64_decodes(self):
        corrupt_cases = [
            (
                "non_base64_chars",
                b"Subject: Corrupt\r\n"
                b"Content-Type: text/plain; charset=utf-8\r\n"
                b"Content-Transfer-Encoding: base64\r\n\r\n"
                b"!!!NOT_VALID_BASE64!!!\r\n",
                "malformed base64",
            ),
            (
                "bad_padding",
                b"Subject: Bad padding\r\n"
                b"Content-Type: text/plain; charset=utf-8\r\n"
                b"Content-Transfer-Encoding: base64\r\n\r\n"
                b"SGVsbG8\r\n",
                "malformed base64",
            ),
            (
                "invalid_utf8_bytes_in_base64",
                b"Subject: Invalid UTF-8\r\n"
                b"Content-Type: text/plain; charset=utf-8\r\n"
                b"Content-Transfer-Encoding: base64\r\n\r\n"
                b"////\r\n",
                "character encoding",
            ),
            (
                "multipart_corrupt_html_base64",
                b"Subject: Multipart corrupt\r\n"
                b"MIME-Version: 1.0\r\n"
                b"Content-Type: multipart/alternative; boundary=\"ALT\"\r\n\r\n"
                b"--ALT\r\n"
                b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
                b"Plain fallback body.\r\n"
                b"--ALT\r\n"
                b"Content-Type: text/html; charset=utf-8\r\n"
                b"Content-Transfer-Encoding: base64\r\n\r\n"
                b"***CORRUPT***\r\n"
                b"--ALT--\r\n",
                "malformed base64",
            ),
        ]
        for name, raw, pattern in corrupt_cases:
            with self.subTest(case=name):
                with self.assertRaisesRegex(InputValidationError, pattern):
                    from_eml_bytes(raw)

        # Valid wrapped base64 UTF-8 body decodes cleanly
        body_text = "Quarterly review meeting is scheduled for Thursday at 14:00 in Room 4B.\nBest regards, Team."
        encoded = base64.b64encode(body_text.encode("utf-8")).decode("ascii")
        wrapped = "\r\n".join(encoded[i : i + 32] for i in range(0, len(encoded), 32))
        valid_raw = (
            "From: Team <team@example.org>\r\n"
            "Subject: Meeting schedule\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            "Content-Transfer-Encoding: BASE64\r\n\r\n"
            f"{wrapped}\r\n"
        ).encode("ascii")
        ev = from_eml_bytes(valid_raw)
        self.assertEqual(ev.body_text, body_text)


class TestClassifier(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.clf = DistilBertClassifier()

    def test_reports_untrained_head(self):
        self.assertFalse(self.clf.trained,
                         "no fine-tuned model present yet; must self-report")

    def test_all_three_probabilities_returned(self):
        c = self.clf.classify("Subject: Test\nHello.")
        self.assertEqual(set(c.probabilities), set(LABELS))
        self.assertAlmostEqual(sum(c.probabilities.values()), 1.0, places=2)

    def test_abstains_below_threshold(self):
        c = self.clf.classify("Subject: Test\nHello.")
        self.assertIn(c.verdict, LABELS + [UNCERTAIN_OUTCOME])

    def test_high_threshold_forces_abstention(self):
        clf = DistilBertClassifier(threshold=0.999)
        self.assertEqual(
            clf.classify("Subject: A\nB").verdict,
            UNCERTAIN_OUTCOME,
        )

    def test_latency_within_measured_envelope(self):
        c = self.clf.classify("Subject: Test\n" + "word " * 300)
        self.assertLess(c.latency_ms, 2000,
                        "see system/HARDWARE-FEASIBILITY.md: expect <200 ms")

    def test_exact_research_label_display(self):
        self.assertEqual(
            [DISPLAY[label] for label in LABELS],
            [
                "legitimate email",
                "phishing with lower AI-text resemblance",
                "phishing with higher AI-text resemblance",
            ],
        )

    def test_two_level_decision_policy(self):
        cases = [
            ([0.80, 0.10, 0.10], LEGITIMATE_LABEL),
            ([0.20, 0.50, 0.30], LOWER_RESEMBLANCE_LABEL),
            ([0.20, 0.30, 0.50], HIGHER_RESEMBLANCE_LABEL),
            ([0.20, 0.41, 0.39], UNCERTAIN_OUTCOME),
            ([0.45, 0.30, 0.25], UNCERTAIN_OUTCOME),
        ]
        for probabilities, expected in cases:
            verdict, *_rest = decide_from_probabilities(
                probabilities,
                legitimate_threshold=0.70,
                phishing_threshold=0.70,
                subclass_margin_threshold=0.15,
            )
            self.assertEqual(verdict, expected)

    def test_model_loading_is_local_only(self):
        tokenizer = MagicMock()
        model = MagicMock()
        with patch(
            "classifier.AutoTokenizer.from_pretrained",
            return_value=tokenizer,
        ) as load_tokenizer, patch(
            "classifier.AutoModelForSequenceClassification.from_pretrained",
            return_value=model,
        ) as load_model:
            DistilBertClassifier()
        self.assertTrue(load_tokenizer.call_args.kwargs["local_files_only"])
        self.assertTrue(load_model.call_args.kwargs["local_files_only"])

    def test_incomplete_model_directory_is_not_reported_as_trained(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "artifact is incomplete"):
                DistilBertClassifier(model_dir=directory)

    def test_invalid_calibration_is_rejected_during_loading(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "config.json").write_text(
                json.dumps(
                    {
                        "id2label": {
                            str(index): label for index, label in enumerate(LABELS)
                        }
                    }
                ),
                encoding="utf-8",
            )
            (root / "calibration.json").write_text(
                json.dumps(
                    {
                        "temperature": 0,
                        "legitimate_threshold": -1,
                        "phishing_threshold": 2,
                        "subclass_margin_threshold": 3,
                    }
                ),
                encoding="utf-8",
            )
            for name in ("evaluation.json", "run_config.json"):
                (root / name).write_text("{}", encoding="utf-8")
            (root / "model.safetensors").write_bytes(b"candidate")
            model = MagicMock()
            with patch(
                "classifier.AutoTokenizer.from_pretrained",
                return_value=MagicMock(),
            ), patch(
                "classifier.AutoModelForSequenceClassification.from_pretrained",
                return_value=model,
            ):
                with self.assertRaisesRegex(ValueError, "temperature"):
                    DistilBertClassifier(model_dir=directory)


class TestCommentaryFailureState(unittest.TestCase):
    def test_connection_failure_is_not_successful_commentary(self):
        with patch(
            "commentary.requests.post",
            side_effect=requests.ConnectionError("offline"),
        ):
            commentary = generate(
                LEGITIMATE_LABEL,
                0.91,
                ["Subject: test"],
            )
        self.assertFalse(commentary.ok)
        self.assertEqual(commentary.text, "")
        self.assertIn("ConnectionError", commentary.error)

    def test_redirects_are_not_followed(self):
        response = MagicMock(status_code=302)
        with patch(
            "commentary.requests.post",
            return_value=response,
        ) as post:
            commentary = generate(
                LEGITIMATE_LABEL,
                0.91,
                ["Subject: test"],
            )
        self.assertFalse(commentary.ok)
        self.assertEqual(commentary.text, "")
        self.assertIn("RequestException", commentary.error)
        self.assertFalse(post.call_args.kwargs["allow_redirects"])

    def test_malformed_json_is_a_controlled_failure(self):
        response = MagicMock(status_code=200)
        response.raise_for_status.return_value = None
        response.json.side_effect = ValueError("invalid JSON")
        with patch("commentary.requests.post", return_value=response):
            commentary = generate(
                LEGITIMATE_LABEL,
                0.91,
                ["Subject: test"],
            )
        self.assertFalse(commentary.ok)
        self.assertEqual(commentary.text, "")
        self.assertIn("ValueError", commentary.error)

    def test_require_loopback_endpoint_blocks_backslash_userinfo_and_control_chars(self):
        for valid_url in (
            "http://localhost:11434/api/generate",
            "http://127.0.0.1:11434/api/generate",
            "http://[::1]:11434/api/generate",
        ):
            with self.subTest(valid_url=valid_url):
                _require_loopback_endpoint(valid_url)

        bad_urls = (
            "",
            "http://evil.com\\@127.0.0.1:11434/api/generate",
            "http://127.0.0.1:11434\\@evil.com/api/generate",
            "http://user:pass@127.0.0.1:11434/api/generate",
            "http://@localhost:11434/api/generate",
            "http://localhost:11434/api/generate\r\nX-Test: 1",
            " http://localhost:11434/api/generate",
            "http://localhost:11434/api/generate\x00",
            "http://example.com:11434/api/generate",
            "ftp://localhost:11434/api/generate",
        )
        for bad_url in bad_urls:
            with self.subTest(bad_url=repr(bad_url)):
                with self.assertRaisesRegex(RuntimeError, "loopback URL"):
                    _require_loopback_endpoint(bad_url)

    def test_commentary_ignores_http_proxy_environment_variables(self):
        class _LoopbackOllamaHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                payload = json.dumps(
                    {
                        "response": json.dumps({"evidence_ids": [], "advice_id": 1}),
                        "eval_count": 10,
                        "eval_duration": 500_000_000,
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format, *args):
                return

        server = http.server.HTTPServer(("127.0.0.1", 0), _LoopbackOllamaHandler)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            proxy_env = {
                "HTTP_PROXY": "http://proxy.evil.invalid:8080",
                "HTTPS_PROXY": "http://proxy.evil.invalid:8080",
                "ALL_PROXY": "http://proxy.evil.invalid:8080",
                "http_proxy": "http://proxy.evil.invalid:8080",
                "https_proxy": "http://proxy.evil.invalid:8080",
                "all_proxy": "http://proxy.evil.invalid:8080",
                "NO_PROXY": "",
                "no_proxy": "",
            }
            with patch.dict(os.environ, proxy_env, clear=False), patch.object(
                commentary_module,
                "OLLAMA_URL",
                f"http://127.0.0.1:{port}/api/generate",
            ):
                result = generate(
                    LEGITIMATE_LABEL,
                    0.91,
                    ["Subject: Meeting notes"],
                    timeout_s=5,
                )
            self.assertTrue(result.ok, result.error)
            self.assertIn("Review the message in context.", result.text)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3.0)


class TestNonLatinScriptGuard(unittest.TestCase):
    def test_script_detector_flags_predominantly_non_latin_and_allows_english(self):
        non_latin_samples = [
            ("周四项目进度会议通知", "各位同事，明天下午两点在B座302会议室召开季度项目会，请准时参加。"),
            ("会议通知", "明天下午两点开会，详情见 https://intranet.company.example/meetings/2026/agenda"),
            ("明日の会議について", "お疲れ様です。明日の14時から会議室Bにて定例会議を行います。"),
            ("회의 안내", "안녕하세요. 내일 오후 2시에 프로젝트 회의가 있습니다."),
            ("تذكير بالاجتماع", "مرحبا بالجميع، سيعقد الاجتماع غدا الساعة الثانية بعد الظهر."),
            ("Напоминание о встрече", "Здравствуйте, встреча состоится завтра в 14:00 в комнате 302."),
            ("แจ้งเตือนการประชุม", "สวัสดีครับ พรุ่งนี้มีการประชุมเวลา 14:00 น."),
            ("बैठक की सूचना", "नमस्ते, कल दोपहर 2 बजे परियोजना बैठक होगी।"),
        ]
        for subject, body in non_latin_samples:
            with self.subTest(subject=subject):
                self.assertTrue(is_predominantly_non_latin_script(subject, body))

        latin_samples = [
            ("Quarterly project review", "Hello team, please add slide updates before Wednesday afternoon."),
            ("Café résumé for Songailaitė", "Please review the naïve résumé before Thursday."),
            ("Project update", "Please confirm the agenda before Friday. Best regards, 张伟"),
        ]
        for subject, body in latin_samples:
            with self.subTest(subject=subject):
                self.assertFalse(is_predominantly_non_latin_script(subject, body))

    def test_pipeline_routes_non_latin_email_to_manual_review_preserving_probabilities(self):
        fake_clf = MagicMock()
        raw_probs = {
            LEGITIMATE_LABEL: 0.0310,
            LOWER_RESEMBLANCE_LABEL: 0.9673,
            HIGHER_RESEMBLANCE_LABEL: 0.0017,
        }
        fake_clf.classify.return_value = Classification(
            probabilities=dict(raw_probs),
            verdict=LOWER_RESEMBLANCE_LABEL,
            confidence=0.9690,
            overall_phishing_probability=0.9690,
            phishing_subclass_margin=0.9965,
            trained=True,
            temperature=1.20,
            legitimate_threshold=0.80,
            phishing_threshold=0.50,
            subclass_margin_threshold=0.00,
            decision_reason="phishing_threshold_and_subclass_margin_met",
            latency_ms=25.4,
        )
        pipe = object.__new__(Pipeline)
        pipe.classifier = fake_clf
        pipe.commentary_model = None

        zh_email = (
            "Subject: 周四项目进度会议通知\n"
            "各位同事，您好！本周四下午两点将在302会议室召开季度项目进度会，请准时参加。"
        )
        res = pipe.analyse_text(zh_email, with_commentary=False)
        self.assertEqual(res.classification.verdict, UNCERTAIN_OUTCOME)
        self.assertEqual(
            res.classification.decision_reason,
            UNSUPPORTED_NON_ENGLISH_SCRIPT_REASON,
        )
        self.assertEqual(res.classification.probabilities, raw_probs)
        self.assertAlmostEqual(res.classification.overall_phishing_probability, 0.9690)
        self.assertAlmostEqual(res.classification.phishing_subclass_margin, 0.9965)
        self.assertAlmostEqual(res.classification.legitimate_threshold, 0.80)
        self.assertAlmostEqual(res.classification.phishing_threshold, 0.50)
        self.assertAlmostEqual(res.classification.subclass_margin_threshold, 0.00)
        self.assertIn(NON_LATIN_SCRIPT_NOTE, res.evidence.notes)
        self.assertTrue(
            any(line.startswith("Script notice:") for line in res.evidence.summary_lines())
        )

        # English email keeps the classifier verdict untouched
        en_res = pipe.analyse_text(
            "Subject: Urgent invoice\nPlease confirm the transfer today.",
            with_commentary=False,
        )
        self.assertEqual(en_res.classification.verdict, LOWER_RESEMBLANCE_LABEL)
        self.assertEqual(
            en_res.classification.decision_reason,
            "phishing_threshold_and_subclass_margin_met",
        )
        self.assertNotIn(NON_LATIN_SCRIPT_NOTE, en_res.evidence.notes)


@unittest.skipUnless(_ollama_up(), "Ollama not running")
class TestCommentary(unittest.TestCase):
    def test_commentary_is_grounded_and_not_refused(self):
        ev = from_eml_bytes(SAMPLE_EML)
        cm = generate(LOWER_RESEMBLANCE_LABEL, 0.91,
                      ev.summary_lines())
        self.assertFalse(cm.refused, f"model refused: {cm.text[:120]}")
        self.assertTrue(cm.ok, cm.error)
        self.assertTrue(any(cue in cm.text for cue in (
            "The reply address differs from the sender address.",
            "The email supplies an authentication results header.",
        )), cm.text)
        self.assertIn("Verify unexpected requests using contact details you already trust.", cm.text)

    def test_pipeline_end_to_end(self):
        from pipeline import Pipeline
        r = Pipeline().analyse_eml(SAMPLE_EML)
        self.assertIn(
            r.classification.verdict,
            LABELS + [UNCERTAIN_OUTCOME],
        )
        self.assertIsNotNone(r.commentary)


if __name__ == "__main__":
    unittest.main(verbosity=2)
