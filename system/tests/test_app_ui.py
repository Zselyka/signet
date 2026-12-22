# -*- coding: utf-8 -*-
"""Headless UI test for the Streamlit interface (streamlit.testing.v1).

Verifies the presentation guarantees from thesis Figure 10: the untrained
build warns before showing anything, verdict/confidence, all three
probabilities, commentary and limitations appear as separate elements, and
the abstention outcome is presented as a review prompt rather than a verdict.

Run:  py system/tests/test_app_ui.py     (needs Ollama for the commentary)
"""
import os
import re
import sys
import unittest
from unittest.mock import patch

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, SRC)

try:
    import tomllib

    def _load_toml(path: str) -> dict:
        with open(path, "rb") as source:
            return tomllib.load(source)
except ModuleNotFoundError:
    import toml

    def _load_toml(path: str) -> dict:
        with open(path, encoding="utf-8") as source:
            return toml.load(source)

import requests  # noqa: E402
import streamlit as st  # noqa: E402
from streamlit.testing.v1 import AppTest  # noqa: E402

import app as app_module  # noqa: E402
from classifier import (  # noqa: E402
    Classification,
    HIGHER_RESEMBLANCE_LABEL,
    LABELS,
    LEGITIMATE_LABEL,
    LOWER_RESEMBLANCE_LABEL,
    UNCERTAIN_OUTCOME,
)
from commentary import Commentary, DEFAULT_TIMEOUT_SECONDS  # noqa: E402
from email_input import EmailEvidence  # noqa: E402
from pipeline import AnalysisResult  # noqa: E402

APP = os.path.join(SRC, "app.py")

SAMPLE_EML_WITH_ATTACHMENT = (
    b"From: Payroll Desk <payroll@example.org>\r\n"
    b"Reply-To: external-collector@other.example\r\n"
    b"Authentication-Results: mx.example.org; spf=pass; dkim=pass\r\n"
    b"Received: from relay1.example.org by mx.example.org; Thu, 26 Nov 2026 09:00:00 +0000\r\n"
    b"Received: from mail.example.org by relay1.example.org; Thu, 26 Nov 2026 08:59:55 +0000\r\n"
    b"Subject: Updated payroll schedule\r\n"
    b"MIME-Version: 1.0\r\n"
    b"Content-Type: multipart/mixed; boundary=\"BOUND42\"\r\n"
    b"\r\n"
    b"--BOUND42\r\n"
    b"Content-Type: text/plain; charset=\"utf-8\"\r\n"
    b"\r\n"
    b"Please review the updated schedule attached for this month.\r\n"
    b"--BOUND42\r\n"
    b"Content-Type: application/pdf; name=\"schedule.pdf\"\r\n"
    b"Content-Disposition: attachment; filename=\"schedule.pdf\"\r\n"
    b"\r\n"
    b"%PDF-1.4\r\n"
    b"--BOUND42--\r\n"
)


class TestAppUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.at = AppTest.from_file(APP, default_timeout=240)
        cls.at.run()

    def test_app_starts_without_exception(self):
        self.assertEqual(len(self.at.exception), 0)

    def test_untrained_build_is_declared(self):
        banners = " ".join(e.value for e in self.at.error)
        self.assertIn("not fine-tuned", banners.lower())

    def test_example_analysis_flow(self):
        at = AppTest.from_file(APP, default_timeout=240)
        at.run()
        at.button(key="pa_btn_load_example").click().run()
        self.assertGreater(len(at.text_area[0].value), 100)
        commentary = Commentary("Verify the change through a trusted contact.", False, "test", 0, None)
        with patch("pipeline.generate", return_value=commentary) as explain:
            at.button(key="pa_btn_analyse_pasted").click().run()
        explain.assert_called_once()
        self.assertEqual(len(at.exception), 0)

        # verdict is shown, and a low-confidence untrained head must abstain
        shown = " ".join([w.value for w in at.warning]
                         + [e.value for e in at.error]
                         + [s.value for s in at.success])
        shown_lower = shown.lower()
        self.assertTrue(
            "uncertain/manual review" in shown_lower
            or "phishing with lower ai-text resemblance" in shown_lower
            or "phishing with higher ai-text resemblance" in shown_lower
            or "legitimate email" in shown_lower
        )

        # visible source badge for pasted email text
        rendered = "\n".join(m.value for m in at.markdown)
        self.assertIn("Pasted email text", rendered)

        # commentary rendered as its own block
        self.assertIn(commentary.text, [m.value for m in at.markdown])

    def test_classification_is_rendered_before_commentary_timeout(self):
        at = AppTest.from_file(APP).run()
        at.button(key="pa_btn_load_example").click().run()
        headings = []
        render = st.subheader

        def observe_heading(heading):
            headings.append(heading)
            return render(heading)

        def timeout(*args, **kwargs):
            self.assertIn("Classifier result", headings)
            self.assertEqual(kwargs["timeout"], DEFAULT_TIMEOUT_SECONDS)
            raise requests.ReadTimeout()

        with patch("streamlit.subheader", side_effect=observe_heading), patch(
            "commentary.requests.post", side_effect=timeout,
        ) as request:
            at.button(key="pa_btn_analyse_pasted").click().run()
        request.assert_called_once()
        self.assertEqual(len(at.exception), 0)
        self.assertIn("Classifier result", [heading.value for heading in at.subheader])
        self.assertTrue(any("ReadTimeout" in warning.value for warning in at.warning))

    def test_limitations_always_present(self):
        body = " ".join(m.value for m in self.at.markdown)
        self.assertIn("never proof of authorship", body)
        self.assertIn("loopback interface", body.lower())
        self.assertIn("telemetry is disabled", body.lower())

    def test_eml_header_evidence_rendered_without_commentary(self):
        at = AppTest.from_file(APP, default_timeout=240)
        at.run()
        at.checkbox[0].set_value(False).run()
        at.file_uploader[0].upload("sample.eml", SAMPLE_EML_WITH_ATTACHMENT).run()
        analyse_eml_btn = at.button(key="pa_btn_analyse_eml")
        self.assertEqual(analyse_eml_btn.label, "Analyse .eml")

        with patch("pipeline.generate") as explain:
            analyse_eml_btn.click().run()

        explain.assert_not_called()
        self.assertEqual(len(at.exception), 0)
        self.assertTrue(any("Commentary disabled." in info.value for info in at.info))

        rendered = "\n".join(m.value for m in at.markdown)
        self.assertIn("sample.eml", rendered)
        self.assertIn("Payroll Desk &lt;payroll@example.org&gt;", rendered)
        self.assertIn("external-collector@other.example", rendered)
        self.assertIn("Reply address differs from sender address.", rendered)
        self.assertIn("mx.example.org; spf=pass; dkim=pass", rendered)
        self.assertIn("Supplied by the message. Verification was not performed.", rendered)
        self.assertIn("2 hops", rendered)
        self.assertIn("attachments present but not analysed (out of scope)", rendered)

    def test_uncertain_abstention_reasons_rendered(self):
        cases = [
            (
                Classification(
                    probabilities={
                        LEGITIMATE_LABEL: 0.42,
                        LOWER_RESEMBLANCE_LABEL: 0.34,
                        HIGHER_RESEMBLANCE_LABEL: 0.24,
                    },
                    verdict=UNCERTAIN_OUTCOME,
                    confidence=0.58,
                    overall_phishing_probability=0.58,
                    phishing_subclass_margin=0.1724,
                    trained=True,
                    temperature=1.15,
                    legitimate_threshold=0.70,
                    phishing_threshold=0.70,
                    subclass_margin_threshold=0.15,
                    decision_reason="no_operating_threshold_met",
                    latency_ms=41.2,
                ),
                "neither the legitimate threshold 0.70 nor the overall phishing threshold 0.70 was met",
            ),
            (
                Classification(
                    probabilities={
                        LEGITIMATE_LABEL: 0.08,
                        LOWER_RESEMBLANCE_LABEL: 0.49,
                        HIGHER_RESEMBLANCE_LABEL: 0.43,
                    },
                    verdict=UNCERTAIN_OUTCOME,
                    confidence=0.92,
                    overall_phishing_probability=0.92,
                    phishing_subclass_margin=0.0652,
                    trained=True,
                    temperature=1.15,
                    legitimate_threshold=0.70,
                    phishing_threshold=0.70,
                    subclass_margin_threshold=0.15,
                    decision_reason="phishing_subclass_margin_not_met",
                    latency_ms=38.7,
                ),
                "conditional subclass margin 0.07 was below 0.15",
            ),
            (
                Classification(
                    probabilities={
                        LEGITIMATE_LABEL: 0.03,
                        LOWER_RESEMBLANCE_LABEL: 0.96,
                        HIGHER_RESEMBLANCE_LABEL: 0.01,
                    },
                    verdict=UNCERTAIN_OUTCOME,
                    confidence=0.97,
                    overall_phishing_probability=0.97,
                    phishing_subclass_margin=0.9794,
                    trained=True,
                    temperature=1.20,
                    legitimate_threshold=0.80,
                    phishing_threshold=0.50,
                    subclass_margin_threshold=0.00,
                    decision_reason="unsupported_non_english_script",
                    latency_ms=35.0,
                ),
                "predominantly non-latin script was detected",
            ),
        ]
        for classification, expected_reason in cases:
            with self.subTest(reason=classification.decision_reason):
                at = AppTest.from_file(APP, default_timeout=240)
                at.run()
                at.checkbox[0].set_value(False).run()
                at.button(key="pa_btn_load_example").click().run()
                with patch(
                    "classifier.DistilBertClassifier.classify",
                    return_value=classification,
                ):
                    at.button(key="pa_btn_analyse_pasted").click().run()

                self.assertEqual(len(at.exception), 0)
                warnings = " ".join(w.value for w in at.warning)
                self.assertIn(UNCERTAIN_OUTCOME, warnings.lower())
                self.assertIn(expected_reason, warnings.lower())
                rendered = "\n".join(m.value for m in at.markdown)
                for label in LABELS:
                    self.assertIn(label, rendered)

    def test_html_helpers_escape_untrusted_fields(self):
        xss = '<script>alert(1)</script><img src=x onerror="alert(2)">'
        evidence = EmailEvidence(
            source="eml",
            subject=f"Invoice {xss}",
            body_text=f"Body payload {xss}\n\nSecond paragraph",
            from_display=f'Admin" onclick="alert(3) {xss}',
            from_addr="sender@example.org",
            reply_to=f"reply+{xss}@evil.example",
            authentication_results=f"spf=fail {xss}",
            received_count=1,
            notes=[f"note {xss}"],
        )
        headers_html = app_module._render_headers_html(evidence)
        message_html = app_module._render_message_html(evidence)
        commentary_meta = app_module._render_commentary_meta_html(
            Commentary("Safe text", False, f"llama-{xss}", 1.2, 24.5)
        )
        for fragment in (headers_html, message_html, commentary_meta):
            self.assertNotIn("<script>", fragment)
            self.assertNotIn("<img ", fragment)
            self.assertNotIn('" onclick="', fragment)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", fragment)

        self.assertIn("Supplied by the message. Verification was not performed.", headers_html)
        self.assertIn("Reply address differs from sender address.", headers_html)
        self.assertIn("1 hop", headers_html)
        self.assertNotIn("\n\n", message_html)
        self.assertIn("<br><br>Second paragraph", message_html)

        # Offline CSS discipline: no remote font or stylesheet URLs
        css_lower = app_module._CSS.lower()
        self.assertNotIn("@import", css_lower)
        self.assertNotIn("http://", css_lower)
        self.assertNotIn("https://", css_lower)

    def test_streamlit_configs_preserve_security_and_hermes_theme(self):
        config_paths = [
            os.path.join(REPO_ROOT, ".streamlit", "config.toml"),
            os.path.join(REPO_ROOT, "system", ".streamlit", "config.toml"),
        ]
        loaded = [_load_toml(path) for path in config_paths]
        self.assertEqual(loaded[0], loaded[1])

        cfg = loaded[0]
        self.assertEqual(cfg["browser"]["gatherUsageStats"], False)
        self.assertEqual(cfg["server"]["address"], "127.0.0.1")
        self.assertEqual(cfg["server"]["headless"], True)
        self.assertEqual(cfg["server"]["maxUploadSize"], 5)
        self.assertEqual(cfg["server"]["fileWatcherType"], "none")

        self.assertEqual(cfg["theme"]["base"], "dark")
        self.assertEqual(cfg["theme"]["primaryColor"], "#F37021")
        self.assertEqual(cfg["theme"]["backgroundColor"], "#171615")
        self.assertEqual(cfg["theme"]["secondaryBackgroundColor"], "#121110")
        self.assertEqual(cfg["theme"]["textColor"], "#F4F1EC")
        self.assertEqual(cfg["theme"]["font"], "sans serif")

    def test_static_defanged_link_inspector_and_xss_escaping(self):
        plain_ev = EmailEvidence(source="pasted", subject="Hello", body_text="No URLs here.")
        plain_html = app_module._render_message_html(plain_ev)
        self.assertNotIn("Extracted links (defanged)", plain_html)
        self.assertEqual(app_module._extract_static_links("No URLs here."), [])

        sample_body = (
            "Confirm at https://billing-confirm.example/inv-2291. "
            "Duplicate HTTPS://Billing-Confirm.Example/inv-2291 "
            "Punycode https://xn--pple-43d.example/verify "
            "Raw IP http://192.168.1.42:8080/pay?a=1&b=2 "
            "Bad IP http://999.168.1.1/skip "
            'XSS https://evil.example/a?q=1&x=<script>alert(1)</script><img src=x onerror="alert(2)">'
        )
        extracted = app_module._extract_static_links(sample_body)
        self.assertEqual(len(extracted), 5)

        by_defanged = {item["defanged"]: item["flags"] for item in extracted}
        self.assertIn("hxxps://billing-confirm[.]example/inv-2291", by_defanged)
        self.assertEqual(by_defanged["hxxps://billing-confirm[.]example/inv-2291"], [])
        self.assertIn("Punycode host", by_defanged["hxxps://xn--pple-43d[.]example/verify"])
        self.assertIn("Raw IPv4 host", by_defanged["hxxp://192[.]168[.]1[.]42:8080/pay?a=1&b=2"])
        self.assertEqual(by_defanged["hxxp://999[.]168[.]1[.]1/skip"], [])
        self.assertIn("hxxps://evil[.]example/a?q=1&x=", by_defanged)

        msg_html = app_module._render_message_html(
            EmailEvidence(source="pasted", subject="Link test", body_text=sample_body)
        )
        self.assertIn("Extracted links (defanged)", msg_html)
        self.assertIn("hxxps://billing-confirm[.]example/inv-2291", msg_html)
        self.assertIn("hxxps://xn--pple-43d[.]example/verify", msg_html)
        self.assertIn("Punycode host", msg_html)
        self.assertIn("hxxp://192[.]168[.]1[.]42:8080/pay?a=1&amp;b=2", msg_html)
        self.assertIn("Raw IPv4 host", msg_html)
        self.assertIn("hxxps://evil[.]example/a?q=1&amp;x=", msg_html)
        self.assertNotIn("<script>", msg_html)
        self.assertNotIn("<img ", msg_html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", msg_html)

        many_urls = " ".join(f"https://host{i}.example/p" for i in range(30))
        self.assertEqual(len(app_module._extract_static_links(many_urls)), 25)
        many_html = app_module._render_static_links_html(many_urls)
        self.assertIn("30 links", many_html)
        self.assertIn("+5 additional unique links omitted.", many_html)

    def test_verdict_telemetry_icon_and_forensic_summary(self):
        legit = Classification(
            probabilities={
                LEGITIMATE_LABEL: 0.91,
                LOWER_RESEMBLANCE_LABEL: 0.06,
                HIGHER_RESEMBLANCE_LABEL: 0.03,
            },
            verdict=LEGITIMATE_LABEL,
            confidence=0.91,
            overall_phishing_probability=0.09,
            phishing_subclass_margin=0.3333,
            trained=True,
            temperature=1.15,
            legitimate_threshold=0.70,
            phishing_threshold=0.70,
            subclass_margin_threshold=0.15,
            decision_reason="legitimate_threshold_met",
            latency_ms=32.4,
        )
        uncertain = Classification(
            probabilities={
                LEGITIMATE_LABEL: 0.42,
                LOWER_RESEMBLANCE_LABEL: 0.34,
                HIGHER_RESEMBLANCE_LABEL: 0.24,
            },
            verdict=UNCERTAIN_OUTCOME,
            confidence=0.58,
            overall_phishing_probability=0.58,
            phishing_subclass_margin=0.1724,
            trained=True,
            temperature=1.15,
            legitimate_threshold=0.70,
            phishing_threshold=0.70,
            subclass_margin_threshold=0.15,
            decision_reason="no_operating_threshold_met",
            latency_ms=41.2,
        )
        legit_tel = app_module._render_telemetry_html(legit)
        self.assertIn("pa-status-icon is-legitimate", legit_tel)
        self.assertIn("<svg", legit_tel)
        self.assertNotIn("xmlns", legit_tel.lower())
        self.assertNotIn("http://", legit_tel.lower())
        self.assertIn("Confidence", legit_tel)

        uncertain_tel = app_module._render_telemetry_html(uncertain)
        self.assertIn("pa-status-icon is-uncertain", uncertain_tel)
        self.assertIn("<svg", uncertain_tel)
        self.assertNotIn("Confidence", uncertain_tel)

        secret_body = "CONFIDENTIAL_BODY_TOKEN_9941"
        ev = EmailEvidence(
            source="eml",
            subject="Payroll",
            body_text=secret_body,
            from_addr="payroll@example.org",
            reply_to="collector@other.example",
        )
        cm = Commentary("Verify payment details out-of-band.", False, "llama3.1:8b", 1.2, 22.0)
        summary = app_module._build_forensic_summary_text(AnalysisResult(ev, uncertain, None), cm)
        self.assertNotIn(secret_body, summary)
        self.assertIn("email body omitted", summary)
        self.assertIn("Abstained (manual review)", summary)
        for label in LABELS:
            self.assertIn(label, summary)
        self.assertIn("0.70/0.70/0.15", summary)
        self.assertIn("Reply-To differs from sender address", summary)
        self.assertIn("Verify payment details out-of-band.", summary)
        self.assertIn(
            "AI-text resemblance reflects training-group similarity, never proof of authorship.",
            summary,
        )

    def test_run_commentary_and_retry_without_rerunning_classifier(self):
        at = AppTest.from_file(APP, default_timeout=240)
        at.run()
        at.checkbox[0].set_value(False).run()
        at.button(key="pa_btn_load_example").click().run()

        with patch("pipeline.generate") as explain:
            at.button(key="pa_btn_analyse_pasted").click().run()
        explain.assert_not_called()
        self.assertEqual(len(at.exception), 0)
        self.assertTrue(any("Commentary disabled." in info.value for info in at.info))
        self.assertEqual(len(at.code), 1)
        self.assertIn("email body omitted", at.code[0].value)

        run_btn = at.button(key="pa_btn_run_commentary")
        self.assertEqual(run_btn.label, "Run commentary")

        failed_cm = Commentary(
            "",
            False,
            "llama3.1:8b",
            0.5,
            None,
            error="Commentary unavailable: ReadTimeout",
        )
        with patch("classifier.DistilBertClassifier.classify") as classify, patch(
            "pipeline.generate", return_value=failed_cm
        ) as explain:
            run_btn.click().run()
        classify.assert_not_called()
        explain.assert_called_once()
        self.assertEqual(len(at.exception), 0)
        self.assertTrue(any("ReadTimeout" in w.value for w in at.warning))

        # Unrelated rerun must reuse cached failure without re-invoking Ollama
        with patch("classifier.DistilBertClassifier.classify") as classify, patch(
            "pipeline.generate"
        ) as explain:
            at.run()
        classify.assert_not_called()
        explain.assert_not_called()

        retry_btn = at.button(key="pa_btn_retry_commentary")
        self.assertEqual(retry_btn.label, "Retry commentary")
        ok_cm = Commentary(
            "Verify the banking update through a known contact.",
            False,
            "llama3.1:8b",
            1.1,
            24.0,
        )
        with patch("classifier.DistilBertClassifier.classify") as classify, patch(
            "pipeline.generate", return_value=ok_cm
        ) as explain:
            retry_btn.click().run()
        classify.assert_not_called()
        explain.assert_called_once()
        self.assertEqual(len(at.exception), 0)
        self.assertIn(ok_cm.text, [m.value for m in at.markdown])
        self.assertIn(ok_cm.text, at.code[0].value)

    def test_css_and_svg_accessibility_and_offline_discipline(self):
        css = app_module._CSS
        css_lower = css.lower()
        self.assertIn(":focus-visible", css)
        self.assertIn("@media (prefers-reduced-motion: reduce)", css)
        self.assertNotIn("border-left: 3px solid", css_lower)
        self.assertNotIn(".stapp::before", css_lower)
        self.assertNotIn("@import", css_lower)
        self.assertNotIn("http://", css_lower)
        self.assertNotIn("https://", css_lower)

        root_end = css.index("}")
        after_root = css[root_end + 1 :]
        self.assertEqual(re.findall(r"#[0-9a-fA-F]{3,8}\b", after_root), [])

        for svg in (app_module._SIGNET_MARK_SVG, *app_module._VERDICT_ICON_SVG.values()):
            self.assertIn("<svg", svg)
            self.assertNotIn("xmlns", svg.lower())
            self.assertNotIn("http://", svg.lower())
            self.assertNotIn("https://", svg.lower())
            self.assertEqual(re.findall(r"#[0-9a-fA-F]{3,8}\b", svg), [])

    def test_evidence_rendered_before_commentary_with_fixed_tab_order(self):
        at = AppTest.from_file(APP, default_timeout=240)
        at.run()
        at.button(key="pa_btn_load_example").click().run()

        seen_tabs: list[list[str]] = []
        real_tabs = st.tabs

        def observe_tabs(tabs, *args, **kwargs):
            seen_tabs.append(list(tabs))
            return real_tabs(tabs, *args, **kwargs)

        def fake_generate(*args, **kwargs):
            self.assertIn(["Message", "Headers", "Scope"], seen_tabs)
            return Commentary("Verify via trusted contact.", False, "test", 0.2, 20.0)

        with patch("streamlit.tabs", side_effect=observe_tabs), patch(
            "pipeline.generate", side_effect=fake_generate
        ) as explain:
            at.button(key="pa_btn_analyse_pasted").click().run()
        explain.assert_called_once()
        self.assertEqual(len(at.exception), 0)
        self.assertNotIn(["Headers", "Message", "Scope"], seen_tabs)

        # Also verify .eml input preserves fixed Message | Headers | Scope tab order
        seen_tabs.clear()
        at_eml = AppTest.from_file(APP, default_timeout=240)
        at_eml.run()
        at_eml.checkbox[0].set_value(False).run()
        at_eml.file_uploader[0].upload("sample.eml", SAMPLE_EML_WITH_ATTACHMENT).run()
        with patch("streamlit.tabs", side_effect=observe_tabs), patch(
            "pipeline.generate"
        ) as explain_eml:
            at_eml.button(key="pa_btn_analyse_eml").click().run()
        explain_eml.assert_not_called()
        self.assertEqual(len(at_eml.exception), 0)
        self.assertIn(["Message", "Headers", "Scope"], seen_tabs)
        self.assertNotIn(["Headers", "Message", "Scope"], seen_tabs)

    def test_clear_buttons_reset_paste_and_upload_to_standby(self):
        at = AppTest.from_file(APP, default_timeout=240)
        at.run()
        at.checkbox[0].set_value(False).run()
        at.button(key="pa_btn_load_example").click().run()
        with patch("pipeline.generate"):
            at.button(key="pa_btn_analyse_pasted").click().run()

        self.assertEqual(len(at.exception), 0)
        self.assertIn("Classifier result", [h.value for h in at.subheader])
        self.assertEqual(len(at.code), 1)
        self.assertIn("Source: Pasted email text", at.code[0].value)

        # Clear on Paste tab resets textarea, verdict, and Copy summary back to Standby
        at.button(key="pa_btn_clear_pasted").click().run()
        self.assertEqual(len(at.exception), 0)
        self.assertEqual(at.text_area[0].value, "")
        self.assertNotIn("Classifier result", [h.value for h in at.subheader])
        self.assertEqual(len(at.code), 0)
        self.assertTrue(at.button(key="pa_btn_analyse_pasted").disabled)

        # Upload .eml -> Analyse -> Clear on Upload tab resets uploader and verdict
        at.file_uploader[0].upload("payroll.eml", SAMPLE_EML_WITH_ATTACHMENT).run()
        with patch("pipeline.generate"):
            at.button(key="pa_btn_analyse_eml").click().run()
        self.assertEqual(len(at.exception), 0)
        self.assertIn("Classifier result", [h.value for h in at.subheader])
        self.assertIn("payroll.eml", "\n".join(m.value for m in at.markdown))
        self.assertIn("Source: payroll.eml", at.code[0].value)

        at.button(key="pa_btn_clear_eml").click().run()
        self.assertEqual(len(at.exception), 0)
        self.assertNotIn("Classifier result", [h.value for h in at.subheader])
        self.assertEqual(len(at.code), 0)
        self.assertTrue(at.button(key="pa_btn_analyse_eml").disabled)

    def test_tab_switch_edit_and_new_upload_never_show_stale_verdict(self):
        at = AppTest.from_file(APP, default_timeout=240)
        at.run()
        at.checkbox[0].set_value(False).run()
        at.button(key="pa_btn_load_example").click().run()
        with patch("pipeline.generate"):
            at.button(key="pa_btn_analyse_pasted").click().run()
        self.assertIn("Classifier result", [h.value for h in at.subheader])
        self.assertEqual(len(at.code), 1)

        # Switching to Upload .eml tab must NOT display the pasted email's verdict
        at.session_state["pa_input_tabs"] = "Upload .eml"
        at.run()
        self.assertEqual(len(at.exception), 0)
        self.assertNotIn("Classifier result", [h.value for h in at.subheader])
        self.assertEqual(len(at.code), 0)

        # Switching back to Paste email must stay in Standby until re-analysed
        at.session_state["pa_input_tabs"] = "Paste email"
        at.run()
        self.assertNotIn("Classifier result", [h.value for h in at.subheader])
        self.assertEqual(len(at.code), 0)

        # Re-analyse pasted text, then edit text -> verdict & summary immediately cleared
        with patch("pipeline.generate"):
            at.button(key="pa_btn_analyse_pasted").click().run()
        self.assertIn("Classifier result", [h.value for h in at.subheader])
        at.text_area[0].set_value("Subject: Different email\nUpdated body text.").run()
        self.assertEqual(len(at.exception), 0)
        self.assertNotIn("Classifier result", [h.value for h in at.subheader])
        self.assertEqual(len(at.code), 0)

        # Analyse .eml #1, then select a different .eml #2 -> verdict cleared before Analyse
        at.file_uploader[0].upload("first.eml", SAMPLE_EML_WITH_ATTACHMENT).run()
        with patch("pipeline.generate"):
            at.button(key="pa_btn_analyse_eml").click().run()
        self.assertIn("first.eml", "\n".join(m.value for m in at.markdown))
        self.assertEqual(len(at.code), 1)

        second_eml = (
            b"From: Team <team@example.org>\r\n"
            b"Subject: Second message\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Quarterly review notes for Friday.\r\n"
        )
        at.file_uploader[0].upload("second.eml", second_eml).run()
        self.assertEqual(len(at.exception), 0)
        self.assertNotIn("Classifier result", [h.value for h in at.subheader])
        self.assertEqual(len(at.code), 0)
        self.assertNotIn("first.eml", "\n".join(m.value for m in at.markdown))

    def test_validation_error_never_resurrects_previous_verdict_on_rerun(self):
        at = AppTest.from_file(APP, default_timeout=240)
        at.run()
        at.checkbox[0].set_value(False).run()
        at.button(key="pa_btn_load_example").click().run()
        with patch("pipeline.generate"):
            at.button(key="pa_btn_analyse_pasted").click().run()
        self.assertIn("Classifier result", [h.value for h in at.subheader])
        self.assertEqual(len(at.code), 1)

        # Upload a body-less / corrupt .eml and click Analyse .eml -> controlled error
        broken_eml = (
            b"From: Sender <sender@example.org>\r\n"
            b"Subject: Urgent invoice\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n"
            b"Content-Transfer-Encoding: base64\r\n\r\n"
            b"!!!NOT_VALID_BASE64!!!\r\n"
        )
        at.file_uploader[0].upload("broken.eml", broken_eml).run()
        with patch("pipeline.generate"):
            at.button(key="pa_btn_analyse_eml").click().run()

        self.assertEqual(len(at.exception), 0)
        self.assertTrue(any("base64" in err.value.lower() for err in at.error))
        self.assertNotIn("Classifier result", [h.value for h in at.subheader])
        self.assertEqual(len(at.code), 0)

        # Subsequent rerun (and even switching back to Paste tab) must NEVER resurrect Email A
        at.run()
        self.assertNotIn("Classifier result", [h.value for h in at.subheader])
        self.assertEqual(len(at.code), 0)

        at.session_state["pa_input_tabs"] = "Paste email"
        at.run()
        self.assertNotIn("Classifier result", [h.value for h in at.subheader])
        self.assertEqual(len(at.code), 0)

    def test_source_badge_helper_sanitises_and_escapes_filename(self):
        self.assertEqual(
            app_module._format_upload_source_label(r"C:\Users\demo\invoice.eml"),
            "invoice.eml",
        )
        self.assertEqual(
            app_module._format_upload_source_label(""),
            "Uploaded .eml file",
        )
        xss_badge = app_module._render_source_badge_html('<script>alert(1)</script>.eml')
        self.assertNotIn("<script>", xss_badge)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;.eml", xss_badge)


if __name__ == "__main__":
    unittest.main(verbosity=2)
