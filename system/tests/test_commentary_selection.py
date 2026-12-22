"""Verify that local commentary only renders supported evidence."""
import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from commentary import generate


class TestCommentarySelection(unittest.TestCase):
    def generate(self, evidence, selection):
        response = Mock(status_code=200)
        response.json.return_value = {"response": json.dumps(selection)}
        with patch("commentary.requests.post", return_value=response) as post:
            result = generate("phishing with lower AI-text resemblance", 0.95, evidence)
        return result, post.call_args.kwargs["json"]["prompt"]

    def test_invoice_context_is_preserved(self):
        result, prompt = self.generate([
            "Subject: Urgent invoice payment",
            "Body (truncated): The outstanding invoice INV-2291 refers to updated banking details.",
        ], {"evidence_ids": [2, 1], "advice_id": 2})
        self.assertTrue(result.ok)
        self.assertIn("refers to an invoice", result.text)
        self.assertIn("updated account details", result.text)
        self.assertIn("trusted contact", result.text)
        self.assertNotIn("INV-2291", prompt)
        self.assertLessEqual(len(result.text.split()), 130)

    def test_rejects_unknown_ids_and_unexpected_fields(self):
        for selection in (
            {"evidence_ids": [4], "advice_id": 1},
            {"evidence_ids": [1, 1], "advice_id": 1},
            {"evidence_ids": [True], "advice_id": 1},
            {"evidence_ids": [1], "advice_id": 2},
            {"evidence_ids": [1], "advice_id": 1, "text": "unauthorised"},
        ):
            with self.subTest(selection=selection):
                result, _ = self.generate(["Subject: Urgent update"], selection)
                self.assertFalse(result.ok)
                self.assertEqual(result.text, "")
                self.assertIn("invalid evidence selection", result.error)

    def test_distinguishes_a_neutral_date_from_a_deadline(self):
        neutral, _ = self.generate(
            ["Subject: Today’s agenda"], {"evidence_ids": [], "advice_id": 1},
        )
        deadline, _ = self.generate(
            ["Subject: Invoice due today"], {"evidence_ids": [1], "advice_id": 1},
        )
        self.assertTrue(neutral.ok)
        self.assertNotIn("urgency", neutral.text.lower())
        self.assertTrue(deadline.ok)
        self.assertIn("urgency", deadline.text.lower())

    def test_deployment_enables_ollama_memory_mapping(self):
        response = Mock(status_code=200)
        response.json.return_value = {"response": '{"evidence_ids": [], "advice_id": 1}'}
        deployment = {
            "PHISHING_OLLAMA_USE_MMAP": "1",
            "PHISHING_OLLAMA_MODEL": "llama3.1:8b-instruct-q2_K",
        }
        with patch.dict(os.environ, deployment), patch(
            "commentary.requests.post", return_value=response,
        ) as post:
            result = generate("legitimate email", 0.95, ["Subject: Meeting notes"])
        self.assertTrue(result.ok)
        self.assertEqual(result.model, deployment["PHISHING_OLLAMA_MODEL"])
        self.assertIs(post.call_args.kwargs["json"]["options"]["use_mmap"], True)

    def test_empty_and_header_evidence(self):
        general, _ = self.generate(["Subject: Meeting notes"], {"evidence_ids": [], "advice_id": 1})
        self.assertTrue(general.ok)
        header, prompt = self.generate([
            "Reply-To differs from sender address: person@example.invalid",
            "Supplied Authentication-Results header (not independently verified): spf=pass",
        ], {"evidence_ids": [3, 4], "advice_id": 1})
        self.assertTrue(header.ok)
        self.assertIn("differs from the sender", header.text)
        self.assertIn("unverified", header.text)
        self.assertNotIn("person@example.invalid", prompt)

    def test_non_latin_script_notice_observation_and_proxy_bypass_kwargs(self):
        response = Mock(status_code=200)
        response.json.return_value = {"response": '{"evidence_ids": [5], "advice_id": 1}'}
        with patch("commentary.requests.post", return_value=response) as post:
            result = generate(
                "uncertain/manual review",
                0.96,
                [
                    "Subject: 会议通知",
                    "Script notice: Predominantly non-Latin script detected (English-only classifier)",
                    "Body (truncated): 明天下午两点开会。",
                ],
            )
        self.assertTrue(result.ok)
        self.assertIn("predominantly non-Latin script", result.text)
        self.assertNotIn("明天下午两点开会", post.call_args.kwargs["json"]["prompt"])
        proxies = post.call_args.kwargs["proxies"]
        self.assertIsNone(proxies["http"])
        self.assertIsNone(proxies["https"])
        self.assertIsNone(proxies["all"])
        self.assertIn("localhost", proxies["no_proxy"])
        self.assertIn("127.0.0.1", proxies["no_proxy"])


if __name__ == "__main__":
    unittest.main()
