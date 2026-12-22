# -*- coding: utf-8 -*-
"""Analysis pipeline: input -> evidence -> classification -> commentary.

Stage order is the architectural guarantee: the verdict is computed and
frozen before the commentary stage runs, and the commentary result is never
read by anything except the presentation layer. All stages run locally.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
import re
import unicodedata

from classifier import Classification, DistilBertClassifier, UNCERTAIN_OUTCOME
from commentary import Commentary, generate
from email_input import (
    EmailEvidence,
    NON_LATIN_SCRIPT_NOTE,
    from_eml_bytes,
    from_pasted_text,
)

UNSUPPORTED_NON_ENGLISH_SCRIPT_REASON = "unsupported_non_english_script"

_SCRIPT_URL_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])(?:https?://|www\.)\S+")
_SCRIPT_EMAIL_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
)


def is_predominantly_non_latin_script(subject: str, body_text: str) -> bool:
    """Detect predominantly non-Latin script text outside the English model scope."""
    combined = f"{subject}\n{body_text}"
    cleaned = _SCRIPT_EMAIL_RE.sub(" ", _SCRIPT_URL_RE.sub(" ", combined))
    latin_letters = 0
    non_latin_letters = 0
    for ch in cleaned:
        if "A" <= ch <= "Z" or "a" <= ch <= "z":
            latin_letters += 1
            continue
        if ord(ch) < 128:
            continue
        if not unicodedata.category(ch).startswith("L"):
            continue
        if "LATIN" in unicodedata.name(ch, ""):
            latin_letters += 1
        else:
            non_latin_letters += 1
    total_letters = latin_letters + non_latin_letters
    if total_letters == 0:
        return False
    return (
        (non_latin_letters >= 10 and (non_latin_letters / total_letters) >= 0.30)
        or (non_latin_letters >= 6 and latin_letters < 10)
    )


@dataclass
class AnalysisResult:
    evidence: EmailEvidence
    classification: Classification
    commentary: Commentary | None


class Pipeline:
    def __init__(self, model_dir: str | None = None,
                 commentary_model: str | None = None):
        self.classifier = DistilBertClassifier(model_dir)
        self.commentary_model = commentary_model

    def analyse_text(self, text: str, with_commentary: bool = True) -> AnalysisResult:
        return self._run(from_pasted_text(text), with_commentary)

    def analyse_eml(self, raw: bytes, with_commentary: bool = True) -> AnalysisResult:
        return self._run(from_eml_bytes(raw), with_commentary)

    def _run(self, evidence: EmailEvidence, with_commentary: bool) -> AnalysisResult:
        classification = self.classifier.classify(evidence.classifier_text())
        if is_predominantly_non_latin_script(evidence.subject, evidence.body_text):
            classification = replace(
                classification,
                verdict=UNCERTAIN_OUTCOME,
                decision_reason=UNSUPPORTED_NON_ENGLISH_SCRIPT_REASON,
            )
            if NON_LATIN_SCRIPT_NOTE not in evidence.notes:
                evidence.notes.append(NON_LATIN_SCRIPT_NOTE)
        result = AnalysisResult(evidence, classification, None)
        if with_commentary:
            result.commentary = self.explain(result)
        return result

    def explain(self, result: AnalysisResult) -> Commentary:
        """Generate commentary for a completed classification."""
        options = {"model": self.commentary_model} if self.commentary_model else {}
        return generate(
            result.classification.display_verdict(),
            result.classification.confidence,
            result.evidence.summary_lines(),
            **options,
        )
