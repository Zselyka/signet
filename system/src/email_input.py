# -*- coding: utf-8 -*-
"""Email input stage: pasted text or an uploaded .eml file.

Produces the evidence structure defined in thesis Figure 1: textual content
evidence for both input routes, selected header and authentication evidence
only when a full .eml is supplied. Live URL fetching, attachment content and
malware behaviour are outside the prototype scope by design.
"""
from __future__ import annotations

import base64
import binascii
import email
import email.policy
import html
import re
import unicodedata
from dataclasses import dataclass, field

from classifier_input import serialise_model_text


MAX_EML_BYTES = 5 * 1024 * 1024
MAX_MIME_PARTS = 100
MAX_MIME_DEPTH = 10
MAX_EXTRACTED_CHARS = 200_000
MAX_PASTED_CHARS = 200_000
MAX_HEADER_CHARS = 10_000

NON_LATIN_SCRIPT_NOTE = (
    "predominantly non-Latin script detected "
    "(English-only classifier routed to manual review)"
)

_ASCII_WS_RE = re.compile(r"[ \t\r\n]+")
_INVISIBLE_UNICODE_CATEGORIES = frozenset({"Cf", "Cc", "Cs", "Zl", "Zp", "Zs"})


def _has_visible_text(text: str) -> bool:
    """Return True if text contains at least one visible non-whitespace character."""
    for ch in text:
        if ch.isspace():
            continue
        if unicodedata.category(ch) in _INVISIBLE_UNICODE_CATEGORIES:
            continue
        return True
    return False


class InputValidationError(ValueError):
    """Controlled rejection of malformed or excessive message input."""


@dataclass
class EmailEvidence:
    source: str                      # "pasted" | "eml"
    subject: str = ""
    body_text: str = ""
    from_display: str = ""
    from_addr: str = ""
    reply_to: str = ""
    authentication_results: str = ""
    received_count: int = 0
    notes: list[str] = field(default_factory=list)

    def classifier_text(self) -> str:
        return serialise_model_text(self.subject, self.body_text)

    @property
    def reply_to_differs(self) -> bool:
        return bool(self.from_addr and self.reply_to and self.reply_to != self.from_addr)

    def summary_lines(self) -> list[str]:
        """Compact evidence lines handed to the commentary prompt."""
        lines = []
        if self.from_display or self.from_addr:
            lines.append(f"From: display name '{self.from_display}', address {self.from_addr}")
        if self.reply_to_differs:
            lines.append(f"Reply-To differs from sender address: {self.reply_to}")
        if self.authentication_results:
            lines.append(
                "Supplied Authentication-Results header "
                "(not independently verified): "
                f"{self.authentication_results[:200]}"
            )
        if self.subject:
            lines.append(f"Subject: {self.subject[:500]}")
        if NON_LATIN_SCRIPT_NOTE in self.notes:
            lines.append(
                "Script notice: Predominantly non-Latin script detected "
                "(English-only classifier)"
            )
        body = re.sub(r"\s+", " ", self.body_text).strip()
        lines.append(f"Body (truncated): {body[:800]}")
        return lines


_TAG_RE = re.compile(r"<[^>]+>")


def _html_to_text(raw_html: str) -> str:
    text = re.sub(r"(?is)<(script|style).*?</\1>", " ", raw_html)
    text = _TAG_RE.sub(" ", text)
    return re.sub(r"\s+", " ", text).strip()


def _decode_base64_text_part(part) -> str:
    """Strictly validate and decode a base64-encoded MIME text part."""
    raw_payload = part.get_payload(decode=False)
    if not isinstance(raw_payload, str):
        raise InputValidationError(
            "The .eml body contains malformed base64 data."
        )
    compact = _ASCII_WS_RE.sub("", raw_payload)
    try:
        decoded_bytes = base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise InputValidationError(
            "The .eml body contains malformed base64 data."
        ) from exc
    charset = part.get_content_charset("ascii")
    try:
        return decoded_bytes.decode(charset, errors="strict")
    except (LookupError, UnicodeError, ValueError) as exc:
        raise InputValidationError(
            "The .eml body uses an unsupported or malformed character encoding."
        ) from exc


def from_pasted_text(text: str) -> EmailEvidence:
    """Pasted input carries subject and body only (thesis Figure 1)."""
    if not isinstance(text, str):
        raise InputValidationError("Pasted email input must be text.")
    if len(text) > MAX_PASTED_CHARS:
        raise InputValidationError(
            f"Pasted email text exceeds the {MAX_PASTED_CHARS:,}-character limit."
        )
    ev = EmailEvidence(source="pasted")
    lines = text.strip().splitlines()
    if lines and lines[0].lower().startswith("subject:"):
        ev.subject = lines[0].split(":", 1)[1].strip()
        ev.body_text = "\n".join(lines[1:]).strip()
    else:
        ev.body_text = text.strip()
    if not _has_visible_text(ev.subject) and not _has_visible_text(ev.body_text):
        raise InputValidationError(
            "Please enter readable email text or a subject line before analysing."
        )
    return ev


def _message_depth(message, depth: int = 1) -> int:
    if depth > MAX_MIME_DEPTH:
        raise InputValidationError(
            f"The .eml file exceeds the MIME nesting depth limit of {MAX_MIME_DEPTH}."
        )
    if not message.is_multipart():
        return depth
    children = list(message.iter_parts())
    if not children:
        return depth
    return max(_message_depth(child, depth + 1) for child in children)


def from_eml_bytes(raw: bytes) -> EmailEvidence:
    if not isinstance(raw, bytes):
        raise InputValidationError("The uploaded message must be binary .eml data.")
    if not raw:
        raise InputValidationError("The uploaded .eml file is empty.")
    if not raw.strip():
        raise InputValidationError(
            "The .eml file contains no readable message body text to analyse. "
            "Attachments and images are not inspected by this tool."
        )
    if len(raw) > MAX_EML_BYTES:
        raise InputValidationError(
            f"The .eml file exceeds the {MAX_EML_BYTES // (1024 * 1024)} MB limit."
        )
    try:
        msg = email.message_from_bytes(raw, policy=email.policy.default)
    except Exception as exc:
        raise InputValidationError("The .eml file could not be parsed safely.") from exc

    parts = []
    for index, part in enumerate(msg.walk(), 1):
        if index > MAX_MIME_PARTS:
            raise InputValidationError(
                f"The .eml file exceeds the {MAX_MIME_PARTS}-part MIME limit."
            )
        parts.append(part)
    _message_depth(msg)
    defects = [
        defect.__class__.__name__
        for part in parts
        for defect in getattr(part, "defects", ())
    ]
    if defects:
        raise InputValidationError(
            "The .eml file has a malformed MIME structure: "
            + ", ".join(sorted(set(defects)))
        )

    ev = EmailEvidence(source="eml")
    ev.subject = str(msg.get("Subject", "") or "")
    from_hdr = msg.get("From")
    if from_hdr is not None:
        addresses = getattr(from_hdr, "addresses", ())
        if addresses:
            ev.from_display = addresses[0].display_name or ""
            ev.from_addr = f"{addresses[0].username}@{addresses[0].domain}"
    reply = msg.get("Reply-To")
    if reply is not None and getattr(reply, "addresses", ()):
        a = reply.addresses[0]
        ev.reply_to = f"{a.username}@{a.domain}"
    ev.authentication_results = str(msg.get("Authentication-Results", "") or "")
    ev.received_count = len(msg.get_all("Received", []))
    header_values = {
        "Subject": ev.subject,
        "From display name": ev.from_display,
        "From address": ev.from_addr,
        "Reply-To": ev.reply_to,
        "Authentication-Results": ev.authentication_results,
    }
    oversized_headers = [
        name for name, value in header_values.items() if len(value) > MAX_HEADER_CHARS
    ]
    if oversized_headers:
        raise InputValidationError(
            "The .eml file exceeds the header length limit for: "
            + ", ".join(oversized_headers)
        )

    strict_base64_parts: dict[int, str] = {}
    for part in parts:
        if (
            not part.is_multipart()
            and part.get_content_maintype() == "text"
            and part.get_content_disposition() != "attachment"
        ):
            cte = str(part.get("Content-Transfer-Encoding", "") or "").strip().lower()
            if cte == "base64":
                strict_base64_parts[id(part)] = _decode_base64_text_part(part)

    try:
        body = msg.get_body(preferencelist=("plain", "html"))
    except Exception as exc:
        raise InputValidationError(
            "The .eml body structure could not be processed safely."
        ) from exc
    if body is not None:
        if id(body) in strict_base64_parts:
            content = strict_base64_parts[id(body)]
        else:
            try:
                content = body.get_content()
            except (LookupError, UnicodeError, ValueError) as exc:
                raise InputValidationError(
                    "The .eml body uses an unsupported or malformed character encoding."
                ) from exc
        if not isinstance(content, str):
            raise InputValidationError(
                "The selected .eml body is not decodable text."
            )
        if len(content) > MAX_EXTRACTED_CHARS:
            raise InputValidationError(
                "The extracted message body exceeds the "
                f"{MAX_EXTRACTED_CHARS:,}-character limit."
            )
        if body.get_content_type() == "text/html":
            ev.body_text = _html_to_text(content)
            ev.notes.append("body extracted from HTML part")
        else:
            ev.body_text = content.strip()
    else:
        ev.notes.append("no text body found")
    if any(part.get_content_disposition() == "attachment" for part in parts):
        ev.notes.append("attachments present but not analysed (out of scope)")
    body_for_visibility = (
        html.unescape(ev.body_text)
        if body is not None and body.get_content_type() == "text/html"
        else ev.body_text
    )
    if not _has_visible_text(body_for_visibility):
        raise InputValidationError(
            "The .eml file contains no readable message body text to analyse. "
            "Attachments and images are not inspected by this tool."
        )
    combined_content = f"{ev.subject}\n{ev.body_text}".strip()
    if len(combined_content) > MAX_EXTRACTED_CHARS:
        raise InputValidationError(
            "The combined subject and message body exceeds the "
            f"{MAX_EXTRACTED_CHARS:,}-character analysis limit."
        )
    return ev
