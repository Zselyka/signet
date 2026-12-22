# -*- coding: utf-8 -*-
"""Pure serialisation for the approved DistilBERT input contract."""
from __future__ import annotations

import hashlib
import ipaddress
import math
import re
from dataclasses import asdict, dataclass


SERIALISER_VERSION = "fyp-email-input-v2"
STAGING_SERIALISER_VERSION = "fyp-email-input-v1"
MODEL_TEXT_POLICY = "fyp-subject-body-only-v1"
TOKEN_ALLOCATION_VERSION = "fyp-token-allocation-v1"

_SUBJECT_MARKER = "[SUBJECT]\n"
_HEADER_MARKER = "\n\n[HEADER_EVIDENCE]\n"
_BODY_MARKER = "\n\n[BODY]\n"
_URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)\S+")
_EMAIL_RE = re.compile(
    r"(?i)(?<![\w.+-])"
    r"[a-z0-9.!#$%&'*+/=?^_`{|}~-]+"
    r"@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+"
    r"(?![\w-])"
)
_DNS_LABEL_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)
_AUTH_RESULT_RE = {
    "spf": re.compile(r"(?i)(?:^|[;\s])spf\s*=\s*([a-z]+)"),
    "dkim": re.compile(r"(?i)(?:^|[;\s])dkim\s*=\s*([a-z]+)"),
    "dmarc": re.compile(r"(?i)(?:^|[;\s])dmarc\s*=\s*([a-z]+)"),
}

SENDER_DOMAIN_FORMS = {"dns-name", "ip-literal", "invalid", "missing"}
SENDER_REPLY_TO_RELATIONS = {"same", "different", "unknown"}
SPF_RESULTS = {
    "pass",
    "fail",
    "softfail",
    "neutral",
    "temperror",
    "permerror",
    "none",
    "unknown",
}
DKIM_RESULTS = {
    "pass",
    "fail",
    "neutral",
    "temperror",
    "permerror",
    "none",
    "unknown",
}
DMARC_RESULTS = {
    "pass",
    "fail",
    "temperror",
    "permerror",
    "none",
    "unknown",
}
AUTHENTICATION_SOURCES = {
    "supplied header, not independently verified",
    "missing",
}
HEADER_AVAILABILITY = {"complete", "partial", "missing"}

DEFAULT_HEADER_EVIDENCE = {
    "sender_domain_form": "missing",
    "sender_reply_to_relation": "unknown",
    "spf": "unknown",
    "dkim": "unknown",
    "dmarc": "unknown",
    "authentication_source": "missing",
    "availability": "missing",
}


def normalise_content_text(value: str) -> str:
    """Normalise only line endings, invalid Unicode and outer whitespace."""
    if not isinstance(value, str):
        raise TypeError("classifier content must be text")
    value = value.replace("\r\n", "\n").replace("\r", "\n").strip()
    return value.encode("utf-8", errors="replace").decode("utf-8")


def normalise_and_tokenise_locators(value: str) -> str:
    """Apply the registered label-blind v2 locator transformation."""
    value = normalise_content_text(value)
    value = _URL_RE.sub("[URL]", value)
    return _EMAIL_RE.sub("[EMAIL]", value)


def validate_header_evidence(header_evidence: dict) -> None:
    if set(header_evidence) != set(DEFAULT_HEADER_EVIDENCE):
        raise ValueError("header evidence fields do not match the input contract")
    allowed = {
        "sender_domain_form": SENDER_DOMAIN_FORMS,
        "sender_reply_to_relation": SENDER_REPLY_TO_RELATIONS,
        "spf": SPF_RESULTS,
        "dkim": DKIM_RESULTS,
        "dmarc": DMARC_RESULTS,
        "authentication_source": AUTHENTICATION_SOURCES,
        "availability": HEADER_AVAILABILITY,
    }
    for field_name, values in allowed.items():
        if header_evidence[field_name] not in values:
            raise ValueError(
                f"invalid {field_name}: {header_evidence[field_name]!r}"
            )


def _serialise_normalised_input(
    subject: str,
    body_text: str,
    header_evidence: dict,
) -> str:
    validate_header_evidence(header_evidence)
    return (
        "[SUBJECT]\n"
        f"{subject}\n\n"
        "[HEADER_EVIDENCE]\n"
        f"sender domain form: {header_evidence['sender_domain_form']}\n"
        "sender/reply-to domain relation: "
        f"{header_evidence['sender_reply_to_relation']}\n"
        f"SPF result: {header_evidence['spf']}\n"
        f"DKIM result: {header_evidence['dkim']}\n"
        f"DMARC result: {header_evidence['dmarc']}\n"
        "authentication source: "
        f"{header_evidence['authentication_source']}\n\n"
        "[BODY]\n"
        f"{body_text}"
    )


def serialise_classifier_input_v1(
    subject: str,
    body_text: str,
    header_evidence: dict,
) -> str:
    """Reconstruct the historical staging-only v1 serialisation."""
    return _serialise_normalised_input(
        normalise_content_text(subject),
        normalise_content_text(body_text),
        header_evidence,
    )


def classifier_input_sha256_v1(
    subject: str,
    body_text: str,
    header_evidence: dict,
) -> str:
    serialised = serialise_classifier_input_v1(
        subject,
        body_text,
        header_evidence,
    )
    return hashlib.sha256(serialised.encode("utf-8")).hexdigest()


def serialise_classifier_input(
    subject: str,
    body_text: str,
    header_evidence: dict,
) -> str:
    """Return the exact logical text for active ``fyp-email-input-v2``."""
    return _serialise_normalised_input(
        normalise_and_tokenise_locators(subject),
        normalise_and_tokenise_locators(body_text),
        header_evidence,
    )


def classifier_input_sha256(
    subject: str,
    body_text: str,
    header_evidence: dict,
) -> str:
    serialised = serialise_classifier_input(subject, body_text, header_evidence)
    return hashlib.sha256(serialised.encode("utf-8")).hexdigest()


def serialise_model_text(subject: str, body_text: str) -> str:
    """Use one input for training and inference regardless of mail headers."""
    return serialise_classifier_input(subject, body_text, DEFAULT_HEADER_EVIDENCE)


def _sender_domain(address: str) -> str | None:
    if not address or "@" not in address:
        return None
    domain = address.rsplit("@", 1)[1].strip()
    return domain or None


def _domain_form(domain: str | None) -> str:
    if domain is None:
        return "missing"
    if domain.startswith("[") and domain.endswith("]"):
        try:
            ipaddress.ip_address(domain[1:-1])
        except ValueError:
            return "invalid"
        return "ip-literal"
    try:
        ascii_domain = domain.encode("idna").decode("ascii").rstrip(".")
    except UnicodeError:
        return "invalid"
    if (
        not ascii_domain
        or len(ascii_domain) > 253
        or "." not in ascii_domain
        or any(not _DNS_LABEL_RE.fullmatch(label) for label in ascii_domain.split("."))
    ):
        return "invalid"
    return "dns-name"


def _normalised_auth_result(
    authentication_results: str,
    field_name: str,
    allowed: set[str],
) -> str:
    match = _AUTH_RESULT_RE[field_name].search(authentication_results)
    if not match:
        return "unknown"
    value = match.group(1).casefold()
    return value if value in allowed else "unknown"


def derive_header_evidence(
    *,
    from_addr: str,
    reply_to: str,
    authentication_results: str,
) -> dict:
    """Derive only the registered non-locator header evidence."""
    if not all(
        isinstance(value, str)
        for value in (from_addr, reply_to, authentication_results)
    ):
        raise TypeError("header evidence inputs must be text")

    sender_domain = _sender_domain(from_addr)
    reply_domain = _sender_domain(reply_to)
    sender_form = _domain_form(sender_domain)
    reply_form = _domain_form(reply_domain)
    if sender_form in {"dns-name", "ip-literal"} and reply_form in {
        "dns-name",
        "ip-literal",
    }:
        relation = (
            "same"
            if sender_domain.casefold().rstrip(".")
            == reply_domain.casefold().rstrip(".")
            else "different"
        )
    else:
        relation = "unknown"

    authentication_source = (
        "supplied header, not independently verified"
        if authentication_results
        else "missing"
    )
    result = {
        "sender_domain_form": sender_form,
        "sender_reply_to_relation": relation,
        "spf": _normalised_auth_result(
            authentication_results,
            "spf",
            SPF_RESULTS,
        ),
        "dkim": _normalised_auth_result(
            authentication_results,
            "dkim",
            DKIM_RESULTS,
        ),
        "dmarc": _normalised_auth_result(
            authentication_results,
            "dmarc",
            DMARC_RESULTS,
        ),
        "authentication_source": authentication_source,
        "availability": "partial",
    }
    if sender_form == "missing" and authentication_source == "missing":
        result["availability"] = "missing"
    elif (
        sender_form in {"dns-name", "ip-literal"}
        and relation != "unknown"
        and authentication_source != "missing"
        and all(result[name] != "unknown" for name in ("spf", "dkim", "dmarc"))
    ):
        result["availability"] = "complete"
    validate_header_evidence(result)
    return result


@dataclass(frozen=True)
class TokenAllocation:
    schema_version: str
    algorithm_version: str
    tokenizer_identifier: str
    tokenizer_revision: str
    training_records_sha256: str
    max_length: int
    special_tokens: int
    prefix_percentile: int
    prefix_cap: int
    body_rule: str
    training_record_count: int
    training_prefix_token_min: int
    training_prefix_token_p99: int
    training_prefix_token_max: int

    def to_dict(self) -> dict:
        return asdict(self)


def _validate_full_sha256(value: str, field_name: str) -> None:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(char not in "0123456789abcdef" for char in value)
    ):
        raise ValueError(f"{field_name} must be a full lowercase SHA-256")


def _split_serialised_input(serialised: str) -> tuple[str, str, str]:
    if not isinstance(serialised, str) or not serialised.startswith(_SUBJECT_MARKER):
        raise ValueError("classifier input is not fyp-email-input-v2")
    header_at = serialised.find(_HEADER_MARKER, len(_SUBJECT_MARKER))
    if header_at < 0:
        raise ValueError("classifier input is missing the header marker")
    body_at = serialised.find(_BODY_MARKER, header_at + len(_HEADER_MARKER))
    if body_at < 0:
        raise ValueError("classifier input is missing the body marker")
    body_start = body_at + len(_BODY_MARKER)
    subject = serialised[len(_SUBJECT_MARKER):header_at]
    fixed_suffix = serialised[header_at:body_start]
    body = serialised[body_start:]
    return subject, fixed_suffix, body


def _token_ids(tokenizer, text: str) -> list[int]:
    token_ids = tokenizer.encode(text, add_special_tokens=False)
    if not isinstance(token_ids, list) or any(
        not isinstance(token_id, int) for token_id in token_ids
    ):
        raise TypeError("tokenizer.encode must return a list of integer token IDs")
    return token_ids


def _nearest_rank(values: list[int], percentile: int) -> int:
    if not values:
        raise ValueError("a percentile requires at least one value")
    ordered = sorted(values)
    rank = max(1, math.ceil((percentile / 100) * len(ordered)))
    return ordered[rank - 1]


def derive_token_allocation(
    training_serialisations: list[str],
    tokenizer,
    *,
    tokenizer_identifier: str,
    tokenizer_revision: str,
    training_records_sha256: str,
    max_length: int = 512,
) -> TokenAllocation:
    """Freeze a metadata cap from training text only.

    The 99th-percentile candidate is bounded to half the available content
    budget so body truncation always has room for both a head and a tail.
    """
    if not training_serialisations:
        raise ValueError("token allocation requires training serialisations")
    _validate_full_sha256(training_records_sha256, "training_records_sha256")
    if not tokenizer_identifier.strip() or not tokenizer_revision.strip():
        raise ValueError("tokenizer identifier and immutable revision are required")
    special_tokens = int(tokenizer.num_special_tokens_to_add(pair=False))
    content_budget = max_length - special_tokens
    if content_budget < 4:
        raise ValueError("max_length leaves no usable classifier content budget")

    subject_marker_ids = _token_ids(tokenizer, _SUBJECT_MARKER)
    prefix_lengths: list[int] = []
    fixed_lengths: list[int] = []
    for serialised in training_serialisations:
        subject, fixed_suffix, _body = _split_serialised_input(serialised)
        fixed_length = len(subject_marker_ids) + len(
            _token_ids(tokenizer, fixed_suffix)
        )
        fixed_lengths.append(fixed_length)
        prefix_lengths.append(
            fixed_length + len(_token_ids(tokenizer, subject))
        )

    fixed_max = max(fixed_lengths)
    maximum_prefix_cap = content_budget // 2
    if fixed_max > maximum_prefix_cap:
        raise ValueError(
            "fixed classifier markers and header evidence exceed half the "
            "available token budget"
        )
    prefix_p99 = _nearest_rank(prefix_lengths, 99)
    prefix_cap = max(fixed_max, min(prefix_p99, maximum_prefix_cap))
    return TokenAllocation(
        schema_version=TOKEN_ALLOCATION_VERSION,
        algorithm_version=TOKEN_ALLOCATION_VERSION,
        tokenizer_identifier=tokenizer_identifier,
        tokenizer_revision=tokenizer_revision,
        training_records_sha256=training_records_sha256,
        max_length=max_length,
        special_tokens=special_tokens,
        prefix_percentile=99,
        prefix_cap=prefix_cap,
        body_rule="balanced-head-tail-extra-to-head",
        training_record_count=len(training_serialisations),
        training_prefix_token_min=min(prefix_lengths),
        training_prefix_token_p99=prefix_p99,
        training_prefix_token_max=max(prefix_lengths),
    )


def _balanced_head_tail(token_ids: list[int], budget: int) -> list[int]:
    if budget < 0:
        raise ValueError("token budget cannot be negative")
    if len(token_ids) <= budget:
        return token_ids
    if budget == 0:
        return []
    head_count = (budget + 1) // 2
    tail_count = budget // 2
    return token_ids[:head_count] + (token_ids[-tail_count:] if tail_count else [])


def encode_with_token_allocation(
    serialised: str,
    tokenizer,
    allocation: TokenAllocation,
) -> dict[str, list[int]]:
    """Tokenize one approved serialisation under a frozen allocation."""
    encoded, _, _ = encode_with_token_diagnostics(serialised, tokenizer, allocation)
    return encoded


def encode_with_token_diagnostics(
    serialised: str,
    tokenizer,
    allocation: TokenAllocation,
) -> tuple[dict[str, list[int]], bool, bool]:
    """Return the frozen encoding and subject/body truncation indicators."""
    if allocation.schema_version != TOKEN_ALLOCATION_VERSION:
        raise ValueError("unsupported token allocation schema")
    if int(tokenizer.num_special_tokens_to_add(pair=False)) != allocation.special_tokens:
        raise ValueError("tokenizer special-token count differs from allocation")

    subject, fixed_suffix, body = _split_serialised_input(serialised)
    marker_ids = _token_ids(tokenizer, _SUBJECT_MARKER)
    subject_ids = _token_ids(tokenizer, subject)
    suffix_ids = _token_ids(tokenizer, fixed_suffix)
    fixed_length = len(marker_ids) + len(suffix_ids)
    if fixed_length > allocation.prefix_cap:
        raise ValueError("fixed classifier prefix exceeds frozen prefix cap")

    subject_budget = allocation.prefix_cap - fixed_length
    subject_truncated = len(subject_ids) > subject_budget
    subject_ids = _balanced_head_tail(subject_ids, subject_budget)
    prefix_ids = marker_ids + subject_ids + suffix_ids
    content_budget = allocation.max_length - allocation.special_tokens
    body_budget = content_budget - len(prefix_ids)
    body_ids = _token_ids(tokenizer, body)
    body_truncated = len(body_ids) > body_budget
    body_ids = _balanced_head_tail(body_ids, body_budget)
    cls_id = tokenizer.cls_token_id
    sep_id = tokenizer.sep_token_id
    pad_id = tokenizer.pad_token_id
    if allocation.special_tokens != 2 or None in (cls_id, sep_id, pad_id):
        raise ValueError("DistilBERT requires CLS, SEP and PAD tokens")
    if tokenizer.padding_side != "right":
        raise ValueError("DistilBERT requires right padding")
    input_ids = [cls_id, *prefix_ids, *body_ids, sep_id]
    padding = allocation.max_length - len(input_ids)
    encoded = {
        "input_ids": input_ids + [pad_id] * padding,
        "attention_mask": [1] * len(input_ids) + [0] * padding,
    }
    return encoded, subject_truncated, body_truncated
