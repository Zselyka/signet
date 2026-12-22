# -*- coding: utf-8 -*-
"""Dataset assembly: load, normalise, deduplicate, group and split.

Implements the thesis commitments that make the evaluation credible
(Table 8 last row, Table 14 evaluation row, Table 16 iterative phase):

- near-duplicate removal BEFORE splitting, not after;
- connected-component group splitting so no source, mailbox, conversation,
  campaign, template, generator, prompt family or scenario crosses splits;
- provenance recorded per record so class construction can be described.

Corpora are never committed; see system/data/DATASET-CANDIDATES.md for the
verified sources and the licence notes that apply to each.
"""
from __future__ import annotations

import email
import email.policy
import hashlib
import json
import mailbox
import os
import random
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field

LEGITIMATE_LABEL = "legitimate email"
LOWER_RESEMBLANCE_LABEL = "phishing with lower AI-text resemblance"
HIGHER_RESEMBLANCE_LABEL = "phishing with higher AI-text resemblance"
LABELS = [
    LEGITIMATE_LABEL,
    LOWER_RESEMBLANCE_LABEL,
    HIGHER_RESEMBLANCE_LABEL,
]

BOUNDARY_FIELDS = (
    "source",
    "mailbox",
    "conversation",
    "campaign",
    "template",
    "group",
    "generator",
    "prompt_family",
    "scenario",
)
SOURCE_LOCAL_BOUNDARIES = {
    "mailbox",
    "conversation",
    "campaign",
    "template",
    "group",
}

_WS_RE = re.compile(r"\s+")
_URL_RE = re.compile(r"https?://\S+|www\.\S+", re.I)
_NUM_RE = re.compile(r"\b\d[\d,.\-]*\b")
_TAG_RE = re.compile(r"<[^>]+>")


@dataclass
class Record:
    text: str                     # subject + body, what the classifier sees
    label: str
    source: str                   # independent source unit, e.g. Nazario year
    group: str = ""               # campaign / template / prompt family
    message_id: str = ""
    mailbox: str = ""
    conversation: str = ""
    campaign: str = ""
    template: str = ""
    generator: str = ""           # class 3 only: model + version
    prompt_family: str = ""       # class 3 only
    scenario: str = ""            # class 3 only
    meta: dict = field(default_factory=dict)

    def fingerprint(self) -> str:
        """Hash of normalised text: catches near-duplicates that differ only in
        URLs, numbers, whitespace or case — the usual shape of a phishing
        campaign's variants.

        Known trade-off: once URLs and numbers are masked, two genuinely
        different short messages that share their few remaining words collapse
        into one fingerprint. This is accepted deliberately - merging campaign
        variants matters more than keeping near-empty messages apart - but the
        count of dropped records is reported by `deduplicate` so the effect is
        visible rather than silent. The number of content tokens is mixed into
        the hash so texts of clearly different length never collide.
        """
        t = _URL_RE.sub(" URL ", self.text.lower())
        t = _NUM_RE.sub(" NUM ", t)
        t = _WS_RE.sub(" ", t).strip()
        n_tokens = len([w for w in t.split() if w not in {"url", "num"}])
        return hashlib.sha1(f"{n_tokens}|{t}".encode("utf-8", "ignore")).hexdigest()

    def boundary_values(self) -> dict[str, str]:
        """Return every available leakage boundary for this record."""
        values = {}
        for field_name in BOUNDARY_FIELDS:
            value = getattr(self, field_name, "") or self.meta.get(field_name, "")
            value = str(value).strip()
            if value:
                values[field_name] = value
        return values

    def effective_group(self) -> str:
        """Stable descriptive key retained for reports and compatibility."""
        values = self.boundary_values()
        encoded = "|".join(
            f"{name}={values[name]}" for name in sorted(values)
        )
        if not encoded:
            raise ValueError("record has no grouping boundary")
        return hashlib.sha1(encoded.encode("utf-8")).hexdigest()[:16]


# ----------------------------------------------------------------- loading

def _message_to_text(msg) -> str:
    subject = str(msg.get("Subject", "") or "")
    try:
        body = msg.get_body(preferencelist=("plain", "html"))
        content = body.get_content() if body is not None else ""
        if body is not None and body.get_content_type() == "text/html":
            content = _TAG_RE.sub(" ", content)
    except Exception:
        content = ""
    return _WS_RE.sub(" ", f"{subject}\n{content}").strip()


def load_mbox(path: str, label: str, source: str, group_header: str | None = None) -> list[Record]:
    """Nazario-style mbox files."""
    out = []
    for msg in mailbox.mbox(path, factory=None):
        text = _message_to_text(email.message_from_string(str(msg), policy=email.policy.default))
        if not text:
            continue
        group = ""
        if group_header:
            group = str(msg.get(group_header, "") or "")
        out.append(Record(text=text, label=label, source=source, group=group,
                          message_id=str(msg.get("Message-ID", "") or "")))
    return out


def load_maildir(path: str, label: str, source: str, group_from_subdir: bool = True) -> list[Record]:
    """SpamAssassin / Enron style directories of individual message files."""
    out = []
    for root, _dirs, files in os.walk(path):
        for name in files:
            full = os.path.join(root, name)
            try:
                with open(full, "rb") as f:
                    msg = email.message_from_bytes(f.read(), policy=email.policy.default)
            except Exception:
                continue
            text = _message_to_text(msg)
            if not text:
                continue
            group = os.path.basename(root) if group_from_subdir else ""
            out.append(Record(text=text, label=label, source=source, group=group,
                              message_id=str(msg.get("Message-ID", "") or "")))
    return out


def load_generated_jsonl(path: str, source: str) -> list[Record]:
    """Load controlled messages for the higher-resemblance class.

    Each row must carry the provenance and grouping fields required by the
    project generation manifest and leakage controls.
    """
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            d = json.loads(line)
            out.append(Record(
                text=d["text"], label=HIGHER_RESEMBLANCE_LABEL, source=source,
                group=d.get("group", ""),
                mailbox=d.get("mailbox", ""),
                conversation=d.get("conversation", ""),
                campaign=d.get("campaign", ""),
                template=d.get("template", ""),
                generator=d.get("generator", ""),
                prompt_family=d.get("prompt_family", ""),
                scenario=d.get("scenario", ""),
                meta={k: v for k, v in d.items()
                      if k not in {
                          "text",
                          "group",
                          "mailbox",
                          "conversation",
                          "campaign",
                          "template",
                          "generator",
                          "prompt_family",
                          "scenario",
                      }}))
    return out


# ------------------------------------------------------------- dedup/split

def deduplicate(records: list[Record]) -> tuple[list[Record], dict]:
    """Remove exact and near duplicates, keeping the first occurrence.
    Cross-label collisions are dropped entirely: a text that appears under two
    labels is unusable and would otherwise poison both classes."""
    by_fp: dict[str, list[Record]] = defaultdict(list)
    for r in records:
        by_fp[r.fingerprint()].append(r)

    kept, dropped_dup, dropped_conflict = [], 0, 0
    for group in by_fp.values():
        labels = {r.label for r in group}
        if len(labels) > 1:
            dropped_conflict += len(group)
            continue
        kept.append(group[0])
        dropped_dup += len(group) - 1
    report = {"input": len(records), "kept": len(kept),
              "dropped_duplicates": dropped_dup,
              "dropped_label_conflicts": dropped_conflict}
    return kept, report


def validate_grouping_metadata(records: list[Record]) -> None:
    """Fail closed when promised grouping evidence is unavailable."""
    errors = []
    for index, record in enumerate(records):
        values = record.boundary_values()
        if "source" not in values:
            errors.append(f"record {index} has no source")
        if record.label == HIGHER_RESEMBLANCE_LABEL:
            missing = [
                name
                for name in ("generator", "prompt_family", "scenario")
                if name not in values
            ]
            if missing:
                errors.append(
                    f"record {index} higher-resemblance sample missing "
                    + ", ".join(missing)
                )
    if errors:
        preview = "; ".join(errors[:8])
        suffix = f"; and {len(errors) - 8} more" if len(errors) > 8 else ""
        raise ValueError(f"incomplete grouping metadata: {preview}{suffix}")


def connected_groups(records: list[Record]) -> list[list[Record]]:
    """Build components joined by any shared leakage-boundary value."""
    validate_grouping_metadata(records)
    parent = list(range(len(records)))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left: int, right: int) -> None:
        left_root, right_root = find(left), find(right)
        if left_root != right_root:
            parent[right_root] = left_root

    first_seen: dict[tuple[str, ...], int] = {}
    for index, record in enumerate(records):
        for name, value in record.boundary_values().items():
            key = boundary_identity(record, name, value)
            if key in first_seen:
                union(index, first_seen[key])
            else:
                first_seen[key] = index

    components: dict[int, list[Record]] = defaultdict(list)
    for index, record in enumerate(records):
        components[find(index)].append(record)
    return list(components.values())


def boundary_identity(
    record: Record,
    field_name: str,
    value: str,
) -> tuple[str, ...]:
    """Namespace corpus-local identifiers so unrelated sources do not merge."""
    if field_name in SOURCE_LOCAL_BOUNDARIES:
        return (field_name, record.source.casefold(), value.casefold())
    return (field_name, value.casefold())


def group_aware_split(records: list[Record], ratios=(0.7, 0.15, 0.15),
                      seed: int = 20260726) -> tuple[list[Record], list[Record], list[Record]]:
    """Assign connected boundary components to one split each."""
    assert abs(sum(ratios) - 1.0) < 1e-6, "ratios must sum to 1"
    groups = connected_groups(records)
    if len(groups) < len(ratios):
        raise ValueError(
            "fewer independent leakage groups than requested splits"
        )

    label_totals = Counter(r.label for r in records)
    targets = [{lab: label_totals[lab] * ratio for lab in label_totals} for ratio in ratios]
    have = [Counter() for _ in ratios]
    splits: list[list[Record]] = [[] for _ in ratios]

    keys = list(range(len(groups)))
    rng = random.Random(seed)
    rng.shuffle(keys)
    keys.sort(key=lambda key: -len(groups[key]))  # large groups placed first

    for key in keys:
        members = groups[key]
        counts = Counter(r.label for r in members)
        # place where the largest relative deficit is
        best, best_score = 0, None
        for i in range(len(ratios)):
            score = sum((targets[i].get(lab, 0) - have[i][lab]) * n
                        for lab, n in counts.items())
            if best_score is None or score > best_score:
                best, best_score = i, score
        splits[best].extend(members)
        have[best].update(counts)
    required_labels = set(LABELS)
    for name, rows in zip(("train", "validation", "test"), splits, strict=True):
        if not rows:
            raise ValueError(f"{name} split is empty after leakage-safe grouping")
        missing = required_labels - {record.label for record in rows}
        if missing:
            raise ValueError(
                f"{name} split is missing labels after leakage-safe grouping: "
                + ", ".join(sorted(missing))
            )
    return splits[0], splits[1], splits[2]


def split_report(train, val, test) -> dict:
    def summarise(name, rows):
        return {
            "split": name,
            "n": len(rows),
            "labels": dict(Counter(r.label for r in rows)),
            "sources": dict(Counter(r.source for r in rows)),
            "connected_groups": len(connected_groups(rows)) if rows else 0,
        }

    split_rows = (train, val, test)
    boundary_leakage = {}
    for field_name in BOUNDARY_FIELDS:
        values = [
            {
                boundary_identity(record, field_name, value)
                for record in rows
                if (value := record.boundary_values().get(field_name))
            }
            for rows in split_rows
        ]
        leaks = (
            (values[0] & values[1])
            | (values[0] & values[2])
            | (values[1] & values[2])
        )
        boundary_leakage[field_name] = [
            "|".join(identity) for identity in sorted(leaks)
        ]
    all_leaks = {
        name: values
        for name, values in boundary_leakage.items()
        if values
    }
    return {
        "splits": [summarise("train", train), summarise("val", val),
                   summarise("test", test)],
        "boundary_leakage": boundary_leakage,
        "group_leakage": all_leaks,
        "leak_free": not all_leaks,
    }


def save_jsonl(records: list[Record], path: str) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(asdict(r), ensure_ascii=False) + "\n")


def load_jsonl(path: str) -> list[Record]:
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                out.append(Record(**json.loads(line)))
    return out
