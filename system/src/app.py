# -*- coding: utf-8 -*-
"""Streamlit interface for Signet: local classification, probabilities and commentary.

Run from the repository root with ``streamlit run system/src/app.py`` or from
``system`` with ``streamlit run src/app.py`` so the local security and theme
configuration is loaded.
"""
from __future__ import annotations

import hashlib
import html
import importlib.util
from pathlib import Path
import re
import threading

import streamlit as st

from classifier import (
    Classification,
    DISPLAY,
    HIGHER_RESEMBLANCE_LABEL,
    LABELS,
    LEGITIMATE_LABEL,
    LOWER_RESEMBLANCE_LABEL,
    UNCERTAIN_OUTCOME,
)
from commentary import Commentary
from email_input import EmailEvidence, InputValidationError
from pipeline import (
    AnalysisResult,
    Pipeline,
    UNSUPPORTED_NON_ENGLISH_SCRIPT_REASON,
)

EXAMPLE = (
    "Subject: Urgent invoice payment - supplier account details changed\n"
    "Dear team,\n\n"
    "Our supplier has updated the banking details for outstanding invoice INV-2291. "
    "Please process the transfer to the new account today and keep this confidential "
    "until the audit closes.\n\n"
    "Managing Director"
)

LIMITATIONS_MARKDOWN = (
    "- Local model files only, with optional commentary on the Ollama loopback interface.\n"
    "- Usage telemetry is disabled. Live URLs, attachments and malware are not inspected.\n"
    "- AI-text resemblance reflects training-group similarity, never proof of authorship.\n"
    "- Paraphrased text can evade detection, and results may be less reliable for second-language English writers."
)

_PROB_BAR_CLASSES = {
    LEGITIMATE_LABEL: "is-legitimate",
    LOWER_RESEMBLANCE_LABEL: "is-lower",
    HIGHER_RESEMBLANCE_LABEL: "is-higher",
}

_DEFAULT_BRIDGE_PORT = 8511
_CLASSIFY_LOCK = threading.Lock()
_WORKBENCH_CONFIG_LOCK = threading.Lock()
_WORKBENCH_CONFIG_MODULE: object | None = None
_WORKBENCH_CONFIG_PATH: Path | None = None

_TAB_PASTE_LABEL = "Paste email"
_TAB_UPLOAD_LABEL = "Upload .eml"
_PASTED_SOURCE_LABEL = "Pasted email text"

_SESSION_RESULT_KEY = "_signet_last_result"
_SESSION_INPUT_HASH_KEY = "_signet_last_input_hash"
_SESSION_INPUT_MODE_KEY = "_signet_last_input_mode"
_SESSION_SOURCE_LABEL_KEY = "_signet_last_source_label"
_SESSION_COMMENTARY_KEY = "_signet_last_commentary"
_SESSION_FORCE_COMMENTARY_KEY = "_signet_force_commentary"
_SESSION_UPLOAD_NONCE_KEY = "_signet_upload_nonce"
_SESSION_INPUT_TABS_KEY = "pa_input_tabs"

_URL_EXTRACT_RE = re.compile(r"\b(?:https?://|www\.)[^\s<>\"'`)\]]+", re.IGNORECASE)
_SCHEME_RE = re.compile(r"^(https?)://(.*)$", re.IGNORECASE)
_HOST_PORT_RE = re.compile(r"^([^:]+)(:\d+)?$")
_IPV4_HOST_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
_PUNYCODE_RE = re.compile(r"(?:^|\.)xn--", re.IGNORECASE)
_MAX_STATIC_LINKS = 25

_SIGNET_MARK_SVG = (
    '<svg class="pa-brand-mark" width="20" height="20" viewBox="0 0 18 18" '
    'fill="none" aria-hidden="true">'
    '<rect class="pa-mark-frame" x="1.5" y="3.5" width="15" height="11" rx="1.5" '
    'stroke-width="1.3"/>'
    '<path class="pa-mark-frame" d="M2 4.5L9 9.5L16 4.5" stroke-width="1.3" '
    'stroke-linecap="round" stroke-linejoin="round"/>'
    '<polygon class="pa-mark-seal" points="9,6.7 11.8,9.5 9,12.3 6.2,9.5" '
    'stroke-width="0.8"/>'
    "</svg>"
)

_VERDICT_ICON_SVG = {
    "legitimate": (
        '<svg viewBox="0 0 16 16" width="16" height="16" fill="none" '
        'stroke="currentColor" stroke-width="1.4" stroke-linecap="round" '
        'stroke-linejoin="round" aria-hidden="true">'
        '<path d="M8 1.75L13 3.75V7.75C13 10.9 10.9 13.4 8 14.25'
        'C5.1 13.4 3 10.9 3 7.75V3.75L8 1.75Z"/>'
        '<path d="M5.75 8.15L7.3 9.7L10.4 6.5"/>'
        "</svg>"
    ),
    "phishing": (
        '<svg viewBox="0 0 16 16" width="16" height="16" fill="none" '
        'stroke="currentColor" stroke-width="1.4" stroke-linecap="round" '
        'stroke-linejoin="round" aria-hidden="true">'
        '<path d="M8 1.75L13 3.75V7.75C13 10.9 10.9 13.4 8 14.25'
        'C5.1 13.4 3 10.9 3 7.75V3.75L8 1.75Z"/>'
        '<path d="M8 5.25V8.5"/>'
        '<circle cx="8" cy="10.85" r="0.65" fill="currentColor" stroke="none"/>'
        "</svg>"
    ),
    "uncertain": (
        '<svg viewBox="0 0 16 16" width="16" height="16" fill="none" '
        'stroke="currentColor" stroke-width="1.4" stroke-linecap="round" '
        'stroke-linejoin="round" aria-hidden="true">'
        '<path d="M7.15 2.75L1.95 12.1C1.6 12.75 2.06 13.5 2.8 13.5H13.2'
        'C13.94 13.5 14.4 12.75 14.05 12.1L8.85 2.75C8.48 2.08 7.52 2.08 7.15 2.75Z"/>'
        '<path d="M8 6.25V9.25"/>'
        '<circle cx="8" cy="11.35" r="0.65" fill="currentColor" stroke="none"/>'
        "</svg>"
    ),
}

_CSS = """
:root {
    color-scheme: dark;
    --pa-canvas: #171615;
    --pa-rail: #131211;
    --pa-card: #1D1B1A;
    --pa-card-quiet: #1A1918;
    --pa-recessed: #121110;
    --pa-callout: #141312;
    --pa-surface-hover: #252321;
    --pa-border-soft: #22201E;
    --pa-border-quiet: #252320;
    --pa-border-subtle: #262421;
    --pa-border: #2A2826;
    --pa-border-strong: #3A3734;
    --pa-border-pill-active: #322F2C;
    --pa-btn-disabled: #242220;
    --pa-btn-sec: #23211F;
    --pa-border-btn: #2F2D2A;
    --pa-ink: #F4F1EC;
    --pa-ink-soft: #D6D0C8;
    --pa-ink-prose: #E6E1D9;
    --pa-ink-message: #DDD7CE;
    --pa-stone: #A8A29B;
    --pa-label: #9B958D;
    --pa-muted: #948E86;
    --pa-faint: #918B82;
    --pa-zero: #8B857D;
    --pa-sep: #4F4B46;
    --pa-orange: #F37021;
    --pa-orange-hover: #DC5F16;
    --pa-on-orange: #11100F;
    --pa-focus-outline: #F37021;
    --pa-focus-ring: rgba(243, 112, 33, 0.36);
    --pa-legit: #4EA87E;
    --pa-higher: #6E9BB5;
    --pa-amber: #E5A93B;
    --pa-coral: #E5534B;
    --pa-pill-warn-ink: #F0857E;
    --pa-tint-legit-bg: rgba(78, 168, 126, 0.06);
    --pa-tint-legit-border: rgba(78, 168, 126, 0.36);
    --pa-tint-amber-bg: rgba(229, 169, 59, 0.06);
    --pa-tint-amber-border: rgba(229, 169, 59, 0.36);
    --pa-tint-coral-bg: rgba(229, 83, 75, 0.06);
    --pa-tint-coral-border: rgba(229, 83, 75, 0.36);
    --pa-tint-info-bg: rgba(110, 155, 181, 0.06);
    --pa-tint-info-border: rgba(110, 155, 181, 0.36);
    --pa-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
    --pa-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}

html, body, [class*="css"], .stApp {
    font-family: var(--pa-sans);
    background-color: var(--pa-canvas);
    color: var(--pa-ink);
    -webkit-font-smoothing: antialiased;
}

::selection {
    background-color: rgba(243, 112, 33, 0.28);
    color: var(--pa-ink);
}

/* Bespoke slim floating scrollbars */
* {
    scrollbar-width: thin;
    scrollbar-color: rgba(168, 162, 155, 0.24) transparent;
}

::-webkit-scrollbar {
    width: 10px;
    height: 10px;
}

::-webkit-scrollbar-track {
    background: transparent;
}

::-webkit-scrollbar-thumb {
    background-color: rgba(168, 162, 155, 0.22);
    border-radius: 999px;
    border: 3px solid transparent;
    background-clip: content-box;
}

::-webkit-scrollbar-thumb:hover {
    background-color: rgba(168, 162, 155, 0.42);
    border: 2px solid transparent;
    background-clip: content-box;
}

::-webkit-scrollbar-thumb:active {
    background-color: rgba(243, 112, 33, 0.72);
    border: 2px solid transparent;
    background-clip: content-box;
}

::-webkit-scrollbar-button {
    display: none;
    width: 0;
    height: 0;
}

::-webkit-scrollbar-corner {
    background: transparent;
}

/* Hide unused sidebar and default Streamlit chrome */
[data-testid="stSidebar"],
[data-testid="collapsedControl"],
[data-testid="stSidebarCollapsedControl"],
[data-testid="ExpandSidebarButton"],
[data-testid="stDecoration"],
[data-testid="stToolbar"],
.stDeployButton,
[data-testid="stAppDeployButton"],
[data-testid="stToolbarActions"],
#MainMenu,
[data-testid="stMainMenu"],
footer,
[data-testid="stHeaderActionElements"] {
    display: none !important;
}

[data-testid="stHeader"] {
    height: 0 !important;
    min-height: 0 !important;
    background: transparent !important;
    border: none !important;
    overflow: hidden !important;
    pointer-events: none !important;
}

/* Centred workbench canvas */
[data-testid="stAppViewContainer"] {
    background-color: var(--pa-canvas);
}

[data-testid="stMainBlockContainer"],
.main .block-container {
    max-width: 1220px;
    margin: 0 auto;
    padding: 1.2rem 2rem 2.5rem 2rem;
}

@media (max-width: 960px) {
    [data-testid="stMainBlockContainer"],
    .main .block-container {
        padding: 1rem 1.1rem 2rem 1.1rem;
    }
}

/* Top instrument bar */
.pa-topbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 0.65rem 1.5rem;
    padding: 0.1rem 0 0.9rem 0;
    margin: 0 0 1.35rem 0;
    border-bottom: 1px solid var(--pa-border-subtle);
}

.pa-brand {
    display: inline-flex;
    align-items: center;
    gap: 0.55rem;
}

.pa-brand-mark {
    width: 20px;
    height: 20px;
    display: block;
    flex-shrink: 0;
}

.pa-mark-frame {
    stroke: var(--pa-ink-soft);
}

.pa-mark-seal {
    fill: var(--pa-orange);
    stroke: var(--pa-recessed);
}

.pa-brand-name {
    font-size: 1.04rem;
    font-weight: 600;
    letter-spacing: -0.02em;
    color: var(--pa-ink);
    line-height: 1;
}

.pa-proto-pill {
    font-size: 0.72rem;
    font-weight: 500;
    color: var(--pa-amber);
    background-color: rgba(229, 169, 59, 0.12);
    border: 1px solid rgba(229, 169, 59, 0.30);
    border-radius: 999px;
    padding: 0.12rem 0.48rem;
    line-height: 1.3;
}

.pa-instrument-readout {
    font-family: var(--pa-mono);
    font-variant-numeric: tabular-nums;
    font-size: 0.76rem;
    color: var(--pa-label);
    line-height: 1.4;
}

.pa-sep {
    color: var(--pa-sep);
    margin: 0 0.42rem;
}

/* Column vertical rhythm */
[data-testid="stColumn"] > [data-testid="stVerticalBlock"] {
    gap: 0.95rem;
}

/* Warm surface elevation cards */
.st-key-pa_input_card,
.st-key-pa_verdict_card,
.st-key-pa_evidence_card {
    background-color: var(--pa-card);
    border: 1px solid var(--pa-border);
    border-radius: 10px;
}

.st-key-pa_input_card {
    padding: 1.2rem 1.35rem;
}

.st-key-pa_verdict_card {
    padding: 1.25rem 1.45rem 1.4rem 1.45rem;
}

.st-key-pa_evidence_card {
    padding: 0.95rem 1.4rem 1.2rem 1.4rem;
}

.st-key-pa_standby_card,
.st-key-pa_commentary_card {
    background-color: var(--pa-card-quiet);
    border: 1px solid var(--pa-border-quiet);
    border-radius: 10px;
}

.st-key-pa_standby_card {
    padding: 1.35rem 1.5rem;
}

.st-key-pa_commentary_card {
    padding: 1.1rem 1.4rem;
}

.st-key-pa_commentary_off {
    background: transparent;
    border: none;
    padding: 0.05rem 0.15rem;
}

.st-key-pa_input_card > [data-testid="stVerticalBlock"],
.st-key-pa_verdict_card > [data-testid="stVerticalBlock"],
.st-key-pa_commentary_card > [data-testid="stVerticalBlock"],
.st-key-pa_standby_card > [data-testid="stVerticalBlock"],
.st-key-pa_evidence_card > [data-testid="stVerticalBlock"] {
    gap: 0.65rem;
}

/* Native st.subheader headings in calm sentence case */
[data-testid="stHeadingWithActionElements"] {
    padding: 0 !important;
    margin: 0 !important;
}

h3,
[data-testid="stHeadingWithActionElements"] h3 {
    font-family: var(--pa-sans) !important;
    font-size: 0.81rem !important;
    font-weight: 500 !important;
    letter-spacing: 0 !important;
    color: var(--pa-label) !important;
    margin: 0 0 0.15rem 0 !important;
    padding: 0 !important;
    line-height: 1.35 !important;
}

/* Input card: recessed segmented pill tabs */
.st-key-pa_input_card [data-testid="stTabs"] [role="tablist"] {
    display: flex;
    width: 100%;
    background-color: var(--pa-recessed);
    border: 1px solid var(--pa-border-subtle);
    border-radius: 7px;
    padding: 3px;
    gap: 3px;
    overflow: hidden;
}

.st-key-pa_input_card [data-testid="stTabs"] [role="tablist"]::after,
.st-key-pa_input_card [data-testid="stTabs"] .react-aria-SelectionIndicator,
.st-key-pa_input_card [data-testid="stTabs"] [data-baseweb="tab-highlight"],
.st-key-pa_input_card [data-testid="stTabs"] [data-baseweb="tab-border"] {
    display: none !important;
}

.st-key-pa_input_card [data-testid="stTabs"] [role="tab"] {
    flex: 1 1 0;
    justify-content: center;
    height: 2rem !important;
    padding: 0 0.75rem !important;
    border-radius: 5px !important;
    background-color: transparent !important;
    border: 1px solid transparent !important;
    color: var(--pa-stone) !important;
    font-size: 0.82rem !important;
    font-weight: 500 !important;
    transition: background-color 140ms ease, color 140ms ease;
}

.st-key-pa_input_card [data-testid="stTabs"] [role="tab"] p {
    font-size: 0.82rem !important;
    font-weight: 500 !important;
    color: inherit !important;
    margin: 0 !important;
}

.st-key-pa_input_card [data-testid="stTabs"] [role="tab"]:hover {
    color: var(--pa-ink) !important;
}

.st-key-pa_input_card [data-testid="stTabs"] [role="tab"][aria-selected="true"],
.st-key-pa_input_card [data-testid="stTabs"] [role="tab"][data-selected] {
    background-color: var(--pa-surface-hover) !important;
    border-color: var(--pa-border-pill-active) !important;
    color: var(--pa-ink) !important;
}

.st-key-pa_input_card [data-testid="stTabs"] [role="tabpanel"] {
    padding-top: 0.85rem !important;
}

/* Evidence card: clean editorial tabs */
.st-key-pa_evidence_card [data-testid="stTabs"] [role="tablist"] {
    gap: 1.35rem;
    border-bottom: 1px solid var(--pa-border-subtle);
    background: transparent;
}

.st-key-pa_evidence_card [data-testid="stTabs"] [role="tablist"]::after,
.st-key-pa_evidence_card [data-testid="stTabs"] [data-baseweb="tab-border"] {
    background-color: var(--pa-border-subtle) !important;
    height: 1px !important;
}

.st-key-pa_evidence_card [data-testid="stTabs"] [role="tab"] {
    height: 2.15rem !important;
    padding: 0 0 0.45rem 0 !important;
    background: transparent !important;
    border: none !important;
    color: var(--pa-label) !important;
    font-size: 0.83rem !important;
    font-weight: 500 !important;
}

.st-key-pa_evidence_card [data-testid="stTabs"] [role="tab"] p {
    font-size: 0.83rem !important;
    font-weight: 500 !important;
    color: inherit !important;
    margin: 0 !important;
}

.st-key-pa_evidence_card [data-testid="stTabs"] [role="tab"]:hover {
    color: var(--pa-ink) !important;
}

.st-key-pa_evidence_card [data-testid="stTabs"] [role="tab"][aria-selected="true"],
.st-key-pa_evidence_card [data-testid="stTabs"] [role="tab"][data-selected] {
    color: var(--pa-ink) !important;
}

.st-key-pa_evidence_card [data-testid="stTabs"] .react-aria-SelectionIndicator,
.st-key-pa_evidence_card [data-testid="stTabs"] [data-baseweb="tab-highlight"] {
    background-color: var(--pa-orange) !important;
    height: 2px !important;
}

.st-key-pa_evidence_card [data-testid="stTabs"] [role="tabpanel"] {
    padding-top: 0.9rem !important;
}

/* Text area composer */
[data-testid="stTextArea"] > div,
[data-testid="stTextArea"] > div > div,
[data-testid="stTextArea"] [data-baseweb="textarea"],
[data-testid="stTextArea"] [data-baseweb="base-input"] {
    background-color: transparent !important;
    border: none !important;
    box-shadow: none !important;
}

[data-testid="stTextArea"] textarea {
    background-color: var(--pa-recessed) !important;
    color: var(--pa-ink) !important;
    border: 1px solid var(--pa-border) !important;
    border-radius: 7px !important;
    font-family: var(--pa-sans) !important;
    font-size: 0.89rem !important;
    line-height: 1.6 !important;
    padding: 0.8rem 0.9rem !important;
    caret-color: var(--pa-orange);
}

[data-testid="stTextArea"] textarea::placeholder {
    color: var(--pa-faint) !important;
}

[data-testid="stTextArea"] textarea:focus {
    border-color: var(--pa-focus-outline) !important;
    box-shadow: 0 0 0 2px var(--pa-focus-ring) !important;
    outline: none !important;
}

/* File uploader dropzone */
[data-testid="stFileUploaderDropzone"] {
    background-color: var(--pa-recessed) !important;
    border: 1px dashed var(--pa-border-strong) !important;
    border-radius: 8px !important;
    padding: 1.15rem 1.1rem !important;
}

[data-testid="stFileUploaderDropzone"]:hover {
    border-color: var(--pa-orange) !important;
}

[data-testid="stFileUploaderDropzone"]:focus-within {
    border-color: var(--pa-focus-outline) !important;
    outline: 2px solid var(--pa-focus-outline) !important;
    outline-offset: 2px !important;
}

[data-testid="stFileUploaderDropzoneInstructions"] span,
[data-testid="stFileUploaderDropzoneInstructions"] small {
    color: var(--pa-stone) !important;
}

[data-testid="stFileUploaderDropzone"] button {
    background-color: var(--pa-surface-hover) !important;
    border: 1px solid var(--pa-border-strong) !important;
    color: var(--pa-ink) !important;
    border-radius: 6px !important;
    font-size: 0.8rem !important;
    font-weight: 500 !important;
    padding: 0.35rem 0.85rem !important;
}

[data-testid="stFileUploaderDropzone"] button:hover {
    border-color: var(--pa-orange) !important;
    color: var(--pa-ink) !important;
}

/* Buttons */
button[kind="primary"],
[data-testid="baseButton-primary"],
[data-testid="stBaseButton-primary"] {
    background-color: var(--pa-orange) !important;
    border: 1px solid var(--pa-orange) !important;
    color: var(--pa-on-orange) !important;
    font-weight: 600 !important;
    font-size: 0.84rem !important;
    border-radius: 6px !important;
    min-height: 2.4rem !important;
}

button[kind="primary"]:hover,
[data-testid="baseButton-primary"]:hover,
[data-testid="stBaseButton-primary"]:hover {
    background-color: var(--pa-orange-hover) !important;
    border-color: var(--pa-orange-hover) !important;
    color: var(--pa-on-orange) !important;
}

button[kind="primary"]:disabled,
[data-testid="baseButton-primary"]:disabled,
[data-testid="stBaseButton-primary"]:disabled {
    background-color: var(--pa-btn-disabled) !important;
    border-color: var(--pa-border) !important;
    color: var(--pa-zero) !important;
    opacity: 1 !important;
}

button[kind="secondary"],
[data-testid="baseButton-secondary"],
[data-testid="stBaseButton-secondary"] {
    background-color: var(--pa-btn-sec) !important;
    border: 1px solid var(--pa-border-btn) !important;
    color: var(--pa-ink-soft) !important;
    font-weight: 500 !important;
    font-size: 0.84rem !important;
    border-radius: 6px !important;
    min-height: 2.4rem !important;
}

button[kind="secondary"]:hover,
[data-testid="baseButton-secondary"]:hover,
[data-testid="stBaseButton-secondary"]:hover {
    background-color: var(--pa-border) !important;
    border-color: var(--pa-border-strong) !important;
    color: var(--pa-ink) !important;
}

.st-key-pa_commentary_off button[kind="secondary"],
.st-key-pa_commentary_off [data-testid="stBaseButton-secondary"] {
    min-height: 2rem !important;
    font-size: 0.78rem !important;
    padding: 0.25rem 0.75rem !important;
}

.st-key-pa_commentary_card button[kind="secondary"],
.st-key-pa_commentary_card [data-testid="stBaseButton-secondary"] {
    min-height: 2.1rem !important;
    font-size: 0.8rem !important;
}

/* Keyboard focus-visible accessibility rings */
button[kind="primary"]:focus-visible,
[data-testid="baseButton-primary"]:focus-visible,
[data-testid="stBaseButton-primary"]:focus-visible,
button[kind="secondary"]:focus-visible,
[data-testid="baseButton-secondary"]:focus-visible,
[data-testid="stBaseButton-secondary"]:focus-visible,
[data-testid="stFileUploader"] button:focus-visible,
[data-testid="stFileUploaderDropzone"] button:focus-visible,
[role="tab"]:focus-visible,
[data-testid="stCheckbox"] input:focus-visible,
[data-testid="stCheckbox"] label:has(input:focus-visible),
[data-testid="stExpander"] summary:focus-visible,
[data-testid="stCode"] button:focus-visible {
    outline: 2px solid var(--pa-focus-outline) !important;
    outline-offset: 2px !important;
}

/* Checkbox */
.st-key-pa_input_card [data-testid="stCheckbox"] {
    padding-top: 0.55rem;
    margin-top: 0.15rem;
    border-top: 1px solid var(--pa-border-subtle);
}

[data-testid="stCheckbox"] label p {
    font-size: 0.83rem !important;
    color: var(--pa-ink-soft) !important;
}

/* Quiet expander disclosure */
[data-testid="stExpander"] {
    background: transparent !important;
    border: none !important;
}

[data-testid="stExpander"] details {
    background: transparent !important;
    border: 1px solid transparent !important;
    border-radius: 8px !important;
    transition: background-color 140ms ease, border-color 140ms ease;
}

[data-testid="stExpander"] details[open] {
    background-color: var(--pa-card-quiet) !important;
    border-color: var(--pa-border-quiet) !important;
}

[data-testid="stExpander"] summary {
    padding: 0.45rem 0.65rem !important;
    font-size: 0.8rem !important;
    font-weight: 500 !important;
    color: var(--pa-label) !important;
    border-radius: 6px !important;
}

[data-testid="stExpander"] summary:hover {
    color: var(--pa-ink-soft) !important;
}

[data-testid="stExpander"] summary p {
    font-size: 0.8rem !important;
    font-weight: 500 !important;
    color: inherit !important;
}

[data-testid="stExpanderDetails"] {
    padding: 0.1rem 0.8rem 0.8rem 0.8rem !important;
}

.st-key-pa_verdict_card [data-testid="stExpander"] {
    margin-top: 0.35rem;
}

.st-key-pa_verdict_card [data-testid="stCode"] pre {
    background-color: var(--pa-recessed) !important;
    border: 1px solid var(--pa-border-subtle) !important;
    border-radius: 7px !important;
    color: var(--pa-ink-soft) !important;
    font-family: var(--pa-mono) !important;
    font-size: 0.78rem !important;
    line-height: 1.55 !important;
}

.pa-spec-row {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    gap: 0.75rem;
    font-family: var(--pa-mono);
    font-variant-numeric: tabular-nums;
    font-size: 0.74rem;
    line-height: 1.75;
}

.pa-spec-key {
    color: var(--pa-faint);
    flex-shrink: 0;
}

.pa-spec-val {
    color: var(--pa-stone);
    text-align: right;
}

.pa-companion-rows {
    padding-bottom: 0.45rem;
    margin-bottom: 0.45rem;
    border-bottom: 1px solid var(--pa-border-soft);
}

.pa-companion-note {
    font-size: 0.76rem;
    color: var(--pa-muted);
    line-height: 1.5;
    margin: 0;
}

/* Native st.error / st.warning / st.success / st.info tinted callouts */
[data-testid="stAlert"] {
    background: transparent !important;
    border: none !important;
    padding: 0 !important;
}

[data-testid="stAlertContainer"],
[data-testid="stAlert"] div[role="alert"],
[data-testid="stAlert"] div[role="status"] {
    background-color: var(--pa-callout) !important;
    border: 1px solid var(--pa-border) !important;
    border-radius: 7px !important;
    padding: 0.75rem 1rem !important;
    color: var(--pa-ink) !important;
    box-shadow: none !important;
    display: flex !important;
    align-items: center !important;
}

[data-testid="stAlertContainer"] [data-testid="stMarkdownContainer"],
[data-testid="stAlert"] [data-testid="stMarkdownContainer"] {
    margin: 0 !important;
    padding: 0 !important;
}

[data-testid="stAlertContainer"]:has([data-testid="stAlertContentError"]),
[data-testid="stAlert"] div[role="alert"]:has([data-testid="stAlertContentError"]) {
    background-color: var(--pa-tint-coral-bg) !important;
    border: 1px solid var(--pa-tint-coral-border) !important;
}

[data-testid="stAlertContainer"]:has([data-testid="stAlertContentWarning"]),
[data-testid="stAlert"] div[role="alert"]:has([data-testid="stAlertContentWarning"]) {
    background-color: var(--pa-tint-amber-bg) !important;
    border: 1px solid var(--pa-tint-amber-border) !important;
}

[data-testid="stAlertContainer"]:has([data-testid="stAlertContentSuccess"]),
[data-testid="stAlert"] div[role="status"]:has([data-testid="stAlertContentSuccess"]) {
    background-color: var(--pa-tint-legit-bg) !important;
    border: 1px solid var(--pa-tint-legit-border) !important;
}

[data-testid="stAlertContainer"]:has([data-testid="stAlertContentInfo"]),
[data-testid="stAlert"] div[role="status"]:has([data-testid="stAlertContentInfo"]) {
    background-color: var(--pa-tint-info-bg) !important;
    border: 1px solid var(--pa-tint-info-border) !important;
}

[data-testid="stAlertContainer"] p,
[data-testid="stAlert"] div[role="alert"] p,
[data-testid="stAlert"] div[role="status"] p {
    color: var(--pa-ink-soft) !important;
    font-size: 0.85rem !important;
    line-height: 1.55 !important;
    margin: 0 !important;
}

[data-testid="stAlertContainer"] strong,
[data-testid="stAlert"] div[role="alert"] strong,
[data-testid="stAlert"] div[role="status"] strong {
    color: var(--pa-ink) !important;
    font-weight: 600 !important;
}

/* Authoritative verdict headline inside the verdict card */
.st-key-pa_verdict_card [data-testid="stAlertContainer"],
.st-key-pa_verdict_card [data-testid="stAlert"] div[role="alert"],
.st-key-pa_verdict_card [data-testid="stAlert"] div[role="status"] {
    padding: 0.9rem 1.1rem !important;
}

.st-key-pa_verdict_card [data-testid="stAlertContainer"] p,
.st-key-pa_verdict_card [data-testid="stAlert"] div[role="alert"] p,
.st-key-pa_verdict_card [data-testid="stAlert"] div[role="status"] p {
    color: var(--pa-stone) !important;
    font-size: 0.85rem !important;
    line-height: 1.55 !important;
}

.st-key-pa_verdict_card [data-testid="stAlertContainer"] strong,
.st-key-pa_verdict_card [data-testid="stAlert"] div[role="alert"] strong,
.st-key-pa_verdict_card [data-testid="stAlert"] div[role="status"] strong {
    color: var(--pa-ink) !important;
    font-size: 1.125rem !important;
    font-weight: 600 !important;
    letter-spacing: -0.02em !important;
    line-height: 1.3 !important;
}

/* Quiet borderless commentary-disabled line */
.st-key-pa_commentary_off [data-testid="stAlertContainer"],
.st-key-pa_commentary_off [data-testid="stAlertContainer"]:has([data-testid="stAlertContentInfo"]),
.st-key-pa_commentary_off [data-testid="stAlert"] div[role="status"],
.st-key-pa_commentary_off [data-testid="stAlert"] div[role="status"]:has([data-testid="stAlertContentInfo"]) {
    background: transparent !important;
    border: none !important;
    border-radius: 0 !important;
    padding: 0.1rem 0 !important;
    min-height: 0 !important;
}

.st-key-pa_commentary_off [data-testid="stAlertContainer"] p,
.st-key-pa_commentary_off [data-testid="stAlert"] div[role="status"] p {
    font-size: 0.78rem !important;
    color: var(--pa-faint) !important;
    line-height: 1.4 !important;
    margin: 0 !important;
}

/* Input source badge inside verdict card */
.pa-source-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.45rem;
    margin: -0.15rem 0 0.15rem 0;
}

.pa-source-key {
    font-family: var(--pa-mono);
    font-size: 0.72rem;
    color: var(--pa-faint);
}

.pa-source-badge {
    display: inline-flex;
    align-items: center;
    max-width: 100%;
    font-family: var(--pa-mono);
    font-size: 0.74rem;
    color: var(--pa-ink-soft);
    background-color: var(--pa-recessed);
    border: 1px solid var(--pa-border-subtle);
    border-radius: 5px;
    padding: 0.14rem 0.5rem;
    line-height: 1.4;
    word-break: break-word;
    overflow-wrap: anywhere;
}

/* Tabular telemetry readout with semantic status icon */
.pa-telemetry {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.25rem 0;
    font-family: var(--pa-mono);
    font-variant-numeric: tabular-nums;
    font-size: 0.76rem;
    color: var(--pa-label);
    line-height: 1.6;
    margin: 0.15rem 0 0 0;
}

.pa-status-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 16px;
    height: 16px;
    margin-right: 0.45rem;
    flex-shrink: 0;
}

.pa-status-icon.is-legitimate {
    color: var(--pa-legit);
}

.pa-status-icon.is-phishing {
    color: var(--pa-coral);
}

.pa-status-icon.is-uncertain {
    color: var(--pa-amber);
}

.pa-telemetry-item {
    white-space: nowrap;
}

.pa-telemetry-val {
    color: var(--pa-ink);
}

/* Probability gauge inside verdict card and resting dial in standby */
.pa-prob-section {
    border-top: 1px solid var(--pa-border-subtle);
    margin-top: 0.35rem;
    padding-top: 0.95rem;
}

.pa-prob-table {
    display: flex;
    flex-direction: column;
    margin: 0;
}

.pa-prob-row {
    display: grid;
    grid-template-columns: minmax(195px, 245px) minmax(90px, 1fr) 3.4rem;
    align-items: center;
    gap: 0.95rem;
    padding: 0.48rem 0;
    border-bottom: 1px solid var(--pa-border-soft);
}

.pa-prob-row:last-child {
    border-bottom: none;
}

.pa-prob-label {
    font-size: 0.86rem;
    color: var(--pa-stone);
    font-weight: 400;
    line-height: 1.35;
}

.pa-prob-row-active .pa-prob-label {
    color: var(--pa-ink);
    font-weight: 600;
}

.pa-bar-track {
    height: 6px;
    width: 100%;
    background-color: var(--pa-recessed);
    border: 1px solid var(--pa-border-subtle);
    border-radius: 999px;
    overflow: hidden;
    box-sizing: border-box;
}

.pa-bar-fill {
    height: 100%;
    border-radius: 999px;
}

.pa-bar-fill.is-legitimate {
    background-color: var(--pa-legit);
}

.pa-bar-fill.is-lower {
    background-color: var(--pa-orange);
}

.pa-bar-fill.is-higher {
    background-color: var(--pa-higher);
}

.pa-prob-val {
    font-family: var(--pa-mono);
    font-variant-numeric: tabular-nums;
    font-size: 0.84rem;
    font-weight: 500;
    color: var(--pa-ink);
    text-align: right;
}

.pa-prob-val-zero {
    color: var(--pa-zero);
    font-weight: 400;
}

.pa-footnote {
    font-size: 0.76rem;
    color: var(--pa-muted);
    line-height: 1.5;
    margin: 0.7rem 0 0 0;
}

/* Standby resting dial and quiet scope */
.pa-standby-rules {
    font-family: var(--pa-mono);
    font-variant-numeric: tabular-nums;
    font-size: 0.75rem;
    color: var(--pa-faint);
    line-height: 1.55;
    margin: 0.75rem 0 0 0;
}

.pa-standby-scope-label {
    border-top: 1px solid var(--pa-border-quiet);
    margin: 0.5rem 0 0 0;
    padding-top: 0.9rem;
    font-size: 0.78rem;
    font-weight: 500;
    color: var(--pa-muted);
    line-height: 1.4;
}

.st-key-pa_standby_card [data-testid="stMarkdownContainer"] ul {
    padding-left: 1.15rem;
    margin: 0.1rem 0 0 0;
}

.st-key-pa_standby_card [data-testid="stMarkdownContainer"] li {
    font-size: 0.78rem !important;
    color: var(--pa-muted) !important;
    line-height: 1.55 !important;
    margin-bottom: 0.25rem !important;
}

/* Commentary prose and metadata */
.st-key-pa_commentary_card [data-testid="stMarkdownContainer"] p {
    font-size: 0.89rem;
    color: var(--pa-ink-prose);
    line-height: 1.65;
    max-width: 66ch;
    margin: 0 0 0.5rem 0;
}

.st-key-pa_commentary_card [data-testid="stMarkdownContainer"] p:last-child {
    margin-bottom: 0;
}

.pa-commentary-meta {
    font-family: var(--pa-mono);
    font-variant-numeric: tabular-nums;
    font-size: 0.74rem;
    color: var(--pa-faint);
    line-height: 1.5;
    margin: 0.25rem 0 0 0;
}

/* Headers key-value table */
.pa-kv-table {
    display: flex;
    flex-direction: column;
}

.pa-kv-row {
    display: grid;
    grid-template-columns: 11.5rem 1fr;
    gap: 0.5rem 1.2rem;
    padding: 0.55rem 0;
    border-bottom: 1px solid var(--pa-border-soft);
    align-items: baseline;
}

.pa-kv-row:last-child {
    border-bottom: none;
}

@media (max-width: 640px) {
    .pa-kv-row,
    .pa-prob-row {
        grid-template-columns: 1fr;
        gap: 0.35rem;
    }
    .pa-prob-val {
        text-align: left;
    }
}

.pa-kv-key {
    font-family: var(--pa-mono);
    font-size: 0.76rem;
    color: var(--pa-label);
}

.pa-kv-val {
    font-family: var(--pa-mono);
    font-size: 0.8rem;
    color: var(--pa-ink);
    word-break: break-word;
    overflow-wrap: anywhere;
    line-height: 1.55;
}

.pa-kv-note {
    display: block;
    font-family: var(--pa-sans);
    font-size: 0.77rem;
    color: var(--pa-muted);
    margin-top: 0.25rem;
}

.pa-kv-pill-warn {
    display: inline-block;
    font-family: var(--pa-sans);
    font-size: 0.76rem;
    font-weight: 500;
    color: var(--pa-pill-warn-ink);
    background-color: rgba(229, 83, 75, 0.12);
    border: 1px solid rgba(229, 83, 75, 0.32);
    border-radius: 5px;
    padding: 0.15rem 0.52rem;
    margin-top: 0.35rem;
    line-height: 1.4;
}

.pa-note-item {
    display: block;
    font-family: var(--pa-sans);
    font-size: 0.81rem;
    color: var(--pa-ink-soft);
    line-height: 1.5;
}

.pa-muted-note {
    font-size: 0.83rem;
    color: var(--pa-muted);
    margin: 0 0 0.6rem 0;
    line-height: 1.5;
}

.pa-muted-inline {
    color: var(--pa-faint);
    font-style: italic;
}

/* Message preview */
.pa-msg-subject {
    display: grid;
    grid-template-columns: 5.5rem 1fr;
    gap: 0.75rem;
    padding: 0 0 0.75rem 0;
    align-items: baseline;
}

.pa-message-pre {
    background-color: var(--pa-recessed);
    border: 1px solid var(--pa-border-subtle);
    border-radius: 7px;
    padding: 0.95rem 1.05rem;
    font-family: var(--pa-sans);
    font-size: 0.85rem;
    line-height: 1.65;
    color: var(--pa-ink-message);
    white-space: pre-wrap;
    word-break: break-word;
    max-height: 360px;
    overflow: auto;
    margin: 0;
}

/* Markdown lists inside evidence scope and commentary */
[data-testid="stMarkdownContainer"] ul {
    padding-left: 1.2rem;
    margin: 0.15rem 0 0 0;
}

[data-testid="stMarkdownContainer"] li {
    color: var(--pa-ink-soft);
    font-size: 0.85rem;
    line-height: 1.6;
    margin-bottom: 0.3rem;
}

/* Static offline link inspector inside Message tab */
.pa-link-check {
    margin-top: 0.9rem;
    padding-top: 0.8rem;
    border-top: 1px solid var(--pa-border-subtle);
    display: flex;
    flex-direction: column;
    gap: 0.5rem;
}

.pa-link-header {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 0.5rem;
}

.pa-link-title {
    font-size: 0.78rem;
    font-weight: 500;
    color: var(--pa-label);
}

.pa-link-count {
    font-family: var(--pa-mono);
    font-variant-numeric: tabular-nums;
    font-size: 0.74rem;
    color: var(--pa-faint);
}

[data-testid="stMarkdownContainer"] ul.pa-link-list,
ul.pa-link-list {
    display: flex;
    flex-direction: column;
    gap: 0.4rem;
    margin: 0 !important;
    padding: 0 !important;
    list-style: none !important;
}

[data-testid="stMarkdownContainer"] li.pa-link-item,
li.pa-link-item {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 0.35rem 0.65rem;
    padding: 0.45rem 0.65rem;
    margin: 0 !important;
    border-radius: 6px;
    background-color: var(--pa-recessed);
    border: 1px solid var(--pa-border-subtle);
}

.pa-link-url {
    font-family: var(--pa-mono);
    font-size: 0.76rem;
    color: var(--pa-ink-soft);
    background: transparent !important;
    padding: 0 !important;
    word-break: break-all;
    overflow-wrap: anywhere;
    line-height: 1.45;
}

.pa-link-flags {
    display: inline-flex;
    flex-wrap: wrap;
    gap: 0.35rem;
    flex-shrink: 0;
}

.pa-link-badge {
    display: inline-block;
    font-family: var(--pa-sans);
    font-size: 0.73rem;
    font-weight: 500;
    color: var(--pa-pill-warn-ink);
    background-color: var(--pa-tint-coral-bg);
    border: 1px solid var(--pa-tint-coral-border);
    border-radius: 4px;
    padding: 0.08rem 0.4rem;
    line-height: 1.4;
}

.pa-link-caption {
    margin: 0;
    font-size: 0.74rem;
    color: var(--pa-muted);
    line-height: 1.45;
}

.pa-link-caption-mono {
    font-family: var(--pa-mono);
    font-variant-numeric: tabular-nums;
    color: var(--pa-faint);
}

@media (prefers-reduced-motion: reduce) {
    *,
    *::before,
    *::after {
        animation-duration: 0.01ms !important;
        animation-iteration-count: 1 !important;
        transition-duration: 0.01ms !important;
        scroll-behavior: auto !important;
    }
}
"""


def _escape(value: object) -> str:
    return html.escape(str(value), quote=True)


def _render_topbar_html(classifier) -> str:
    proto_pill = (
        ""
        if classifier.trained
        else '<span class="pa-proto-pill">(prototype)</span>'
    )
    model_tag = "TC-1" if classifier.trained else "Prototype"
    sep = '<span class="pa-sep">·</span>'
    readout = sep.join(
        [
            _escape(model_tag),
            f"T {classifier.temperature:.2f}",
            (
                f"Thresholds {classifier.legitimate_threshold:.2f} / "
                f"{classifier.phishing_threshold:.2f} / "
                f"{classifier.subclass_margin_threshold:.2f}"
            ),
            "Local",
        ]
    )
    return (
        '<header class="pa-topbar">'
        '<div class="pa-brand">'
        f"{_SIGNET_MARK_SVG}"
        '<span class="pa-brand-name">Signet</span>'
        f"{proto_pill}"
        "</div>"
        f'<div class="pa-instrument-readout">{readout}</div>'
        "</header>"
    )


def _get_workbench_config_module(config_module_path: Path) -> object | None:
    """Load and cache workbench_config without mutating sys.path on reruns."""
    global _WORKBENCH_CONFIG_MODULE, _WORKBENCH_CONFIG_PATH
    with _WORKBENCH_CONFIG_LOCK:
        if (
            _WORKBENCH_CONFIG_MODULE is not None
            and _WORKBENCH_CONFIG_PATH == config_module_path
        ):
            return _WORKBENCH_CONFIG_MODULE
        spec = importlib.util.spec_from_file_location(
            "_signet_workbench_config",
            config_module_path,
        )
        if spec is None or spec.loader is None:
            return None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _WORKBENCH_CONFIG_MODULE = module
        _WORKBENCH_CONFIG_PATH = config_module_path
        return module


def _load_companion_status() -> dict[str, object]:
    """Read-only lookup of persistent Signet bridge state without exposing tokens."""
    default_status: dict[str, object] = {
        "configured": False,
        "port": _DEFAULT_BRIDGE_PORT,
        "pinned_extension_id": None,
    }
    config_module_path = (
        Path(__file__).resolve().parent.parent / "extension" / "workbench_config.py"
    )
    if not config_module_path.is_file():
        return default_status

    try:
        module = _get_workbench_config_module(config_module_path)
        if module is None:
            return default_status
        loader = getattr(module, "load_existing_config", None)
        if not callable(loader):
            return default_status
        cfg = loader()
    except (ImportError, OSError, ValueError, RuntimeError):
        return default_status
    except Exception:
        return default_status

    if not isinstance(cfg, dict):
        return default_status

    raw_port = cfg.get("port", _DEFAULT_BRIDGE_PORT)
    port = (
        raw_port
        if isinstance(raw_port, int)
        and not isinstance(raw_port, bool)
        and 1024 <= raw_port <= 65535
        else _DEFAULT_BRIDGE_PORT
    )
    raw_ext_id = cfg.get("allowed_extension_id")
    pinned_ext_id = (
        raw_ext_id.strip()
        if isinstance(raw_ext_id, str) and raw_ext_id.strip()
        else None
    )
    return {
        "configured": True,
        "port": port,
        "pinned_extension_id": pinned_ext_id,
    }


def _render_companion_html(status: dict[str, object]) -> str:
    configured = bool(status.get("configured", False))
    port = status.get("port", _DEFAULT_BRIDGE_PORT)
    pinned_raw = status.get("pinned_extension_id")
    if isinstance(pinned_raw, str) and pinned_raw:
        if len(pinned_raw) >= 12:
            pin_text = f"Pinned ({pinned_raw[:8]}…{pinned_raw[-4:]})"
        else:
            pin_text = f"Pinned ({pinned_raw})"
    else:
        pin_text = "Unpinned"

    rows = [
        ("Bridge", f"127.0.0.1:{port}"),
        ("Config", "Initialised" if configured else "Not initialised yet"),
        ("Extension ID", pin_text),
    ]
    items = "".join(
        '<div class="pa-spec-row">'
        f'<span class="pa-spec-key">{_escape(key)}</span>'
        f'<span class="pa-spec-val">{_escape(val)}</span>'
        "</div>"
        for key, val in rows
    )
    note = "Pair via Signet Desktop with the extension pairing code."
    return (
        f'<div class="pa-companion-rows">{items}</div>'
        f'<p class="pa-companion-note">{_escape(note)}</p>'
    )


def _render_standby_dial_html(classifier) -> str:
    rows = "".join(
        '<div class="pa-prob-row">'
        f'<div class="pa-prob-label">{_escape(DISPLAY[label])}</div>'
        '<div class="pa-bar-track"></div>'
        '<div class="pa-prob-val pa-prob-val-zero">\u2013</div>'
        "</div>"
        for label in LABELS
    )
    sep = '<span class="pa-sep">·</span>'
    rules = sep.join(
        [
            f"Legitimate &ge; {classifier.legitimate_threshold:.2f}",
            f"Phishing &ge; {classifier.phishing_threshold:.2f}",
            f"Otherwise {_escape(UNCERTAIN_OUTCOME)}",
        ]
    )
    return (
        f'<div class="pa-prob-table">{rows}</div>'
        f'<div class="pa-standby-rules">{rules}</div>'
    )


def _verdict_tone(verdict: str) -> str:
    if verdict == UNCERTAIN_OUTCOME:
        return "uncertain"
    if verdict == LEGITIMATE_LABEL:
        return "legitimate"
    return "phishing"


def _render_telemetry_html(classification: Classification) -> str:
    c = classification
    tone = _verdict_tone(c.verdict)
    icon_html = (
        f'<span class="pa-status-icon is-{tone}">'
        f"{_VERDICT_ICON_SVG[tone]}"
        "</span>"
    )
    sep = '<span class="pa-sep">·</span>'
    raw_parts: list[str] = []
    if c.verdict != UNCERTAIN_OUTCOME:
        raw_parts.append(
            f'Confidence <span class="pa-telemetry-val">{c.confidence:.2f}</span>'
        )
    raw_parts.extend(
        [
            f'Overall phishing <span class="pa-telemetry-val">{c.overall_phishing_probability:.2f}</span>',
            f'Subclass margin <span class="pa-telemetry-val">{c.phishing_subclass_margin:.2f}</span>',
            f'<span class="pa-telemetry-val">{c.latency_ms:.0f} ms</span>',
        ]
    )
    parts = [f'<span class="pa-telemetry-item">{part}</span>' for part in raw_parts]
    return f'<div class="pa-telemetry">{icon_html}{sep.join(parts)}</div>'


def _render_probability_table_html(classification: Classification) -> str:
    rows = []
    for label in LABELS:
        prob = float(classification.probabilities.get(label, 0.0))
        width = 0.0 if prob < 0.005 else max(0.0, min(prob, 1.0)) * 100.0
        bar_cls = _PROB_BAR_CLASSES[label]
        active = " pa-prob-row-active" if classification.verdict == label else ""
        val_cls = "pa-prob-val pa-prob-val-zero" if prob < 0.005 else "pa-prob-val"
        fill_html = (
            f'<div class="pa-bar-fill {bar_cls}" style="width: {width:.1f}%;"></div>'
            if width > 0.0
            else ""
        )
        rows.append(
            f'<div class="pa-prob-row{active}">'
            f'<div class="pa-prob-label">{_escape(DISPLAY[label])}</div>'
            f'<div class="pa-bar-track">{fill_html}</div>'
            f'<div class="{val_cls}">{prob:.2f}</div>'
            "</div>"
        )
    footnote = (
        "AI-text resemblance reflects training-group similarity, "
        "never proof of authorship."
    )
    return (
        '<div class="pa-prob-section">'
        f'<div class="pa-prob-table">{"".join(rows)}</div>'
        f'<p class="pa-footnote">{_escape(footnote)}</p>'
        "</div>"
    )


def _render_commentary_meta_html(commentary: Commentary) -> str:
    sep = '<span class="pa-sep">·</span>'
    parts = [
        _escape(commentary.model),
        f"{commentary.latency_s:.1f} s",
    ]
    if commentary.tokens_per_s:
        parts.append(f"{commentary.tokens_per_s} tok/s")
    parts.append("advisory only")
    return f'<div class="pa-commentary-meta">{sep.join(parts)}</div>'


def _is_raw_ipv4_host(host: str) -> bool:
    match = _IPV4_HOST_RE.match(host)
    if not match:
        return False
    return all(0 <= int(part) <= 255 for part in match.groups())


def _parse_and_defang_url(raw_url: str) -> dict[str, object] | None:
    trimmed = raw_url.rstrip(".,;:!?)]}>'\"")
    if not trimmed:
        return None
    scheme_match = _SCHEME_RE.match(trimmed)
    defanged_scheme = ""
    rest = trimmed
    scheme_key = "www"
    if scheme_match:
        scheme = scheme_match.group(1).lower()
        scheme_key = scheme
        defanged_scheme = "hxxps://" if scheme == "https" else "hxxp://"
        rest = scheme_match.group(2)

    split_match = re.search(r"[/?#]", rest)
    if split_match is None:
        authority = rest
        suffix = ""
    else:
        authority = rest[: split_match.start()]
        suffix = rest[split_match.start() :]

    if not authority:
        return None

    at_idx = authority.rfind("@")
    user_info = authority[: at_idx + 1] if at_idx >= 0 else ""
    host_port = authority[at_idx + 1 :] if at_idx >= 0 else authority
    port_match = _HOST_PORT_RE.match(host_port)
    host = (port_match.group(1) if port_match else host_port).lower()
    port_part = port_match.group(2) if (port_match and port_match.group(2)) else ""
    if not host or "." not in host:
        return None

    defanged_host = host.replace(".", "[.]")
    defanged = f"{defanged_scheme}{user_info}{defanged_host}{port_part}{suffix}"
    flags: list[str] = []
    if _PUNYCODE_RE.search(host):
        flags.append("Punycode host")
    if _is_raw_ipv4_host(host):
        flags.append("Raw IPv4 host")

    return {
        "key": f"{scheme_key}:{user_info}{host}{port_part}{suffix}",
        "defanged": defanged,
        "flags": flags,
    }


def _extract_static_links(
    body_text: str,
    max_links: int | None = _MAX_STATIC_LINKS,
) -> list[dict[str, object]]:
    """Statically extract and defang unique URLs from message text without fetching."""
    text = str(body_text or "")
    if not text:
        return []
    seen: set[str] = set()
    results: list[dict[str, object]] = []
    for match in _URL_EXTRACT_RE.finditer(text):
        parsed = _parse_and_defang_url(match.group(0))
        if parsed is None:
            continue
        key = str(parsed["key"])
        if key in seen:
            continue
        seen.add(key)
        results.append(parsed)
        if max_links is not None and len(results) >= max_links:
            break
    return results


def _render_static_links_html(body_text: str) -> str:
    links = _extract_static_links(body_text, max_links=None)
    if not links:
        return ""
    visible = links[:_MAX_STATIC_LINKS]
    count_label = "1 link" if len(links) == 1 else f"{len(links)} links"
    items_html: list[str] = []
    for item in visible:
        defanged = _escape(item["defanged"])
        flags = item["flags"]
        flags_html = ""
        if isinstance(flags, list) and flags:
            badges = "".join(
                f'<span class="pa-link-badge">{_escape(flag)}</span>'
                for flag in flags
            )
            flags_html = f'<div class="pa-link-flags">{badges}</div>'
        items_html.append(
            '<li class="pa-link-item">'
            f'<code class="pa-link-url">{defanged}</code>'
            f"{flags_html}"
            "</li>"
        )
    omitted_html = ""
    if len(links) > _MAX_STATIC_LINKS:
        omitted_html = (
            '<p class="pa-link-caption pa-link-caption-mono">'
            f"+{len(links) - _MAX_STATIC_LINKS} additional unique links omitted."
            "</p>"
        )
    return (
        '<div class="pa-link-check">'
        '<div class="pa-link-header">'
        '<div class="pa-link-title">Extracted links (defanged)</div>'
        f'<span class="pa-link-count">{_escape(count_label)}</span>'
        "</div>"
        f'<ul class="pa-link-list">{"".join(items_html)}</ul>'
        f"{omitted_html}"
        '<p class="pa-link-caption">'
        "Extracted statically from supplied text. Links are never fetched or resolved."
        "</p>"
        "</div>"
    )


def _format_upload_source_label(filename: str | None) -> str:
    raw = str(filename or "").replace("\\", "/")
    cleaned = raw.rsplit("/", 1)[-1].replace("\r", " ").replace("\n", " ").strip()
    if not cleaned:
        return "Uploaded .eml file"
    if len(cleaned) > 80:
        return cleaned[:79] + "…"
    return cleaned


def _render_source_badge_html(source_label: str) -> str:
    return (
        '<div class="pa-source-row">'
        '<span class="pa-source-key">Source</span>'
        f'<span class="pa-source-badge">{_escape(source_label)}</span>'
        "</div>"
    )


def _build_forensic_summary_text(
    result: AnalysisResult,
    commentary: Commentary | None = None,
    source_label: str | None = None,
) -> str:
    """Build a redaction-safe plain-text summary (email body omitted)."""
    c = result.classification
    ev = result.evidence
    resolved_source = source_label or (
        _PASTED_SOURCE_LABEL if ev.source == "pasted" else "Uploaded .eml file"
    )
    confidence_line = (
        "Abstained (manual review)"
        if c.verdict == UNCERTAIN_OUTCOME
        else f"{c.confidence:.2f}"
    )
    model_tag = "TC-1" if c.trained else "Prototype"
    lines = [
        "Signet local phishing analysis summary (email body omitted)",
        f"Source: {resolved_source}",
        f"Verdict: {c.display_verdict()}",
        f"Confidence: {confidence_line}",
    ]
    if c.decision_reason == UNSUPPORTED_NON_ENGLISH_SCRIPT_REASON:
        lines.append(
            "Abstention reason: predominantly non-Latin script detected "
            "(English-only classifier)"
        )
    lines.append("Class probabilities:")
    for label in LABELS:
        prob = float(c.probabilities.get(label, 0.0))
        lines.append(f"  - {DISPLAY[label]}: {prob:.2f}")
    lines.extend(
        [
            f"Overall phishing: {c.overall_phishing_probability:.2f}",
            f"Subclass margin: {c.phishing_subclass_margin:.2f}",
            (
                f"Policy: {model_tag} · T {c.temperature:.2f} · "
                f"{c.legitimate_threshold:.2f}/{c.phishing_threshold:.2f}/"
                f"{c.subclass_margin_threshold:.2f}"
            ),
        ]
    )
    if ev.source == "eml":
        header_flags: list[str] = []
        if ev.reply_to_differs:
            header_flags.append("Reply-To differs from sender address")
        header_summary = (
            ", ".join(header_flags)
            if header_flags
            else "No sender or reply mismatch flagged"
        )
        lines.append(f"Header checks (.eml): {header_summary}")
    if commentary is not None and commentary.ok and commentary.text:
        lines.append("Advisory commentary:")
        lines.append(commentary.text.strip())
    lines.append(
        "Caveat: AI-text resemblance reflects training-group similarity, "
        "never proof of authorship."
    )
    return "\n".join(lines)


def _render_headers_html(evidence: EmailEvidence) -> str:
    rows: list[tuple[str, str]] = []
    if evidence.from_display or evidence.from_addr:
        if evidence.from_display and evidence.from_addr:
            from_text = f"{evidence.from_display} <{evidence.from_addr}>"
        else:
            from_text = evidence.from_addr or evidence.from_display
        rows.append(("From", _escape(from_text)))
    if evidence.reply_to:
        reply_html = _escape(evidence.reply_to)
        if evidence.reply_to_differs:
            reply_html += (
                '<br><span class="pa-kv-pill-warn">'
                "Reply address differs from sender address."
                "</span>"
            )
        rows.append(("Reply-To", reply_html))
    if evidence.authentication_results:
        auth_html = (
            _escape(evidence.authentication_results)
            + '<span class="pa-kv-note">'
            + "Supplied by the message. Verification was not performed."
            + "</span>"
        )
        rows.append(("Authentication-Results", auth_html))
    if evidence.received_count > 0:
        hop_unit = "hop" if evidence.received_count == 1 else "hops"
        rows.append(("Received", f"{evidence.received_count} {hop_unit}"))

    has_header_rows = bool(rows)
    if evidence.notes:
        notes_html = "".join(
            f'<span class="pa-note-item">{_escape(note)}</span>'
            for note in evidence.notes
        )
        rows.append(("Input notes", notes_html))

    parts: list[str] = []
    if not has_header_rows:
        if evidence.source == "eml":
            parts.append(
                '<p class="pa-muted-note">'
                "No sender or authentication headers found in this .eml file."
                "</p>"
            )
        else:
            parts.append(
                '<p class="pa-muted-note">'
                "No SMTP headers in pasted text."
                "</p>"
            )

    if rows:
        rendered_rows = "".join(
            '<div class="pa-kv-row">'
            f'<div class="pa-kv-key">{_escape(key)}</div>'
            f'<div class="pa-kv-val">{val_html}</div>'
            "</div>"
            for key, val_html in rows
        )
        parts.append(f'<div class="pa-kv-table">{rendered_rows}</div>')
    return "".join(parts)


def _render_message_html(evidence: EmailEvidence) -> str:
    if evidence.subject:
        subject_val = _escape(evidence.subject)
    else:
        subject_val = '<span class="pa-muted-inline">(No subject)</span>'
    if evidence.body_text:
        body_val = (
            _escape(evidence.body_text)
            .replace("\r\n", "\n")
            .replace("\r", "\n")
            .replace("\n", "<br>")
        )
    else:
        body_val = '<span class="pa-muted-inline">(Empty message body)</span>'
    links_html = _render_static_links_html(evidence.body_text)
    return (
        '<div class="pa-msg-subject">'
        '<div class="pa-kv-key">Subject</div>'
        f'<div class="pa-kv-val">{subject_val}</div>'
        "</div>"
        f'<div class="pa-message-pre">{body_val}</div>'
        f"{links_html}"
    )


def _compute_input_hash(kind: str, payload: bytes | str) -> str:
    digest = hashlib.sha256()
    digest.update(kind.encode("ascii"))
    digest.update(b":")
    if isinstance(payload, str):
        digest.update(payload.encode("utf-8"))
    else:
        digest.update(payload)
    return digest.hexdigest()


def _clear_result_state() -> None:
    st.session_state[_SESSION_RESULT_KEY] = None
    st.session_state[_SESSION_INPUT_HASH_KEY] = None
    st.session_state[_SESSION_INPUT_MODE_KEY] = None
    st.session_state[_SESSION_SOURCE_LABEL_KEY] = None
    st.session_state[_SESSION_COMMENTARY_KEY] = None
    st.session_state[_SESSION_FORCE_COMMENTARY_KEY] = False


def _load_example() -> None:
    st.session_state["pasted"] = EXAMPLE
    st.session_state[_SESSION_INPUT_TABS_KEY] = _TAB_PASTE_LABEL
    _clear_result_state()


def _clear_paste_input() -> None:
    st.session_state["pasted"] = ""
    st.session_state[_SESSION_INPUT_TABS_KEY] = _TAB_PASTE_LABEL
    _clear_result_state()


def _clear_upload_input() -> None:
    st.session_state[_SESSION_UPLOAD_NONCE_KEY] = (
        int(st.session_state.get(_SESSION_UPLOAD_NONCE_KEY, 0)) + 1
    )
    st.session_state[_SESSION_INPUT_TABS_KEY] = _TAB_UPLOAD_LABEL
    _clear_result_state()


def _on_input_tab_change() -> None:
    _clear_result_state()


def _on_pasted_change() -> None:
    st.session_state[_SESSION_INPUT_TABS_KEY] = _TAB_PASTE_LABEL
    _clear_result_state()


def _on_upload_change() -> None:
    st.session_state[_SESSION_INPUT_TABS_KEY] = _TAB_UPLOAD_LABEL
    _clear_result_state()


def _select_paste_tab() -> None:
    st.session_state[_SESSION_INPUT_TABS_KEY] = _TAB_PASTE_LABEL


def _select_upload_tab() -> None:
    st.session_state[_SESSION_INPUT_TABS_KEY] = _TAB_UPLOAD_LABEL


def _request_commentary() -> None:
    st.session_state[_SESSION_COMMENTARY_KEY] = None
    st.session_state[_SESSION_FORCE_COMMENTARY_KEY] = True


@st.cache_resource
def load_pipeline() -> Pipeline:
    return Pipeline()


def _render_verdict_callout(classification: Classification) -> None:
    c = classification
    if c.verdict == UNCERTAIN_OUTCOME:
        if c.decision_reason == UNSUPPORTED_NON_ENGLISH_SCRIPT_REASON:
            st.warning(
                f"**{c.display_verdict()}**  \n"
                "Predominantly non-Latin script was detected. "
                "The classifier is trained on English emails only, so this message "
                "was routed to manual review without forcing a label."
            )
        elif c.decision_reason == "phishing_subclass_margin_not_met":
            st.warning(
                f"**{c.display_verdict()}**  \n"
                f"Overall phishing probability {c.overall_phishing_probability:.2f} "
                "met its operating threshold, but the conditional subclass margin "
                f"{c.phishing_subclass_margin:.2f} was below "
                f"{c.subclass_margin_threshold:.2f}."
            )
        else:
            st.warning(
                f"**{c.display_verdict()}**  \n"
                f"Neither the legitimate threshold {c.legitimate_threshold:.2f} "
                f"nor the overall phishing threshold {c.phishing_threshold:.2f} "
                "was met."
            )
    elif c.verdict == LEGITIMATE_LABEL:
        st.success(f"**{c.display_verdict()}**")
    else:
        st.error(f"**{c.display_verdict()}**")


def main() -> None:
    st.set_page_config(
        page_title="Signet",
        layout="wide",
        initial_sidebar_state="collapsed",
    )
    st.markdown(f"<style>{_CSS}</style>", unsafe_allow_html=True)

    pipe = load_pipeline()
    st.markdown(_render_topbar_html(pipe.classifier), unsafe_allow_html=True)

    col_in, col_out = st.columns([0.44, 0.56], gap="large")

    analyse_pasted = False
    analyse_eml = False
    pasted = ""
    upload = None
    with_commentary = True
    upload_nonce = int(st.session_state.get(_SESSION_UPLOAD_NONCE_KEY, 0))

    with col_in:
        with st.container(key="pa_input_card"):
            tab_paste, tab_eml = st.tabs(
                [_TAB_PASTE_LABEL, _TAB_UPLOAD_LABEL],
                key=_SESSION_INPUT_TABS_KEY,
                on_change=_on_input_tab_change,
            )
            with tab_paste:
                pasted = st.text_area(
                    "Email text",
                    placeholder="Subject: …\n\nPaste email text",
                    height=290,
                    label_visibility="collapsed",
                    key="pasted",
                    on_change=_on_pasted_change,
                )
                col_ex, col_clr, col_go = st.columns([1.15, 0.75, 1.15])
                col_ex.button(
                    "Load example",
                    on_click=_load_example,
                    use_container_width=True,
                    key="pa_btn_load_example",
                )
                col_clr.button(
                    "Clear",
                    on_click=_clear_paste_input,
                    use_container_width=True,
                    key="pa_btn_clear_pasted",
                )
                analyse_pasted = col_go.button(
                    "Analyse",
                    type="primary",
                    disabled=not pasted.strip(),
                    on_click=_select_paste_tab,
                    use_container_width=True,
                    key="pa_btn_analyse_pasted",
                )
            with tab_eml:
                upload = st.file_uploader(
                    "Upload .eml file",
                    type=["eml"],
                    label_visibility="collapsed",
                    key=f"pa_eml_uploader_{upload_nonce}",
                    on_change=_on_upload_change,
                )
                col_clr_eml, col_go_eml = st.columns([0.85, 1.55])
                col_clr_eml.button(
                    "Clear",
                    on_click=_clear_upload_input,
                    use_container_width=True,
                    key="pa_btn_clear_eml",
                )
                analyse_eml = col_go_eml.button(
                    "Analyse .eml",
                    type="primary",
                    disabled=upload is None,
                    on_click=_select_upload_tab,
                    use_container_width=True,
                    key="pa_btn_analyse_eml",
                )

            with_commentary = st.checkbox(
                "Local Llama commentary",
                value=True,
                key="pa_chk_commentary",
            )

        with st.expander("Desktop bridge status", expanded=False):
            st.markdown(
                _render_companion_html(_load_companion_status()),
                unsafe_allow_html=True,
            )

    with col_out:
        if not pipe.classifier.trained:
            st.error(
                "Prototype build: classifier head is not fine-tuned. "
                "Verdicts are placeholders only. Do not act on them."
            )

        active_mode = "upload" if tab_eml.open else "paste"
        result = None
        source_label = _PASTED_SOURCE_LABEL
        validation_failed = False
        if analyse_pasted:
            try:
                with st.spinner("Analysing locally…"):
                    with _CLASSIFY_LOCK:
                        result = pipe.analyse_text(pasted, with_commentary=False)
                source_label = _PASTED_SOURCE_LABEL
                st.session_state[_SESSION_RESULT_KEY] = result
                st.session_state[_SESSION_INPUT_HASH_KEY] = _compute_input_hash("text", pasted)
                st.session_state[_SESSION_INPUT_MODE_KEY] = "paste"
                st.session_state[_SESSION_SOURCE_LABEL_KEY] = source_label
                st.session_state[_SESSION_COMMENTARY_KEY] = None
                st.session_state[_SESSION_FORCE_COMMENTARY_KEY] = False
            except InputValidationError as exc:
                _clear_result_state()
                validation_failed = True
                st.error(str(exc))
        elif analyse_eml and upload is not None:
            try:
                raw_eml = upload.getvalue()
                with st.spinner("Analysing locally…"):
                    with _CLASSIFY_LOCK:
                        result = pipe.analyse_eml(raw_eml, with_commentary=False)
                source_label = _format_upload_source_label(getattr(upload, "name", ""))
                st.session_state[_SESSION_RESULT_KEY] = result
                st.session_state[_SESSION_INPUT_HASH_KEY] = _compute_input_hash("eml", raw_eml)
                st.session_state[_SESSION_INPUT_MODE_KEY] = "upload"
                st.session_state[_SESSION_SOURCE_LABEL_KEY] = source_label
                st.session_state[_SESSION_COMMENTARY_KEY] = None
                st.session_state[_SESSION_FORCE_COMMENTARY_KEY] = False
            except InputValidationError as exc:
                _clear_result_state()
                validation_failed = True
                st.error(str(exc))
        elif not validation_failed:
            cached_result = st.session_state.get(_SESSION_RESULT_KEY)
            cached_hash = st.session_state.get(_SESSION_INPUT_HASH_KEY)
            cached_mode = st.session_state.get(_SESSION_INPUT_MODE_KEY)
            if (
                cached_result is not None
                and isinstance(cached_hash, str)
                and cached_mode == active_mode
            ):
                active_hash: str | None = None
                if active_mode == "paste" and pasted.strip():
                    active_hash = _compute_input_hash("text", pasted)
                elif active_mode == "upload" and upload is not None:
                    active_hash = _compute_input_hash("eml", upload.getvalue())
                if active_hash is not None and cached_hash == active_hash:
                    result = cached_result
                    saved_label = st.session_state.get(_SESSION_SOURCE_LABEL_KEY)
                    if isinstance(saved_label, str) and saved_label.strip():
                        source_label = saved_label
                    elif active_mode == "upload" and upload is not None:
                        source_label = _format_upload_source_label(getattr(upload, "name", ""))
                    else:
                        source_label = _PASTED_SOURCE_LABEL
                else:
                    _clear_result_state()
            elif cached_result is not None:
                _clear_result_state()

        if result is None:
            with st.container(key="pa_standby_card"):
                st.markdown(
                    _render_standby_dial_html(pipe.classifier),
                    unsafe_allow_html=True,
                )
                st.markdown(
                    '<div class="pa-standby-scope-label">Scope</div>',
                    unsafe_allow_html=True,
                )
                st.markdown(LIMITATIONS_MARKDOWN)
            return

        c = result.classification
        with st.container(key="pa_verdict_card"):
            st.subheader("Classifier result")
            st.markdown(_render_source_badge_html(source_label), unsafe_allow_html=True)
            _render_verdict_callout(c)
            st.markdown(_render_telemetry_html(c), unsafe_allow_html=True)
            st.markdown(_render_probability_table_html(c), unsafe_allow_html=True)
            summary_slot = st.container()

        commentary_slot = st.container()

        with st.container(key="pa_evidence_card"):
            tab_message, tab_headers, tab_scope = st.tabs(
                ["Message", "Headers", "Scope"]
            )
            with tab_message:
                st.markdown(
                    _render_message_html(result.evidence),
                    unsafe_allow_html=True,
                )
            with tab_headers:
                st.markdown(
                    _render_headers_html(result.evidence),
                    unsafe_allow_html=True,
                )
            with tab_scope:
                st.markdown(LIMITATIONS_MARKDOWN)

        cm: Commentary | None = None
        force_commentary = bool(
            st.session_state.get(_SESSION_FORCE_COMMENTARY_KEY, False)
        )
        with commentary_slot:
            if with_commentary or force_commentary:
                with st.container(key="pa_commentary_card"):
                    st.subheader("Commentary")
                    cached_cm = st.session_state.get(_SESSION_COMMENTARY_KEY)
                    if isinstance(cached_cm, Commentary):
                        cm = cached_cm
                    else:
                        with st.spinner("Generating local Llama commentary…"):
                            cm = pipe.explain(result)
                        st.session_state[_SESSION_COMMENTARY_KEY] = cm
                    if cm.ok:
                        st.markdown(cm.text)
                        st.markdown(
                            _render_commentary_meta_html(cm),
                            unsafe_allow_html=True,
                        )
                    elif cm.error:
                        st.warning(f"{cm.error}. Classification unchanged.")
                        st.button(
                            "Retry commentary",
                            key="pa_btn_retry_commentary",
                            on_click=_request_commentary,
                        )
                    else:
                        st.warning("Commentary declined. Classification unchanged.")
                        st.button(
                            "Retry commentary",
                            key="pa_btn_retry_commentary",
                            on_click=_request_commentary,
                        )
            else:
                with st.container(key="pa_commentary_off"):
                    col_msg, col_act = st.columns(
                        [1, 0.45],
                        vertical_alignment="center",
                    )
                    with col_msg:
                        st.info("Commentary disabled.")
                    with col_act:
                        st.button(
                            "Run commentary",
                            key="pa_btn_run_commentary",
                            on_click=_request_commentary,
                            use_container_width=True,
                        )

        with summary_slot:
            with st.expander("Copy summary", expanded=False):
                st.code(
                    _build_forensic_summary_text(result, cm, source_label=source_label),
                    language=None,
                )


if __name__ == "__main__":
    main()
