/* Signet native in-mailbox local triage bar for Gmail and Outlook Web (Manifest V3).
 *
 * Security invariants:
 * - Renders strictly inside a closed Shadow DOM attached directly above the
 *   active message body (data-fyp-inmail-root="1").
 * - Uses DOM createElement and textContent exclusively (zero HTML injection).
 * - Never accesses extension secrets or network primitives directly. Every
 *   local bridge operation is delegated to background.js via
 *   chrome.runtime.sendMessage.
 * - Default mode is strictly manual click. Auto-analysis runs only when
 *   explicitly enabled in extension Settings, requires a non-empty message
 *   body, and deduplicates per message only after Stage 1 succeeds.
 */
(() => {
  "use strict";

  const HOST_ATTR = "data-fyp-inmail-root";
  const DEBOUNCE_MS = 250;
  const THEME_SYNC_DEBOUNCE_MS = 120;
  const MAX_SUBJECT_CHARS = 500;
  const MAX_BODY_CHARS = 180000;
  const MAX_TRACKED_FINGERPRINTS = 64;
  const SVG_NS = "http://www.w3.org/2000/svg";
  const URL_EXTRACT_RE = /\b(?:https?:\/\/|www\.)[^\s<>"'`)\]]+/gi;
  const IPV4_HOST_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
  const MAX_DEFANGED_LINKS = 25;

  const LEGITIMATE_LABEL = "legitimate email";
  const LOWER_RESEMBLANCE_LABEL = "phishing with lower AI-text resemblance";
  const HIGHER_RESEMBLANCE_LABEL = "phishing with higher AI-text resemblance";
  const UNCERTAIN_OUTCOME = "uncertain/manual review";

  const LABELS = [
    LEGITIMATE_LABEL,
    LOWER_RESEMBLANCE_LABEL,
    HIGHER_RESEMBLANCE_LABEL
  ];

  const GMAIL_SUBJECT_SELECTORS = [
    "h2.hP",
    "[data-thread-perm-id] h2",
    "div.ha h2"
  ];

  const GMAIL_BODY_SELECTORS = [
    ".a3s.aiL",
    ".a3s",
    ".ii.gt"
  ];

  const OUTLOOK_SUBJECT_SELECTORS = [
    "[role='main'] [role='heading'][aria-level='2']",
    "[role='main'] [role='heading'][aria-level='1']",
    "[data-app-section='ConversationContainer'] [role='heading']",
    "[aria-label='Reading Pane'] [role='heading']",
    "[aria-label='Reading pane'] [role='heading']",
    "[data-app-section='ConversationContainer'] span[title]",
    ".allowTextSelection[role='heading']",
    ".ReadingPaneContent [role='heading']",
    ".ReadingPaneContent span[title]",
    "[role='main'] span[title]"
  ];

  const OUTLOOK_BODY_SELECTORS = [
    "[aria-label='Message body']",
    "[id^='UniqueMessageBody']",
    "[data-app-section='ConversationContainer'] [role='document']",
    "[aria-label='Reading Pane'] [role='document']",
    "[aria-label='Reading pane'] [role='document']",
    ".ReadingPaneContent [role='document']",
    "[role='main'] [role='document']",
    ".ReadingPaneContent"
  ];

  const CAVEATS_TEXT =
    "AI-text resemblance reflects training-group similarity, never proof of authorship. " +
    "Webmail DOM extraction excludes raw SMTP and Authentication-Results headers. " +
    "Upload the full .eml file in Signet Desktop or the Streamlit app for header inspection.";

  const SHADOW_CSS = `
:host {
  all: initial;
  display: block;
  width: 100%;
  flex: 0 0 auto;
  box-sizing: border-box;
  margin: 0 0 12px 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
  -webkit-font-smoothing: antialiased;
}

*,
*::before,
*::after {
  box-sizing: border-box;
}

[hidden] {
  display: none !important;
}

.pa-panel {
  color-scheme: dark;
  --pa-canvas: #171615;
  --pa-bar-bg: #131211;
  --pa-card: #1D1B1A;
  --pa-card-quiet: #1A1918;
  --pa-quiet: #1A1918;
  --pa-recessed: #121110;
  --pa-callout: #141312;
  --pa-hover: #252321;
  --pa-btn-sec: #23211F;
  --pa-btn-sec-hover: #2C2926;
  --pa-btn-disabled: #242220;

  --pa-border: #2A2826;
  --pa-border-soft: #22201E;
  --pa-border-subtle: #262421;
  --pa-border-recessed: #262421;
  --pa-border-strong: #3A3734;
  --pa-border-btn: #2F2D2A;
  --pa-shadow: none;

  --pa-ink: #F4F1EC;
  --pa-ink-soft: #D6D0C8;
  --pa-ink-prose: #E6E1D9;
  --pa-stone: #A8A29B;
  --pa-label: #9B958D;
  --pa-muted: #948E86;
  --pa-faint: #918B82;
  --pa-zero: #8B857D;
  --pa-sep: #4F4B46;

  --pa-orange: #F37021;
  --pa-orange-hover: #DC5F16;
  --pa-on-orange: #11100F;
  --pa-orange-text: #F37021;
  --pa-orange-text-hover: #DC5F16;
  --pa-focus-outline: #F37021;
  --pa-focus-ring: rgba(243, 112, 33, 0.36);

  --pa-legit: #4EA87E;
  --pa-higher: #6E9BB5;
  --pa-amber: #E5A93B;
  --pa-coral: #E5534B;

  --pa-tint-legit-bg: rgba(78, 168, 126, 0.06);
  --pa-tint-legit-border: rgba(78, 168, 126, 0.36);
  --pa-tint-coral-bg: rgba(229, 83, 75, 0.06);
  --pa-tint-coral-border: rgba(229, 83, 75, 0.36);
  --pa-tint-amber-bg: rgba(229, 169, 59, 0.06);
  --pa-tint-amber-border: rgba(229, 169, 59, 0.36);

  background-color: var(--pa-canvas);
  border: 1px solid var(--pa-border);
  border-radius: 8px;
  box-shadow: var(--pa-shadow);
  color: var(--pa-ink);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
  font-size: 13px;
  line-height: 1.5;
  overflow: hidden;
}

.pa-panel[data-theme="light"] {
  color-scheme: light;
  --pa-canvas: #FAF8F5;
  --pa-bar-bg: #EFECE6;
  --pa-card: #FFFFFF;
  --pa-card-quiet: #F4F1EB;
  --pa-quiet: #F4F1EB;
  --pa-recessed: #F4F1EC;
  --pa-callout: #FAF8F5;
  --pa-hover: #F5F2EC;
  --pa-btn-sec: #FFFFFF;
  --pa-btn-sec-hover: #F5F2EC;
  --pa-btn-disabled: #E9E5DE;

  --pa-border: #E5E0D7;
  --pa-border-soft: #EDE9E2;
  --pa-border-subtle: #EAE5DD;
  --pa-border-recessed: #E2DDD4;
  --pa-border-strong: #D5CFC5;
  --pa-border-btn: #DCD6CC;
  --pa-shadow: none;

  --pa-ink: #181614;
  --pa-ink-soft: #3B3733;
  --pa-ink-prose: #262320;
  --pa-stone: #5E5850;
  --pa-label: #666058;
  --pa-muted: #6B655D;
  --pa-faint: #6E6860;
  --pa-zero: #736D65;
  --pa-sep: #CBC5BC;

  --pa-orange: #E56216;
  --pa-orange-hover: #D45912;
  --pa-on-orange: #11100F;
  --pa-orange-text: #B84708;
  --pa-orange-text-hover: #9A3B06;
  --pa-focus-outline: #D45912;
  --pa-focus-ring: rgba(212, 89, 18, 0.32);

  --pa-legit: #1F7A54;
  --pa-higher: #2E6788;
  --pa-amber: #945804;
  --pa-coral: #C93A32;

  --pa-tint-legit-bg: rgba(31, 122, 84, 0.05);
  --pa-tint-legit-border: rgba(31, 122, 84, 0.34);
  --pa-tint-coral-bg: rgba(201, 58, 50, 0.05);
  --pa-tint-coral-border: rgba(201, 58, 50, 0.34);
  --pa-tint-amber-bg: rgba(148, 88, 4, 0.05);
  --pa-tint-amber-border: rgba(148, 88, 4, 0.32);
}

.pa-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  min-height: 42px;
  padding: 6px 12px;
  background-color: var(--pa-bar-bg);
}

.pa-bar-left {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.pa-brand-mark {
  width: 18px;
  height: 18px;
  display: block;
  flex-shrink: 0;
}

.pa-mark-frame,
.pa-mark-flap {
  stroke: var(--pa-ink);
}

.pa-mark-seal {
  fill: var(--pa-orange);
  stroke: var(--pa-bar-bg);
}

.pa-title {
  font-size: 13px;
  font-weight: 600;
  letter-spacing: -0.015em;
  color: var(--pa-ink);
  white-space: nowrap;
}

.pa-proto-tag {
  font-size: 11.5px;
  font-weight: 500;
  color: var(--pa-amber);
  white-space: nowrap;
}

.pa-bar-sep {
  color: var(--pa-sep);
  font-size: 12px;
}

.pa-client-tag {
  font-size: 11.5px;
  color: var(--pa-faint);
  white-space: nowrap;
}

.pa-bar-right {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}

.pa-check-label {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  color: var(--pa-ink-soft);
  cursor: pointer;
  user-select: none;
  white-space: nowrap;
}

.pa-check {
  width: 13px;
  height: 13px;
  margin: 0;
  accent-color: var(--pa-orange);
  cursor: pointer;
}

.pa-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: 6px;
  border: 1px solid var(--pa-border-btn);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
  font-size: 12px;
  line-height: 1.2;
  padding: 6px 12px;
  cursor: pointer;
  transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease;
  white-space: nowrap;
}

.pa-btn:focus-visible,
.pa-ghost-link:focus-visible,
.pa-btn-dismiss:focus-visible,
.pa-check:focus-visible,
.pa-links-summary:focus-visible {
  outline: 2px solid var(--pa-focus-outline);
  outline-offset: 2px;
}

.pa-btn:disabled {
  background-color: var(--pa-btn-disabled);
  border-color: var(--pa-border);
  color: var(--pa-zero);
  cursor: not-allowed;
}

.pa-btn-primary {
  background-color: var(--pa-orange);
  border-color: var(--pa-orange);
  color: var(--pa-on-orange);
  font-weight: 600;
}

.pa-btn-primary:hover:not(:disabled) {
  background-color: var(--pa-orange-hover);
  border-color: var(--pa-orange-hover);
  color: var(--pa-on-orange);
}

.pa-btn-secondary {
  background-color: var(--pa-btn-sec);
  border-color: var(--pa-border-btn);
  color: var(--pa-ink-soft);
  font-weight: 500;
}

.pa-btn-secondary:hover:not(:disabled) {
  background-color: var(--pa-btn-sec-hover);
  border-color: var(--pa-border-strong);
  color: var(--pa-ink);
}

.pa-ghost-link {
  padding: 2px 7px;
  border: 0;
  border-radius: 5px;
  background: transparent;
  color: var(--pa-stone);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
  transition: color 140ms ease, background-color 140ms ease;
  white-space: nowrap;
}

.pa-ghost-link:hover {
  color: var(--pa-ink);
  background-color: var(--pa-hover);
}

.pa-btn-dismiss {
  background: transparent;
  border: 1px solid transparent;
  color: var(--pa-faint);
  font-size: 16px;
  line-height: 1;
  padding: 3px 6px;
  border-radius: 5px;
  cursor: pointer;
}

.pa-btn-dismiss:hover {
  color: var(--pa-ink);
  border-color: var(--pa-border);
  background-color: var(--pa-hover);
}

.pa-body {
  border-top: 1px solid var(--pa-border);
  padding: 12px 14px 13px 14px;
  background-color: var(--pa-canvas);
}

.pa-result-stack {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.pa-card {
  background-color: var(--pa-card);
  border: 1px solid var(--pa-border);
  border-radius: 8px;
  box-shadow: var(--pa-shadow);
}

.pa-card-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 9px;
}

.pa-card-heading {
  font-size: 12.5px;
  font-weight: 500;
  color: var(--pa-label);
  margin: 0 0 9px 0;
  line-height: 1.35;
}

.pa-card-header .pa-card-heading {
  margin-bottom: 0;
}

.pa-verdict-panel {
  padding: 13px 15px 14px 15px;
}

.pa-banner {
  background-color: var(--pa-callout);
  border: 1px solid var(--pa-border);
  border-radius: 7px;
  padding: 9px 12px;
  color: var(--pa-ink-soft);
  font-size: 12.5px;
  line-height: 1.5;
}

.pa-banner-error {
  background-color: var(--pa-tint-coral-bg);
  border-color: var(--pa-tint-coral-border);
  color: var(--pa-ink);
}

.pa-banner-warning {
  background-color: var(--pa-tint-amber-bg);
  border-color: var(--pa-tint-amber-border);
  color: var(--pa-ink-soft);
}

/* Full semantic-tinted verdict card */
.pa-verdict-card {
  background-color: var(--pa-callout);
  border: 1px solid var(--pa-border);
  border-radius: 7px;
  padding: 11px 13px;
}

.pa-verdict-card.is-legitimate {
  background-color: var(--pa-tint-legit-bg);
  border-color: var(--pa-tint-legit-border);
}

.pa-verdict-card.is-phishing {
  background-color: var(--pa-tint-coral-bg);
  border-color: var(--pa-tint-coral-border);
}

.pa-verdict-card.is-uncertain {
  background-color: var(--pa-tint-amber-bg);
  border-color: var(--pa-tint-amber-border);
}

.pa-verdict-header-row {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 14px;
}

.pa-verdict-title-group {
  min-width: 0;
  flex: 1;
}

.pa-verdict-headline-row {
  display: flex;
  align-items: flex-start;
  gap: 7px;
}

.pa-status-icon {
  width: 16px;
  height: 16px;
  flex-shrink: 0;
  margin-top: 2px;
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

.pa-verdict-headline {
  font-size: 16px;
  font-weight: 600;
  color: var(--pa-ink);
  letter-spacing: -0.015em;
  line-height: 1.3;
}

.pa-verdict-subcopy {
  margin-top: 5px;
  font-size: 12.5px;
  color: var(--pa-stone);
  line-height: 1.5;
}

.pa-verdict-confidence {
  display: flex;
  flex-direction: column;
  align-items: flex-end;
  flex-shrink: 0;
}

.pa-verdict-confidence-label {
  font-size: 11.5px;
  font-weight: 500;
  color: var(--pa-label);
  line-height: 1.2;
  margin-bottom: 2px;
}

.pa-verdict-confidence-val {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-variant-numeric: tabular-nums;
  font-size: 18px;
  font-weight: 600;
  color: var(--pa-ink);
  letter-spacing: -0.02em;
  line-height: 1.15;
}

.pa-telemetry {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 2px 0;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-variant-numeric: tabular-nums;
  font-size: 11.5px;
  color: var(--pa-label);
  line-height: 1.55;
  margin-top: 8px;
}

.pa-telemetry-item {
  white-space: nowrap;
}

.pa-telemetry-val {
  color: var(--pa-ink);
}

.pa-sep {
  color: var(--pa-sep);
  margin: 0 7px;
}

.pa-prob-section {
  border-top: 1px solid var(--pa-border-subtle);
  margin-top: 11px;
  padding-top: 11px;
}

.pa-prob-table {
  display: flex;
  flex-direction: column;
}

.pa-prob-row {
  display: grid;
  grid-template-columns: minmax(220px, 1.45fr) 1fr 3.2rem;
  align-items: center;
  gap: 12px;
  padding: 6px 0;
  border-bottom: 1px solid var(--pa-border-soft);
}

.pa-prob-row:first-child {
  padding-top: 2px;
}

.pa-prob-row:last-child {
  border-bottom: 0;
  padding-bottom: 2px;
}

.pa-prob-label {
  font-size: 12.5px;
  color: var(--pa-stone);
  font-weight: 400;
  line-height: 1.35;
}

.pa-prob-row.is-active .pa-prob-label {
  color: var(--pa-ink);
  font-weight: 600;
}

.pa-bar-track {
  height: 6px;
  width: 100%;
  border-radius: 999px;
  background-color: var(--pa-recessed);
  border: 1px solid var(--pa-border-recessed);
  overflow: hidden;
}

.pa-bar-fill {
  height: 100%;
  border-radius: 999px;
  transition: width 180ms ease;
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
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-variant-numeric: tabular-nums;
  font-size: 12.5px;
  font-weight: 500;
  color: var(--pa-ink);
  text-align: right;
  white-space: nowrap;
}

.pa-prob-val.is-zero {
  color: var(--pa-zero);
  font-weight: 400;
}

@media (max-width: 540px) {
  .pa-prob-row {
    grid-template-columns: 1fr auto;
    gap: 5px 10px;
  }
  .pa-bar-track {
    grid-column: 1 / -1;
    order: 3;
  }
}

/* Collapsible static defanged links */
.pa-links-slot {
  border-top: 1px solid var(--pa-border-subtle);
  margin-top: 11px;
  padding-top: 9px;
}

.pa-links-disclosure {
  margin: 0;
}

.pa-links-summary {
  list-style: none;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  font-weight: 500;
  color: var(--pa-label);
  cursor: pointer;
  user-select: none;
  border-radius: 5px;
  padding: 2px 4px;
  margin-left: -4px;
  transition: color 140ms ease;
}

.pa-links-summary::-webkit-details-marker {
  display: none;
}

.pa-links-summary::before {
  content: "\\25B8";
  font-size: 10px;
  color: var(--pa-faint);
  display: inline-block;
  transition: transform 140ms ease;
}

.pa-links-disclosure[open] > .pa-links-summary::before {
  transform: rotate(90deg);
}

.pa-links-summary:hover {
  color: var(--pa-ink);
}

.pa-links-list {
  list-style: none;
  margin: 7px 0 0 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 5px;
}

.pa-links-item {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 6px;
  padding: 5px 8px;
  border-radius: 6px;
  background-color: var(--pa-recessed);
  border: 1px solid var(--pa-border-recessed);
}

.pa-links-url {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 11.5px;
  color: var(--pa-ink-soft);
  word-break: break-all;
  line-height: 1.4;
}

.pa-links-flags {
  display: inline-flex;
  flex-wrap: wrap;
  gap: 4px;
}

.pa-links-badge {
  display: inline-block;
  padding: 1px 6px;
  border-radius: 999px;
  font-size: 11.5px;
  font-weight: 500;
  color: var(--pa-amber);
  background-color: var(--pa-tint-amber-bg);
  border: 1px solid var(--pa-tint-amber-border);
  white-space: nowrap;
}

.pa-links-caption {
  margin: 6px 0 0 0;
  font-size: 11.5px;
  color: var(--pa-faint);
  line-height: 1.45;
}

/* Commentary card */
.pa-commentary-card {
  padding: 13px 15px;
}

.pa-commentary-card.is-skipped {
  background: transparent;
  border: none;
  box-shadow: none;
  padding: 2px 2px;
}

.pa-commentary-card.is-skipped .pa-card-heading {
  display: none;
}

.pa-commentary-box {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.pa-commentary-pending {
  display: flex;
  align-items: center;
  gap: 8px;
  color: var(--pa-stone);
  font-size: 12.5px;
}

.pa-pulse-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background-color: var(--pa-orange);
  flex-shrink: 0;
  animation: pa-pulse 1.2s ease-in-out infinite;
}

@keyframes pa-pulse {
  0%, 100% { opacity: 0.35; }
  50% { opacity: 1; }
}

.pa-commentary-skipped {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}

.pa-commentary-skipped-note {
  color: var(--pa-faint);
  font-size: 12px;
}

.pa-commentary-warning {
  padding: 9px 12px;
  border-radius: 7px;
  background-color: var(--pa-tint-amber-bg);
  border: 1px solid var(--pa-tint-amber-border);
  font-size: 12.5px;
  color: var(--pa-ink-soft);
  line-height: 1.5;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.pa-commentary-prose p {
  margin: 0 0 8px 0;
  color: var(--pa-ink-prose);
  font-size: 13px;
  line-height: 1.62;
  max-width: 68ch;
}

.pa-commentary-prose p:last-child {
  margin-bottom: 0;
}

.pa-commentary-prose ul {
  margin: 2px 0 8px 0;
  padding-left: 18px;
}

.pa-commentary-prose ul:last-child {
  margin-bottom: 0;
}

.pa-commentary-prose li {
  color: var(--pa-ink-prose);
  font-size: 13px;
  line-height: 1.6;
  margin-bottom: 4px;
  max-width: 68ch;
}

.pa-commentary-prose li:last-child {
  margin-bottom: 0;
}

.pa-commentary-meta {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-variant-numeric: tabular-nums;
  font-size: 11.5px;
  color: var(--pa-faint);
  line-height: 1.5;
}

.pa-caveats {
  margin: 11px 0 0 0;
  padding-top: 10px;
  border-top: 1px solid var(--pa-border-subtle);
  font-size: 11.5px;
  color: var(--pa-muted);
  line-height: 1.55;
}

@media (prefers-reduced-motion: reduce) {
  *,
  *::before,
  *::after {
    animation-duration: 0.01ms !important;
    animation-iteration-count: 1 !important;
    transition-duration: 0.01ms !important;
  }
}
`;

  let mountedHost = null;
  let mountedUi = null;
  let mountedFingerprint = null;
  let mountedAnchorEl = null;
  let activeRequestSeq = 0;
  let observerTimer = null;
  let themeObserver = null;
  let themeMediaQuery = null;
  let themeMediaListener = null;
  let themeSyncTimer = null;
  let inFlightAutoFingerprint = null;
  let lastKnownHref = window.location ? window.location.href : "";

  const autoAnalysedFingerprints = new Set();
  const dismissedFingerprints = new Set();

  function rememberLimited(setRef, key) {
    setRef.add(key);
    while (setRef.size > MAX_TRACKED_FINGERPRINTS) {
      const oldest = setRef.values().next().value;
      setRef.delete(oldest);
    }
  }

  function ensureSentenceEnd(text) {
    const clean = String(text || "").trim().replace(/\.+$/, "");
    return clean ? `${clean}.` : "";
  }

  function formatFixed(value, digits = 2) {
    const num = Number(value);
    return Number.isFinite(num) ? num.toFixed(digits) : "0.00";
  }

  function normaliseText(raw) {
    if (typeof raw !== "string") {
      return "";
    }
    return raw
      .replace(/\r\n/g, "\n")
      .replace(/\r/g, "\n")
      .replace(/\n{3,}/g, "\n\n")
      .trim();
  }

  function normaliseSubject(raw) {
    if (typeof raw !== "string") {
      return "";
    }
    return raw.replace(/[\r\n\u2028\u2029]+/g, " ").replace(/\s{2,}/g, " ").trim();
  }

  function isVisible(el) {
    if (!el || typeof el.getBoundingClientRect !== "function") {
      return false;
    }
    const style = window.getComputedStyle(el);
    if (!style || style.display === "none" || style.visibility === "hidden") {
      return false;
    }
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  }

  function parseRgbColour(rawColour) {
    if (typeof rawColour !== "string") {
      return null;
    }
    const text = rawColour.trim().toLowerCase();
    if (!text || text === "transparent") {
      return null;
    }
    const match = text.match(
      /^rgba?\(\s*([0-9.]+)\s*[,\s]\s*([0-9.]+)\s*[,\s]\s*([0-9.]+)(?:\s*[,/]\s*([0-9.]+%?))?\s*\)$/
    );
    if (!match) {
      return null;
    }
    const r = Number.parseFloat(match[1]);
    const g = Number.parseFloat(match[2]);
    const b = Number.parseFloat(match[3]);
    let a = 1;
    if (match[4] !== undefined) {
      a = match[4].endsWith("%")
        ? Number.parseFloat(match[4]) / 100
        : Number.parseFloat(match[4]);
    }
    if (!Number.isFinite(r) || !Number.isFinite(g) || !Number.isFinite(b) || !Number.isFinite(a)) {
      return null;
    }
    if (a <= 0.05) {
      return null;
    }
    return { r, g, b, a };
  }

  function srgbChannel(value255) {
    const c = Math.max(0, Math.min(255, value255)) / 255;
    return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
  }

  function detectHostTheme(anchorEl) {
    let cursor = anchorEl;
    const seen = new Set();
    while (cursor && cursor.nodeType === 1 && !seen.has(cursor)) {
      seen.add(cursor);
      const style = window.getComputedStyle(cursor);
      const parsed = style ? parseRgbColour(style.backgroundColor) : null;
      if (parsed) {
        const luminance =
          0.2126 * srgbChannel(parsed.r) +
          0.7152 * srgbChannel(parsed.g) +
          0.0722 * srgbChannel(parsed.b);
        return luminance > 0.45 ? "light" : "dark";
      }
      cursor = cursor.parentElement;
    }

    for (const fallbackEl of [document.body, document.documentElement]) {
      if (fallbackEl && !seen.has(fallbackEl)) {
        const style = window.getComputedStyle(fallbackEl);
        const parsed = style ? parseRgbColour(style.backgroundColor) : null;
        if (parsed) {
          const luminance =
            0.2126 * srgbChannel(parsed.r) +
            0.7152 * srgbChannel(parsed.g) +
            0.0722 * srgbChannel(parsed.b);
          return luminance > 0.45 ? "light" : "dark";
        }
      }
    }

    if (
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-color-scheme: light)").matches
    ) {
      return "light";
    }
    return "dark";
  }

  function firstVisibleElement(selectors) {
    for (const selector of selectors) {
      const nodes = document.querySelectorAll(selector);
      for (const node of nodes) {
        if (isVisible(node)) {
          return node;
        }
      }
    }
    return null;
  }

  function lastVisibleElementWithText(selectors) {
    for (const selector of selectors) {
      const nodes = document.querySelectorAll(selector);
      let candidate = null;
      for (const node of nodes) {
        if (!isVisible(node)) {
          continue;
        }
        if (candidate && candidate.contains(node)) {
          continue;
        }
        const text = normaliseText(node.innerText || "");
        if (text) {
          candidate = node;
        }
      }
      if (candidate) {
        return candidate;
      }
    }
    return null;
  }

  function firstVisibleText(selectors) {
    for (const selector of selectors) {
      const nodes = document.querySelectorAll(selector);
      for (const node of nodes) {
        if (!isVisible(node)) {
          continue;
        }
        const text = normaliseText(node.innerText || node.textContent || "");
        if (text) {
          return text;
        }
      }
    }
    return "";
  }

  function hashString(input) {
    let h1 = 0x811c9dc5;
    let h2 = 0x9e3779b9;
    for (let i = 0; i < input.length; i += 1) {
      const code = input.charCodeAt(i);
      h1 ^= code;
      h1 = Math.imul(h1, 0x01000193);
      h2 ^= code;
      h2 = Math.imul(h2, 0x85ebca6b);
    }
    return `${(h1 >>> 0).toString(16).padStart(8, "0")}${(h2 >>> 0).toString(16).padStart(8, "0")}`;
  }

  function resolveAnchorElement(el) {
    let anchor = el;
    if (anchor && anchor.parentElement) {
      const parentStyle = window.getComputedStyle(anchor.parentElement);
      if (
        parentStyle &&
        (parentStyle.display === "flex" || parentStyle.display === "inline-flex") &&
        typeof parentStyle.flexDirection === "string" &&
        parentStyle.flexDirection.startsWith("row") &&
        anchor.parentElement.parentNode &&
        anchor.parentElement !== document.body
      ) {
        anchor = anchor.parentElement;
      }
    }
    return anchor;
  }

  const EMAIL_IN_TEXT_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}/;

  function parseSenderText(rawText) {
    const clean = normaliseSubject(rawText || "");
    if (!clean) {
      return { senderDisplay: "", senderEmail: "" };
    }
    const emailMatch = clean.match(EMAIL_IN_TEXT_RE);
    if (!emailMatch) {
      return { senderDisplay: clean.slice(0, 200), senderEmail: "" };
    }
    const email = emailMatch[0].trim().slice(0, 254);
    let display = clean
      .replace(emailMatch[0], "")
      .replace(/[<>()\[\]]+/g, " ")
      .replace(/^\s*(?:from\s*:|sender\s*:)\s*/i, "")
      .replace(/\s{2,}/g, " ")
      .trim();
    if (display.toLowerCase() === email.toLowerCase()) {
      display = "";
    }
    return {
      senderDisplay: display.slice(0, 200),
      senderEmail: email
    };
  }

  function extractGmailSender(bodyEl) {
    const scope =
      (bodyEl && typeof bodyEl.closest === "function"
        ? bodyEl.closest(".gs, .adn, .h7, [data-message-id]")
        : null) || document;
    const nodes = scope.querySelectorAll(".gD[email], span[email].gD, .gD");
    let chosen = null;
    for (const node of nodes) {
      if (isVisible(node)) {
        chosen = node;
      }
    }
    if (!chosen) {
      return { senderDisplay: "", senderEmail: "" };
    }
    const attrEmail = normaliseSubject(chosen.getAttribute("email") || "");
    const attrName = normaliseSubject(chosen.getAttribute("name") || "");
    if (attrEmail) {
      const display = attrName || normaliseSubject(chosen.textContent || "");
      return {
        senderDisplay:
          display.toLowerCase() === attrEmail.toLowerCase() ? "" : display.slice(0, 200),
        senderEmail: attrEmail.slice(0, 254)
      };
    }
    return parseSenderText(chosen.textContent || chosen.getAttribute("title") || "");
  }

  const OUTLOOK_PANE_BOUNDARY_SELECTOR =
    "[data-app-section='ConversationContainer'], [aria-label='Reading Pane'], [aria-label='Reading pane'], .ReadingPaneContent, [role='main']";

  const OUTLOOK_STRUCTURAL_ITEM_SELECTOR =
    "[data-app-section='ItemPart'], [data-item-id], [data-message-id], .wide-content-host, [role='listitem'], [data-convid]";

  const OUTLOOK_MESSAGE_CONTAINER_SELECTOR =
    "[data-app-section='ItemPart'], [data-item-id], [data-message-id], .wide-content-host, [role='listitem'], [data-convid], [aria-label*='Message']";

  const OUTLOOK_ITEM_WRAPPER_SELECTOR = OUTLOOK_MESSAGE_CONTAINER_SELECTOR;

  const OUTLOOK_NON_ITEM_ARIA_RE =
    /\bmessage\s+(?:body|header|headers|actions|toolbar|list|contents?|pane)\b/i;

  const OUTLOOK_COLLAPSED_MARKER_RE = /collapsed/i;

  const OUTLOOK_BODY_MARKER_SELECTOR =
    "[aria-label='Message body'], [id^='UniqueMessageBody'], [role='document']";

  const OUTLOOK_SPECIFIC_SENDER_SELECTORS = [
    "[data-testid='SenderPersona']",
    "[aria-label^='From:']",
    "[aria-label*='From:']",
    "[class*='From'] span[title*='@']",
    "[class*='from'] span[title*='@']",
    ".OZZZK",
    ".sender"
  ];

  const OUTLOOK_FALLBACK_SENDER_SELECTORS = [
    "span[title*='@']",
    "button[aria-label*='@']"
  ];

  const DOM_POS_FOLLOWING =
    typeof Node !== "undefined" && typeof Node.DOCUMENT_POSITION_FOLLOWING === "number"
      ? Node.DOCUMENT_POSITION_FOLLOWING
      : 4;

  function precedesInDocument(a, b) {
    if (!a || !b || a === b || typeof a.compareDocumentPosition !== "function") {
      return false;
    }
    return (a.compareDocumentPosition(b) & DOM_POS_FOLLOWING) !== 0;
  }

  function isOutlookItemWrapper(el) {
    if (!el || typeof el.matches !== "function") {
      return false;
    }
    if (el.matches(OUTLOOK_STRUCTURAL_ITEM_SELECTOR)) {
      return true;
    }
    if (!el.matches("[aria-label*='Message']")) {
      return false;
    }
    const label = normaliseSubject(el.getAttribute("aria-label") || "");
    return !OUTLOOK_NON_ITEM_ARIA_RE.test(label);
  }

  function isCollapsedOutlookNode(el) {
    if (!el || typeof el.getAttribute !== "function") {
      return false;
    }
    if (el.getAttribute("aria-expanded") === "false") {
      return true;
    }
    const cls = el.getAttribute("class") || "";
    const testId = el.getAttribute("data-testid") || "";
    const aria = el.getAttribute("aria-label") || "";
    return (
      OUTLOOK_COLLAPSED_MARKER_RE.test(cls) ||
      OUTLOOK_COLLAPSED_MARKER_RE.test(testId) ||
      OUTLOOK_COLLAPSED_MARKER_RE.test(aria)
    );
  }

  function findClosestOutlookContainer(startEl, paneBoundary) {
    let cur = startEl;
    while (cur && cur !== paneBoundary && cur !== document.body && cur !== document.documentElement) {
      if (isOutlookItemWrapper(cur)) {
        return cur;
      }
      cur = cur.parentElement;
    }
    return null;
  }

  function findDirectChildUnder(node, ancestor) {
    if (!node || !ancestor || node === ancestor) {
      return null;
    }
    let cur = node;
    while (cur && cur.parentElement && cur.parentElement !== ancestor) {
      cur = cur.parentElement;
    }
    return cur && cur.parentElement === ancestor ? cur : null;
  }

  function isOtherOutlookBody(candidate, bodyEl) {
    if (!candidate || candidate === bodyEl) {
      return false;
    }
    if (bodyEl && (bodyEl.contains(candidate) || candidate.contains(bodyEl))) {
      return false;
    }
    return true;
  }

  function listOtherOutlookBodies(scope, bodyEl) {
    if (!scope || typeof scope.querySelectorAll !== "function") {
      return [];
    }
    const found = [];
    const nodes = scope.querySelectorAll(OUTLOOK_BODY_MARKER_SELECTOR);
    for (const candidate of nodes) {
      if (!isOtherOutlookBody(candidate, bodyEl)) {
        continue;
      }
      const isExplicitBody =
        typeof candidate.matches === "function" &&
        candidate.matches("[aria-label='Message body'], [id^='UniqueMessageBody']");
      if (isExplicitBody || isVisible(candidate)) {
        found.push(candidate);
      }
    }
    return found;
  }

  function parseOutlookSenderNode(node) {
    const raw =
      node.innerText ||
      node.textContent ||
      node.getAttribute("aria-label") ||
      node.getAttribute("title") ||
      "";
    if (!EMAIL_IN_TEXT_RE.test(raw)) {
      const titleVal = node.getAttribute("title") || "";
      const ariaVal = node.getAttribute("aria-label") || "";
      const attrVal = EMAIL_IN_TEXT_RE.test(titleVal)
        ? titleVal
        : EMAIL_IN_TEXT_RE.test(ariaVal)
          ? ariaVal
          : "";
      if (attrVal) {
        const combined =
          raw && raw !== attrVal && !attrVal.includes(raw) ? `${raw} <${attrVal}>` : attrVal;
        const parsed = parseSenderText(combined);
        if (parsed.senderEmail) {
          return parsed;
        }
      }
      return null;
    }
    const parsed = parseSenderText(raw);
    return parsed.senderEmail ? parsed : null;
  }

  function isInsideSiblingOutlookItem(senderNode, bodyEl, boundary) {
    if (!senderNode || !bodyEl) {
      return false;
    }
    if (isCollapsedOutlookNode(senderNode)) {
      return true;
    }
    let cur = senderNode.parentElement;
    while (cur && cur !== boundary && cur !== document.body && cur !== document.documentElement) {
      if (cur.contains(bodyEl)) {
        return false;
      }
      if (isOutlookItemWrapper(cur) || isCollapsedOutlookNode(cur)) {
        return true;
      }
      cur = cur.parentElement;
    }
    return false;
  }

  function findOutlookSenderInContainer(scope, bodyEl, options) {
    const opts = options || {};
    const prevOtherBody = opts.prevOtherBody || null;
    const boundary = opts.boundary || null;
    const preferLastForSpecific = Boolean(opts.preferLastForSpecific);
    const requirePreceding = Boolean(opts.requirePreceding);
    const allowFallbackSelectors = opts.allowFallbackSelectors !== false;
    const rejectAmbiguousMultiple = Boolean(opts.rejectAmbiguousMultiple);

    const searchSelectors = (selectors, pickLast) => {
      if (rejectAmbiguousMultiple) {
        let uniqueMatch = null;
        let uniqueEmailKey = "";
        for (const selector of selectors) {
          const nodes = scope.querySelectorAll(selector);
          for (const node of nodes) {
            if (!isVisible(node) || (bodyEl && bodyEl.contains(node))) {
              continue;
            }
            if (boundary && isInsideSiblingOutlookItem(node, bodyEl, boundary)) {
              continue;
            }
            if (prevOtherBody && !precedesInDocument(prevOtherBody, node)) {
              continue;
            }
            const isBeforeBody = !bodyEl || precedesInDocument(node, bodyEl);
            if (requirePreceding && !isBeforeBody) {
              continue;
            }
            const parsed = parseOutlookSenderNode(node);
            if (!parsed) {
              continue;
            }
            const emailKey = parsed.senderEmail.toLowerCase();
            if (!uniqueEmailKey) {
              uniqueEmailKey = emailKey;
              uniqueMatch = parsed;
            } else if (uniqueEmailKey !== emailKey) {
              return null;
            }
          }
        }
        return uniqueMatch;
      }

      for (const selector of selectors) {
        const nodes = scope.querySelectorAll(selector);
        let fallbackMatch = null;
        let lastPrecedingMatch = null;
        for (const node of nodes) {
          if (!isVisible(node) || (bodyEl && bodyEl.contains(node))) {
            continue;
          }
          if (boundary && isInsideSiblingOutlookItem(node, bodyEl, boundary)) {
            continue;
          }
          if (prevOtherBody && !precedesInDocument(prevOtherBody, node)) {
            continue;
          }
          const isBeforeBody = !bodyEl || precedesInDocument(node, bodyEl);
          if (requirePreceding && !isBeforeBody) {
            continue;
          }
          const parsed = parseOutlookSenderNode(node);
          if (!parsed) {
            continue;
          }
          if (isBeforeBody) {
            if (!pickLast) {
              return parsed;
            }
            lastPrecedingMatch = parsed;
          } else if (!fallbackMatch) {
            fallbackMatch = parsed;
          }
        }
        if (lastPrecedingMatch) {
          return lastPrecedingMatch;
        }
        if (fallbackMatch) {
          return fallbackMatch;
        }
      }
      return null;
    };

    const specific = searchSelectors(OUTLOOK_SPECIFIC_SENDER_SELECTORS, preferLastForSpecific);
    if (specific) {
      return specific;
    }
    if (!allowFallbackSelectors) {
      return null;
    }
    return searchSelectors(OUTLOOK_FALLBACK_SENDER_SELECTORS, false);
  }

  function extractOutlookSender(bodyEl) {
    const empty = { senderDisplay: "", senderEmail: "" };
    if (!bodyEl) {
      return empty;
    }
    const parentEl = bodyEl.parentElement || null;
    const boundaryStart =
      parentEl && typeof parentEl.closest === "function" ? parentEl : bodyEl;
    const paneBoundary =
      (typeof boundaryStart.closest === "function"
        ? boundaryStart.closest(OUTLOOK_PANE_BOUNDARY_SELECTOR)
        : null) || document.querySelector("[role='main']");

    // 1. Check nearest enclosing Outlook message container first.
    const closestMsg = findClosestOutlookContainer(parentEl, paneBoundary);
    if (
      closestMsg &&
      closestMsg !== paneBoundary &&
      closestMsg !== document.body &&
      closestMsg !== document.documentElement &&
      (!paneBoundary || paneBoundary.contains(closestMsg)) &&
      listOtherOutlookBodies(closestMsg, bodyEl).length === 0
    ) {
      const directFound = findOutlookSenderInContainer(closestMsg, bodyEl, {
        boundary: closestMsg,
        preferLastForSpecific: true,
        requirePreceding: false,
        allowFallbackSelectors: true,
        rejectAmbiguousMultiple: false
      });
      if (directFound) {
        return directFound;
      }
    }

    // 2. Walk up ancestor-by-ancestor from bodyEl to find its enclosing single-message wrapper.
    let boundedEmpty = false;
    let cur = parentEl;
    while (cur && cur !== paneBoundary && cur !== document.body && cur !== document.documentElement) {
      if (listOtherOutlookBodies(cur, bodyEl).length > 0) {
        break;
      }
      const found = findOutlookSenderInContainer(cur, bodyEl, {
        boundary: cur,
        preferLastForSpecific: true,
        requirePreceding: false,
        allowFallbackSelectors: true,
        rejectAmbiguousMultiple: false
      });
      if (found) {
        return found;
      }
      if (isOutlookItemWrapper(cur)) {
        boundedEmpty = true;
        break;
      }
      cur = cur.parentElement;
    }

    if (boundedEmpty || !paneBoundary) {
      return empty;
    }

    // 3. Flat reading-pane fallback: never reach across sibling message blocks,
    //    never bind bare fallback email spans at pane level, and refuse ambiguous
    //    multi-persona flat panes when bodyEl has no enclosing sender.
    const bodyBranch = findDirectChildUnder(bodyEl, paneBoundary);
    if (bodyBranch && bodyBranch !== bodyEl) {
      return empty;
    }

    const otherBodies = listOtherOutlookBodies(paneBoundary, bodyEl);
    let prevOtherBody = null;
    for (const other of otherBodies) {
      if (precedesInDocument(other, bodyEl)) {
        prevOtherBody = other;
      }
    }
    const fallbackFound = findOutlookSenderInContainer(paneBoundary, bodyEl, {
      prevOtherBody,
      boundary: paneBoundary,
      preferLastForSpecific: true,
      requirePreceding: true,
      allowFallbackSelectors: false,
      rejectAmbiguousMultiple: true
    });
    return fallbackFound || empty;
  }

  function detectActiveMessage() {
    const host = (window.location && window.location.hostname ? window.location.hostname : "").toLowerCase();
    const isGmailHost = host === "mail.google.com";
    const isOutlookHost =
      host === "outlook.live.com" ||
      host === "outlook.office.com" ||
      host === "outlook.office365.com" ||
      host === "outlook.cloud.microsoft";

    if (isGmailHost || (!isOutlookHost && document.querySelector("h2.hP, .a3s.aiL, .a3s, .ii.gt"))) {
      const bodyEl =
        lastVisibleElementWithText(GMAIL_BODY_SELECTORS) ||
        firstVisibleElement([".a3s.aiL", ".a3s"]);
      if (bodyEl && bodyEl.parentNode) {
        const subject = normaliseSubject(
          firstVisibleText(GMAIL_SUBJECT_SELECTORS)
        ).slice(0, MAX_SUBJECT_CHARS).trim();
        const bodyText = normaliseText(bodyEl.innerText || "").slice(0, MAX_BODY_CHARS).trim();
        if (bodyText) {
          const gmailBodyWrap = bodyEl.closest(".ii.gt");
          const anchorEl = resolveAnchorElement(
            gmailBodyWrap && gmailBodyWrap.parentNode ? gmailBodyWrap : bodyEl
          );
          const sender = extractGmailSender(bodyEl);
          return {
            clientKey: "gmail",
            clientLabel: "Gmail",
            subject,
            bodyText,
            senderDisplay: sender.senderDisplay,
            senderEmail: sender.senderEmail,
            anchorEl,
            fingerprint: `gmail:${subject.length}:${bodyText.length}:${hashString(`${subject}\n${bodyText}`)}`
          };
        }
      }
    }

    if (
      isOutlookHost ||
      document.querySelector("[aria-label='Message body'], [id^='UniqueMessageBody'], .ReadingPaneContent")
    ) {
      const bodyEl =
        lastVisibleElementWithText(OUTLOOK_BODY_SELECTORS) ||
        firstVisibleElement([
          "[aria-label='Message body']",
          "[id^='UniqueMessageBody']",
          "[role='main'] [role='document']",
          ".ReadingPaneContent"
        ]);
      if (bodyEl && bodyEl.parentNode) {
        const subject = normaliseSubject(
          firstVisibleText(OUTLOOK_SUBJECT_SELECTORS)
        ).slice(0, MAX_SUBJECT_CHARS).trim();
        const bodyText = normaliseText(bodyEl.innerText || "").slice(0, MAX_BODY_CHARS).trim();
        if (bodyText) {
          const sender = extractOutlookSender(bodyEl);
          return {
            clientKey: "outlook_web",
            clientLabel: "Outlook Web",
            subject,
            bodyText,
            senderDisplay: sender.senderDisplay,
            senderEmail: sender.senderEmail,
            anchorEl: resolveAnchorElement(bodyEl),
            fingerprint: `outlook_web:${subject.length}:${bodyText.length}:${hashString(`${subject}\n${bodyText}`)}`
          };
        }
      }
    }

    return null;
  }

  function sendRuntimeMessage(payload) {
    return new Promise((resolve) => {
      if (typeof chrome === "undefined" || !chrome.runtime || typeof chrome.runtime.sendMessage !== "function") {
        resolve({
          ok: false,
          error: "Extension messaging runtime is unavailable."
        });
        return;
      }
      try {
        chrome.runtime.sendMessage(payload, (response) => {
          if (chrome.runtime.lastError) {
            resolve({
              ok: false,
              error: "Extension background worker is unavailable. Reload the tab or check chrome://extensions."
            });
            return;
          }
          if (!response || typeof response !== "object") {
            resolve({
              ok: false,
              error: "No response received from the local extension worker."
            });
            return;
          }
          resolve(response);
        });
      } catch (_err) {
        resolve({
          ok: false,
          error: "Unable to communicate with the extension background worker."
        });
      }
    });
  }

  function syncMountedTheme() {
    if (!mountedUi || !mountedUi.panel || !mountedAnchorEl) {
      return;
    }
    const nextTheme = detectHostTheme(mountedAnchorEl);
    if (mountedUi.panel.getAttribute("data-theme") !== nextTheme) {
      mountedUi.panel.setAttribute("data-theme", nextTheme);
    }
  }

  function scheduleThemeSync() {
    if (themeSyncTimer !== null) {
      window.clearTimeout(themeSyncTimer);
    }
    themeSyncTimer = window.setTimeout(() => {
      themeSyncTimer = null;
      syncMountedTheme();
    }, THEME_SYNC_DEBOUNCE_MS);
  }

  function stopThemeSync() {
    if (themeSyncTimer !== null) {
      window.clearTimeout(themeSyncTimer);
      themeSyncTimer = null;
    }
    if (themeObserver) {
      themeObserver.disconnect();
      themeObserver = null;
    }
    if (themeMediaQuery && themeMediaListener) {
      if (typeof themeMediaQuery.removeEventListener === "function") {
        themeMediaQuery.removeEventListener("change", themeMediaListener);
      } else if (typeof themeMediaQuery.removeListener === "function") {
        themeMediaQuery.removeListener(themeMediaListener);
      }
    }
    themeMediaQuery = null;
    themeMediaListener = null;
  }

  function startThemeSync() {
    stopThemeSync();
    if (typeof MutationObserver === "function") {
      themeObserver = new MutationObserver(() => {
        scheduleThemeSync();
      });
      const opts = {
        attributes: true,
        attributeFilter: ["class", "style", "data-theme", "data-color-mode", "data-ogsc"]
      };
      if (document.documentElement) {
        themeObserver.observe(document.documentElement, opts);
      }
      if (document.body) {
        themeObserver.observe(document.body, opts);
      }
    }
    if (typeof window.matchMedia === "function") {
      themeMediaQuery = window.matchMedia("(prefers-color-scheme: light)");
      themeMediaListener = () => {
        scheduleThemeSync();
      };
      if (typeof themeMediaQuery.addEventListener === "function") {
        themeMediaQuery.addEventListener("change", themeMediaListener);
      } else if (typeof themeMediaQuery.addListener === "function") {
        themeMediaQuery.addListener(themeMediaListener);
      }
    }
  }

  function removeMountedBar() {
    stopThemeSync();
    activeRequestSeq += 1;
    inFlightAutoFingerprint = null;
    if (mountedUi && mountedUi.copyResetTimer !== null) {
      window.clearTimeout(mountedUi.copyResetTimer);
      mountedUi.copyResetTimer = null;
    }
    if (mountedHost && mountedHost.parentNode) {
      mountedHost.parentNode.removeChild(mountedHost);
    }
    const strayHosts = document.querySelectorAll(`[${HOST_ATTR}='1']`);
    for (const node of strayHosts) {
      if (node.parentNode) {
        node.parentNode.removeChild(node);
      }
    }
    mountedHost = null;
    mountedUi = null;
    mountedFingerprint = null;
    mountedAnchorEl = null;
  }

  function createBrandMarkSvg() {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("class", "pa-brand-mark");
    svg.setAttribute("width", "18");
    svg.setAttribute("height", "18");
    svg.setAttribute("viewBox", "0 0 18 18");
    svg.setAttribute("fill", "none");
    svg.setAttribute("aria-hidden", "true");

    const frame = document.createElementNS(SVG_NS, "rect");
    frame.setAttribute("class", "pa-mark-frame");
    frame.setAttribute("x", "1.5");
    frame.setAttribute("y", "3.5");
    frame.setAttribute("width", "15");
    frame.setAttribute("height", "11");
    frame.setAttribute("rx", "1.5");
    frame.setAttribute("stroke-width", "1.3");

    const flap = document.createElementNS(SVG_NS, "path");
    flap.setAttribute("class", "pa-mark-flap");
    flap.setAttribute("d", "M2 4.5L9 9.5L16 4.5");
    flap.setAttribute("stroke-width", "1.3");
    flap.setAttribute("stroke-linecap", "round");
    flap.setAttribute("stroke-linejoin", "round");

    const seal = document.createElementNS(SVG_NS, "polygon");
    seal.setAttribute("class", "pa-mark-seal");
    seal.setAttribute("points", "9,6.7 11.8,9.5 9,12.3 6.2,9.5");
    seal.setAttribute("stroke-width", "0.85");

    svg.appendChild(frame);
    svg.appendChild(flap);
    svg.appendChild(seal);
    return svg;
  }

  function createStatusSvg(kind) {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 16 16");
    svg.setAttribute("width", "16");
    svg.setAttribute("height", "16");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.4");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("class", `pa-status-icon is-${kind}`);

    const addPath = (d) => {
      const p = document.createElementNS(SVG_NS, "path");
      p.setAttribute("d", d);
      svg.appendChild(p);
    };

    if (kind === "legitimate") {
      addPath("M8 1.75L13 3.75V7.75C13 10.9 10.9 13.4 8 14.25C5.1 13.4 3 10.9 3 7.75V3.75L8 1.75Z");
      addPath("M5.75 8.15L7.3 9.7L10.4 6.5");
    } else if (kind === "phishing") {
      addPath("M8 1.75L13 3.75V7.75C13 10.9 10.9 13.4 8 14.25C5.1 13.4 3 10.9 3 7.75V3.75L8 1.75Z");
      addPath("M8 5.25V8.5");
      const dot = document.createElementNS(SVG_NS, "circle");
      dot.setAttribute("cx", "8");
      dot.setAttribute("cy", "10.85");
      dot.setAttribute("r", "0.65");
      dot.setAttribute("fill", "currentColor");
      dot.setAttribute("stroke", "none");
      svg.appendChild(dot);
    } else {
      addPath("M7.15 2.75L1.95 12.1C1.6 12.75 2.06 13.5 2.8 13.5H13.2C13.94 13.5 14.4 12.75 14.05 12.1L8.85 2.75C8.48 2.08 7.52 2.08 7.15 2.75Z");
      addPath("M8 6.25V9.25");
      const dot = document.createElementNS(SVG_NS, "circle");
      dot.setAttribute("cx", "8");
      dot.setAttribute("cy", "11.35");
      dot.setAttribute("r", "0.65");
      dot.setAttribute("fill", "currentColor");
      dot.setAttribute("stroke", "none");
      svg.appendChild(dot);
    }
    return svg;
  }

  function isRawIpv4Host(host) {
    const match = String(host || "").match(IPV4_HOST_RE);
    if (!match) {
      return false;
    }
    for (let i = 1; i <= 4; i += 1) {
      const octet = Number(match[i]);
      if (!Number.isInteger(octet) || octet < 0 || octet > 255) {
        return false;
      }
    }
    return true;
  }

  function parseAndDefangUrl(rawUrl) {
    const trimmed = String(rawUrl || "").replace(/[.,;:!?)\]}>'"]+$/g, "");
    if (!trimmed) {
      return null;
    }
    const schemeMatch = trimmed.match(/^(https?):\/\/(.*)$/i);
    let defangedScheme = "";
    let rest = trimmed;
    if (schemeMatch) {
      defangedScheme = schemeMatch[1].toLowerCase() === "https" ? "hxxps://" : "hxxp://";
      rest = schemeMatch[2];
    }
    const splitIdx = rest.search(/[/?#]/);
    const authority = splitIdx === -1 ? rest : rest.slice(0, splitIdx);
    const suffix = splitIdx === -1 ? "" : rest.slice(splitIdx);
    if (!authority) {
      return null;
    }
    const atIdx = authority.lastIndexOf("@");
    const userInfo = atIdx >= 0 ? authority.slice(0, atIdx + 1) : "";
    const hostPort = atIdx >= 0 ? authority.slice(atIdx + 1) : authority;
    const portMatch = hostPort.match(/^([^:]+)(:\d+)?$/);
    const host = (portMatch ? portMatch[1] : hostPort).toLowerCase();
    const portPart = portMatch && portMatch[2] ? portMatch[2] : "";
    if (!host || !host.includes(".")) {
      return null;
    }
    const defangedHost = host.replace(/\./g, "[.]");
    const defanged = `${defangedScheme}${userInfo}${defangedHost}${portPart}${suffix}`;
    const flags = [];
    if (/(?:^|\.)xn--/i.test(host)) {
      flags.push("Punycode host");
    }
    if (isRawIpv4Host(host)) {
      flags.push("Raw IPv4 host");
    }
    return {
      key: `${schemeMatch ? schemeMatch[1].toLowerCase() : "www"}:${host}${portPart}${suffix}`,
      defanged,
      flags
    };
  }

  function extractStaticLinks(rawText) {
    const text = String(rawText || "");
    if (!text) {
      return [];
    }
    const seen = new Set();
    const results = [];
    URL_EXTRACT_RE.lastIndex = 0;
    let match;
    while ((match = URL_EXTRACT_RE.exec(text)) !== null) {
      const parsed = parseAndDefangUrl(match[0]);
      if (!parsed || seen.has(parsed.key)) {
        continue;
      }
      seen.add(parsed.key);
      results.push(parsed);
    }
    return results;
  }

  function buildDefangedLinksDisclosure(rawText) {
    const links = extractStaticLinks(rawText);
    if (links.length === 0) {
      return null;
    }
    const visibleLinks = links.slice(0, MAX_DEFANGED_LINKS);
    const details = document.createElement("details");
    details.className = "pa-links-disclosure";

    const summary = document.createElement("summary");
    summary.className = "pa-links-summary";
    summary.textContent = `Extracted links (${links.length})`;
    details.appendChild(summary);

    const list = document.createElement("ul");
    list.className = "pa-links-list";
    for (const item of visibleLinks) {
      const li = document.createElement("li");
      li.className = "pa-links-item";

      const code = document.createElement("code");
      code.className = "pa-links-url";
      code.textContent = item.defanged;
      li.appendChild(code);

      if (item.flags.length > 0) {
        const flagsWrap = document.createElement("div");
        flagsWrap.className = "pa-links-flags";
        for (const flag of item.flags) {
          const badge = document.createElement("span");
          badge.className = "pa-links-badge";
          badge.textContent = flag;
          flagsWrap.appendChild(badge);
        }
        li.appendChild(flagsWrap);
      }
      list.appendChild(li);
    }
    details.appendChild(list);

    if (links.length > MAX_DEFANGED_LINKS) {
      const omitted = document.createElement("p");
      omitted.className = "pa-links-caption";
      omitted.textContent = `+${links.length - MAX_DEFANGED_LINKS} additional unique links omitted.`;
      details.appendChild(omitted);
    }

    const caption = document.createElement("p");
    caption.className = "pa-links-caption";
    caption.textContent = "Extracted statically from supplied text. Links are never fetched or resolved.";
    details.appendChild(caption);

    return details;
  }

  function renderDefangedLinks(ui, rawText) {
    if (!ui.linksSlot) {
      return;
    }
    const disclosure = buildDefangedLinksDisclosure(rawText);
    if (!disclosure) {
      ui.linksSlot.replaceChildren();
      ui.linksSlot.hidden = true;
      return;
    }
    ui.linksSlot.replaceChildren(disclosure);
    ui.linksSlot.hidden = false;
  }

  function buildForensicSummaryText(analysis) {
    const c = analysis.classification;
    const probs = c.probabilities || {};
    const lines = [
      "Signet Local Phishing Analysis Summary",
      `Verdict: ${c.verdict === UNCERTAIN_OUTCOME ? UNCERTAIN_OUTCOME : (c.display_verdict || c.verdict)}`
    ];
    if (c.verdict !== UNCERTAIN_OUTCOME) {
      lines.push(`Confidence: ${formatFixed(c.confidence)}`);
    } else if (c.decision_reason === "unsupported_non_english_script") {
      lines.push("Abstention reason: predominantly non-Latin script detected (English-only classifier)");
    }
    lines.push(
      `Overall phishing: ${formatFixed(c.overall_phishing_probability)} | ` +
      `Subclass margin: ${formatFixed(c.phishing_subclass_margin)} | ` +
      `Latency: ${Math.round(Number(c.latency_ms) || 0)} ms`
    );
    lines.push("Probabilities:");
    for (const label of LABELS) {
      lines.push(`- ${label}: ${formatFixed(probs[label])}`);
    }
    if (analysis.commentaryText) {
      lines.push(`Commentary (advisory only): ${analysis.commentaryText}`);
    }
    lines.push(
      "Note: AI-text resemblance reflects training-group similarity, never proof of authorship. " +
      "Webmail DOM extraction excludes raw SMTP and Authentication-Results headers."
    );
    return lines.join("\n");
  }

  async function handleCopySummary(ui) {
    if (!ui || !ui.currentAnalysis || !ui.currentAnalysis.classification || !ui.copySummaryBtn) {
      return;
    }
    const text = buildForensicSummaryText(ui.currentAnalysis);
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(text);
        ui.statusCallout.hidden = true;
        ui.copySummaryBtn.textContent = "Copied";
        if (ui.copyResetTimer !== null) {
          window.clearTimeout(ui.copyResetTimer);
        }
        ui.copyResetTimer = window.setTimeout(() => {
          ui.copySummaryBtn.textContent = "Copy summary";
          ui.copyResetTimer = null;
        }, 1800);
        return;
      }
      throw new Error("Clipboard unavailable");
    } catch (_err) {
      ui.statusCallout.className = "pa-banner pa-banner-warning";
      ui.statusCallout.textContent = "Unable to copy summary to clipboard.";
      ui.statusCallout.hidden = false;
    }
  }

  function appendTelemetryItem(container, label, valueText, isFirst) {
    if (!isFirst) {
      const sep = document.createElement("span");
      sep.className = "pa-sep";
      sep.textContent = "\u00b7";
      container.appendChild(sep);
    }
    const item = document.createElement("span");
    item.className = "pa-telemetry-item";
    if (label) {
      item.appendChild(document.createTextNode(`${label} `));
    }
    const val = document.createElement("span");
    val.className = "pa-telemetry-val";
    val.textContent = valueText;
    item.appendChild(val);
    container.appendChild(item);
  }

  function createShadowUi(messageInfo, hostTheme) {
    const host = document.createElement("div");
    host.setAttribute(HOST_ATTR, "1");
    const shadow = host.attachShadow({ mode: "closed" });

    const styleEl = document.createElement("style");
    styleEl.textContent = SHADOW_CSS;
    shadow.appendChild(styleEl);

    const panel = document.createElement("section");
    panel.className = "pa-panel";
    panel.setAttribute("data-theme", hostTheme);
    panel.setAttribute("aria-label", "Signet Local Phishing Analysis");

    // Top compact native bar
    const bar = document.createElement("div");
    bar.className = "pa-bar";

    const barLeft = document.createElement("div");
    barLeft.className = "pa-bar-left";

    const mark = createBrandMarkSvg();

    const title = document.createElement("span");
    title.className = "pa-title";
    title.textContent = "Signet";

    const protoTag = document.createElement("span");
    protoTag.className = "pa-proto-tag";
    protoTag.textContent = "(prototype)";
    protoTag.hidden = true;

    const barSep = document.createElement("span");
    barSep.className = "pa-bar-sep";
    barSep.textContent = "\u00b7";

    const clientTag = document.createElement("span");
    clientTag.className = "pa-client-tag";
    clientTag.textContent = messageInfo.clientLabel;

    barLeft.appendChild(mark);
    barLeft.appendChild(title);
    barLeft.appendChild(protoTag);
    barLeft.appendChild(barSep);
    barLeft.appendChild(clientTag);

    const barRight = document.createElement("div");
    barRight.className = "pa-bar-right";

    const llamaLabel = document.createElement("label");
    llamaLabel.className = "pa-check-label";
    const llamaCheckbox = document.createElement("input");
    llamaCheckbox.className = "pa-check";
    llamaCheckbox.type = "checkbox";
    llamaCheckbox.checked = true;
    const llamaText = document.createElement("span");
    llamaText.textContent = "Local Llama commentary";
    llamaLabel.appendChild(llamaCheckbox);
    llamaLabel.appendChild(llamaText);

    const analyseBtn = document.createElement("button");
    analyseBtn.className = "pa-btn pa-btn-primary";
    analyseBtn.type = "button";
    analyseBtn.textContent = "Analyse";

    const dismissBtn = document.createElement("button");
    dismissBtn.className = "pa-btn-dismiss";
    dismissBtn.type = "button";
    dismissBtn.setAttribute("aria-label", "Dismiss local analysis bar");
    dismissBtn.setAttribute("title", "Dismiss for this message");
    dismissBtn.textContent = "\u00d7";

    barRight.appendChild(llamaLabel);
    barRight.appendChild(analyseBtn);
    barRight.appendChild(dismissBtn);

    bar.appendChild(barLeft);
    bar.appendChild(barRight);
    panel.appendChild(bar);

    // Expandable inline result and status area (clean cards, zero horizontal rules)
    const body = document.createElement("div");
    body.className = "pa-body";
    body.hidden = true;

    const statusCallout = document.createElement("div");
    statusCallout.className = "pa-banner pa-banner-error";
    statusCallout.setAttribute("role", "alert");
    statusCallout.hidden = true;
    body.appendChild(statusCallout);

    const resultWrap = document.createElement("div");
    resultWrap.className = "pa-result-stack";
    resultWrap.hidden = true;

    const protoWarning = document.createElement("div");
    protoWarning.className = "pa-banner pa-banner-error";
    protoWarning.setAttribute("role", "alert");
    protoWarning.hidden = true;

    const verdictPanel = document.createElement("div");
    verdictPanel.className = "pa-card pa-verdict-panel";

    const verdictHeader = document.createElement("div");
    verdictHeader.className = "pa-card-header";

    const clfHeading = document.createElement("div");
    clfHeading.className = "pa-card-heading";
    clfHeading.textContent = "Classifier result";

    const copySummaryBtn = document.createElement("button");
    copySummaryBtn.className = "pa-ghost-link";
    copySummaryBtn.type = "button";
    copySummaryBtn.textContent = "Copy summary";
    copySummaryBtn.disabled = true;

    verdictHeader.appendChild(clfHeading);
    verdictHeader.appendChild(copySummaryBtn);

    const verdictCallout = document.createElement("div");
    verdictCallout.className = "pa-verdict-card";
    verdictCallout.setAttribute("role", "status");

    const telemetryStrip = document.createElement("div");
    telemetryStrip.className = "pa-telemetry";

    const probSection = document.createElement("div");
    probSection.className = "pa-prob-section";

    const probHeading = document.createElement("div");
    probHeading.className = "pa-card-heading";
    probHeading.textContent = "Probabilities";

    const probTable = document.createElement("div");
    probTable.className = "pa-prob-table";

    probSection.appendChild(probHeading);
    probSection.appendChild(probTable);

    const linksSlot = document.createElement("div");
    linksSlot.className = "pa-links-slot";
    linksSlot.hidden = true;

    verdictPanel.appendChild(verdictHeader);
    verdictPanel.appendChild(verdictCallout);
    verdictPanel.appendChild(telemetryStrip);
    verdictPanel.appendChild(probSection);
    verdictPanel.appendChild(linksSlot);

    const cmCard = document.createElement("div");
    cmCard.className = "pa-card pa-commentary-card";

    const cmHeading = document.createElement("div");
    cmHeading.className = "pa-card-heading";
    cmHeading.textContent = "Commentary";

    const cmBox = document.createElement("div");
    cmBox.className = "pa-commentary-box";

    cmCard.appendChild(cmHeading);
    cmCard.appendChild(cmBox);

    resultWrap.appendChild(protoWarning);
    resultWrap.appendChild(verdictPanel);
    resultWrap.appendChild(cmCard);
    body.appendChild(resultWrap);

    const caveats = document.createElement("p");
    caveats.className = "pa-caveats";
    caveats.textContent = CAVEATS_TEXT;
    body.appendChild(caveats);

    panel.appendChild(body);
    shadow.appendChild(panel);

    return {
      host,
      panel,
      protoTag,
      llamaCheckbox,
      analyseBtn,
      dismissBtn,
      body,
      statusCallout,
      resultWrap,
      protoWarning,
      copySummaryBtn,
      verdictCallout,
      telemetryStrip,
      probTable,
      linksSlot,
      cmCard,
      cmHeading,
      cmBox,
      currentAnalysis: null,
      copyResetTimer: null
    };
  }

  function clearTriageResultState(ui) {
    if (!ui) {
      return;
    }
    ui.currentAnalysis = null;
    if (ui.copyResetTimer !== null) {
      window.clearTimeout(ui.copyResetTimer);
      ui.copyResetTimer = null;
    }
    if (ui.copySummaryBtn) {
      ui.copySummaryBtn.disabled = true;
      ui.copySummaryBtn.textContent = "Copy summary";
    }
    if (ui.protoWarning) {
      ui.protoWarning.textContent = "";
      ui.protoWarning.hidden = true;
    }
    if (ui.verdictCallout) {
      ui.verdictCallout.replaceChildren();
      ui.verdictCallout.className = "pa-verdict-card";
    }
    if (ui.telemetryStrip) {
      ui.telemetryStrip.replaceChildren();
    }
    if (ui.probTable) {
      ui.probTable.replaceChildren();
    }
    if (ui.linksSlot) {
      ui.linksSlot.replaceChildren();
      ui.linksSlot.hidden = true;
    }
    setCommentarySkippedMode(ui, false);
    if (ui.cmBox) {
      ui.cmBox.replaceChildren();
    }
    if (ui.resultWrap) {
      ui.resultWrap.hidden = true;
    }
    if (ui.body) {
      ui.body.hidden = true;
    }
  }

  function showStatusNotice(ui, message, kind) {
    clearTriageResultState(ui);
    ui.currentAnalysis = null;
    ui.body.hidden = false;
    ui.resultWrap.hidden = true;
    ui.statusCallout.className =
      kind === "warning" ? "pa-banner pa-banner-warning" : "pa-banner pa-banner-error";
    ui.statusCallout.textContent = message;
    ui.statusCallout.hidden = false;
  }

  function renderVerdict(ui, c) {
    ui.verdictCallout.replaceChildren();
    ui.verdictCallout.className = "pa-verdict-card";

    const statusKind =
      c.verdict === UNCERTAIN_OUTCOME
        ? "uncertain"
        : c.verdict === LEGITIMATE_LABEL
          ? "legitimate"
          : "phishing";

    const headerRow = document.createElement("div");
    headerRow.className = "pa-verdict-header-row";

    const titleGroup = document.createElement("div");
    titleGroup.className = "pa-verdict-title-group";

    const headlineRow = document.createElement("div");
    headlineRow.className = "pa-verdict-headline-row";

    const headlineEl = document.createElement("div");
    headlineEl.className = "pa-verdict-headline";
    headlineEl.textContent =
      c.verdict === UNCERTAIN_OUTCOME ? UNCERTAIN_OUTCOME : (c.display_verdict || c.verdict);
    headlineRow.appendChild(createStatusSvg(statusKind));
    headlineRow.appendChild(headlineEl);
    titleGroup.appendChild(headlineRow);

    if (c.verdict === UNCERTAIN_OUTCOME) {
      ui.verdictCallout.classList.add("is-uncertain");
      const subcopyEl = document.createElement("div");
      subcopyEl.className = "pa-verdict-subcopy";
      if (c.decision_reason === "unsupported_non_english_script") {
        subcopyEl.textContent =
          "Predominantly non-Latin script was detected. " +
          "The classifier is trained on English emails only, so this message " +
          "was routed to manual review without forcing a label.";
      } else if (c.decision_reason === "phishing_subclass_margin_not_met") {
        subcopyEl.textContent =
          `Overall phishing probability ${formatFixed(c.overall_phishing_probability)} ` +
          "met its operating threshold, but the conditional subclass margin " +
          `${formatFixed(c.phishing_subclass_margin)} was below ` +
          `${formatFixed(c.subclass_margin_threshold)}.`;
      } else {
        subcopyEl.textContent =
          `Neither the legitimate threshold ${formatFixed(c.legitimate_threshold)} ` +
          `nor the overall phishing threshold ${formatFixed(c.phishing_threshold)} was met.`;
      }
      titleGroup.appendChild(subcopyEl);
      headerRow.appendChild(titleGroup);
    } else {
      if (c.verdict === LEGITIMATE_LABEL) {
        ui.verdictCallout.classList.add("is-legitimate");
      } else {
        ui.verdictCallout.classList.add("is-phishing");
      }
      headerRow.appendChild(titleGroup);

      const confWrap = document.createElement("div");
      confWrap.className = "pa-verdict-confidence";
      const confLabel = document.createElement("span");
      confLabel.className = "pa-verdict-confidence-label";
      confLabel.textContent = "Confidence";
      const confVal = document.createElement("span");
      confVal.className = "pa-verdict-confidence-val";
      confVal.textContent = formatFixed(c.confidence);
      confWrap.appendChild(confLabel);
      confWrap.appendChild(confVal);
      headerRow.appendChild(confWrap);
    }

    ui.verdictCallout.appendChild(headerRow);
  }

  function renderTelemetry(ui, c) {
    ui.telemetryStrip.replaceChildren();
    appendTelemetryItem(ui.telemetryStrip, "Overall phishing", formatFixed(c.overall_phishing_probability), true);
    appendTelemetryItem(ui.telemetryStrip, "Subclass margin", formatFixed(c.phishing_subclass_margin), false);
    appendTelemetryItem(ui.telemetryStrip, "", `${Math.round(Number(c.latency_ms) || 0)} ms`, false);
  }

  function renderProbabilities(ui, c) {
    ui.probTable.replaceChildren();
    const probs = c.probabilities || {};

    for (const label of LABELS) {
      const prob = Math.max(0, Math.min(1, Number(probs[label]) || 0));
      const isZero = prob < 0.005;

      const row = document.createElement("div");
      row.className = "pa-prob-row";
      if (c.verdict === label) {
        row.classList.add("is-active");
      }

      const labelEl = document.createElement("div");
      labelEl.className = "pa-prob-label";
      labelEl.textContent = label;

      const track = document.createElement("div");
      track.className = "pa-bar-track";
      if (!isZero) {
        const fill = document.createElement("div");
        fill.className = "pa-bar-fill";
        if (label === LEGITIMATE_LABEL) {
          fill.classList.add("is-legitimate");
        } else if (label === HIGHER_RESEMBLANCE_LABEL) {
          fill.classList.add("is-higher");
        } else {
          fill.classList.add("is-lower");
        }
        fill.style.width = `${(prob * 100).toFixed(1)}%`;
        track.appendChild(fill);
      }

      const valEl = document.createElement("div");
      valEl.className = isZero ? "pa-prob-val is-zero" : "pa-prob-val";
      valEl.textContent = formatFixed(prob);

      row.appendChild(labelEl);
      row.appendChild(track);
      row.appendChild(valEl);
      ui.probTable.appendChild(row);
    }
  }

  function setCommentarySkippedMode(ui, isSkipped) {
    ui.cmCard.classList.toggle("is-skipped", isSkipped);
    ui.cmHeading.hidden = isSkipped;
  }

  function renderCommentaryProse(container, rawText) {
    const prose = document.createElement("div");
    prose.className = "pa-commentary-prose";
    const lines = String(rawText || "").replace(/\r\n/g, "\n").split("\n");
    let currentList = null;
    let paragraphLines = [];

    const flushParagraph = () => {
      if (paragraphLines.length === 0) {
        return;
      }
      const p = document.createElement("p");
      p.textContent = paragraphLines.join(" ");
      prose.appendChild(p);
      paragraphLines = [];
    };

    for (const rawLine of lines) {
      const trimmed = rawLine.trim();
      if (!trimmed) {
        flushParagraph();
        currentList = null;
        continue;
      }
      const bulletMatch = trimmed.match(/^[-*\u2022]\s+(.*)$/);
      if (bulletMatch) {
        flushParagraph();
        if (!currentList) {
          currentList = document.createElement("ul");
          prose.appendChild(currentList);
        }
        const li = document.createElement("li");
        li.textContent = bulletMatch[1];
        currentList.appendChild(li);
      } else {
        currentList = null;
        paragraphLines.push(trimmed);
      }
    }
    flushParagraph();
    container.appendChild(prose);
  }

  function renderCommentaryPending(ui) {
    setCommentarySkippedMode(ui, false);
    ui.cmBox.replaceChildren();
    const pending = document.createElement("div");
    pending.className = "pa-commentary-pending";
    const dot = document.createElement("span");
    dot.className = "pa-pulse-dot";
    const text = document.createElement("span");
    text.textContent = "Generating local Llama commentary\u2026";
    pending.appendChild(dot);
    pending.appendChild(text);
    ui.cmBox.appendChild(pending);
  }

  function renderCommentaryWarning(ui, text, onRetry) {
    setCommentarySkippedMode(ui, false);
    ui.cmBox.replaceChildren();
    const box = document.createElement("div");
    box.className = "pa-commentary-warning";
    const msg = document.createElement("span");
    msg.textContent = text;
    box.appendChild(msg);
    if (typeof onRetry === "function") {
      const retryBtn = document.createElement("button");
      retryBtn.className = "pa-btn pa-btn-secondary";
      retryBtn.type = "button";
      retryBtn.textContent = "Retry commentary";
      retryBtn.addEventListener("click", onRetry);
      box.appendChild(retryBtn);
    }
    ui.cmBox.appendChild(box);
  }

  function renderCommentaryOk(ui, text, metaParts) {
    setCommentarySkippedMode(ui, false);
    ui.cmBox.replaceChildren();
    renderCommentaryProse(ui.cmBox, text);

    if (Array.isArray(metaParts) && metaParts.length > 0) {
      const meta = document.createElement("div");
      meta.className = "pa-commentary-meta";
      meta.textContent = metaParts.join(" \u00b7 ");
      ui.cmBox.appendChild(meta);
    }
  }

  function renderCommentarySkipped(ui, onRequestCommentary) {
    setCommentarySkippedMode(ui, true);
    ui.cmBox.replaceChildren();
    const row = document.createElement("div");
    row.className = "pa-commentary-skipped";

    const note = document.createElement("span");
    note.className = "pa-commentary-skipped-note";
    note.textContent = "Commentary disabled.";

    const runBtn = document.createElement("button");
    runBtn.className = "pa-ghost-link";
    runBtn.type = "button";
    runBtn.textContent = "Run commentary";
    runBtn.addEventListener("click", onRequestCommentary);

    row.appendChild(note);
    row.appendChild(runBtn);
    ui.cmBox.appendChild(row);
  }

  function renderStage1Classification(ui, classifyData, sourceText) {
    const c = classifyData.classification;
    ui.statusCallout.hidden = true;
    ui.protoTag.hidden = Boolean(c.trained);
    if (!c.trained) {
      ui.protoWarning.textContent =
        "Prototype build: classifier head is not fine-tuned. " +
        "Verdicts are placeholders only. Do not act on them.";
      ui.protoWarning.hidden = false;
    } else {
      ui.protoWarning.hidden = true;
    }

    renderVerdict(ui, c);
    renderTelemetry(ui, c);
    renderProbabilities(ui, c);
    renderDefangedLinks(ui, sourceText);

    if (ui.copySummaryBtn) {
      ui.copySummaryBtn.disabled = false;
      ui.copySummaryBtn.textContent = "Copy summary";
    }

    ui.resultWrap.hidden = false;
    ui.body.hidden = false;
    ui.currentAnalysis = {
      analysisId: classifyData.analysis_id,
      classificationSha256: classifyData.classification_sha256,
      classification: c,
      commentaryText: ""
    };
  }

  async function runStage2Commentary(ui, analysisId, expectedSha256, requestSeq) {
    renderCommentaryPending(ui);

    const triggerRetry = () => {
      const retrySeq = ++activeRequestSeq;
      void runStage2Commentary(ui, analysisId, expectedSha256, retrySeq);
    };

    const response = await sendRuntimeMessage({
      type: "FYP_COMMENTARY",
      analysis_id: analysisId,
      expected_classification_sha256: expectedSha256
    });

    if (requestSeq !== activeRequestSeq || ui !== mountedUi) {
      return;
    }

    if (!response.ok || !response.data) {
      const errText =
        typeof response.error === "string" && response.error
          ? response.error
          : "Commentary unavailable.";
      renderCommentaryWarning(
        ui,
        `${ensureSentenceEnd(errText)} Classification unchanged.`,
        triggerRetry
      );
      return;
    }

    const payload = response.data;
    if (
      payload.verdict_invariant !== true ||
      payload.classification_sha256 !== expectedSha256
    ) {
      renderCommentaryWarning(
        ui,
        "Commentary verification failed invariance check. Classification unchanged.",
        triggerRetry
      );
      return;
    }

    const cm = payload.commentary || {};
    if (cm.ok && cm.text) {
      const metaParts = [];
      if (cm.model) {
        metaParts.push(String(cm.model));
      }
      if (typeof cm.latency_s === "number" && Number.isFinite(cm.latency_s)) {
        metaParts.push(`${cm.latency_s.toFixed(1)} s`);
      }
      if (typeof cm.tokens_per_s === "number" && Number.isFinite(cm.tokens_per_s)) {
        metaParts.push(`${cm.tokens_per_s.toFixed(1)} tok/s`);
      }
      metaParts.push("advisory only");
      const commentaryText = String(cm.text);
      if (ui.currentAnalysis && ui.currentAnalysis.analysisId === analysisId) {
        ui.currentAnalysis.commentaryText = commentaryText;
      }
      renderCommentaryOk(ui, commentaryText, metaParts);
    } else if (cm.error) {
      renderCommentaryWarning(
        ui,
        `${ensureSentenceEnd(cm.error)} Classification unchanged.`,
        triggerRetry
      );
    } else {
      renderCommentaryWarning(
        ui,
        "Commentary declined. Classification unchanged.",
        triggerRetry
      );
    }
  }

  async function runTwoStageTriage(ui, messageInfo, includeCommentary, isAuto) {
    const requestSeq = ++activeRequestSeq;
    if (isAuto) {
      inFlightAutoFingerprint = messageInfo.fingerprint;
    }
    clearTriageResultState(ui);
    ui.statusCallout.textContent = "";
    ui.statusCallout.hidden = true;
    ui.analyseBtn.disabled = true;
    ui.analyseBtn.textContent = "Analysing\u2026";

    const classifyPayload = {
      type: "FYP_CLASSIFY",
      subject: messageInfo.subject,
      body_text: messageInfo.bodyText,
      source_client: messageInfo.clientKey || ""
    };
    if (messageInfo.senderDisplay) {
      classifyPayload.sender_display = messageInfo.senderDisplay;
    }
    if (messageInfo.senderEmail) {
      classifyPayload.sender_email = messageInfo.senderEmail;
    }
    const classifyResp = await sendRuntimeMessage(classifyPayload);

    if (isAuto && inFlightAutoFingerprint === messageInfo.fingerprint) {
      inFlightAutoFingerprint = null;
    }

    if (requestSeq !== activeRequestSeq || ui !== mountedUi) {
      return;
    }

    ui.analyseBtn.disabled = false;

    if (!classifyResp.ok || !classifyResp.data) {
      ui.analyseBtn.textContent = "Analyse";
      const errMsg =
        typeof classifyResp.error === "string" && classifyResp.error
          ? classifyResp.error
          : "Local classification failed. Open Signet Desktop and check extension Settings.";
      showStatusNotice(ui, errMsg, classifyResp.unconfigured ? "warning" : "error");
      return;
    }

    if (isAuto) {
      rememberLimited(autoAnalysedFingerprints, messageInfo.fingerprint);
    }

    ui.analyseBtn.textContent = "Re-analyse";
    renderStage1Classification(
      ui,
      classifyResp.data,
      `${messageInfo.subject || ""}\n${messageInfo.bodyText || ""}`
    );

    const analysisId = classifyResp.data.analysis_id;
    const sha256 = classifyResp.data.classification_sha256;

    if (includeCommentary) {
      await runStage2Commentary(ui, analysisId, sha256, requestSeq);
    } else {
      renderCommentarySkipped(ui, () => {
        const cmSeq = ++activeRequestSeq;
        void runStage2Commentary(ui, analysisId, sha256, cmSeq);
      });
    }
  }

  async function mountForMessage(messageInfo) {
    removeMountedBar();

    const hostTheme = detectHostTheme(messageInfo.anchorEl);
    const ui = createShadowUi(messageInfo, hostTheme);
    const parent = messageInfo.anchorEl.parentNode;
    if (!parent) {
      return;
    }
    parent.insertBefore(ui.host, messageInfo.anchorEl);

    mountedHost = ui.host;
    mountedUi = ui;
    mountedFingerprint = messageInfo.fingerprint;
    mountedAnchorEl = messageInfo.anchorEl;
    startThemeSync();

    ui.dismissBtn.addEventListener("click", () => {
      rememberLimited(dismissedFingerprints, messageInfo.fingerprint);
      removeMountedBar();
    });

    if (ui.copySummaryBtn) {
      ui.copySummaryBtn.addEventListener("click", () => {
        void handleCopySummary(ui);
      });
    }

    ui.analyseBtn.addEventListener("click", () => {
      const fresh = detectActiveMessage() || messageInfo;
      void runTwoStageTriage(ui, fresh, ui.llamaCheckbox.checked, false);
    });

    const prefSeq = ++activeRequestSeq;
    const prefResp = await sendRuntimeMessage({ type: "FYP_GET_INMAIL_PREFS" });
    if (prefSeq !== activeRequestSeq || ui !== mountedUi) {
      return;
    }
    if (!prefResp.ok || !prefResp.prefs) {
      return;
    }

    const prefs = prefResp.prefs;
    if (
      prefs.autoAnalyseWebmail === true &&
      !autoAnalysedFingerprints.has(messageInfo.fingerprint) &&
      inFlightAutoFingerprint !== messageInfo.fingerprint
    ) {
      if (!prefs.configured) {
        showStatusNotice(
          ui,
          "Signet is not paired yet. Copy the SIGNET1: pairing code from Signet Desktop \u2192 Extension and paste it in extension Settings.",
          "warning"
        );
        return;
      }
      const includeCm = prefs.autoIncludeCommentary === true;
      ui.llamaCheckbox.checked = includeCm;
      await runTwoStageTriage(ui, messageInfo, includeCm, true);
    }
  }

  function syncActiveMessage() {
    const messageInfo = detectActiveMessage();
    if (!messageInfo) {
      if (mountedHost) {
        removeMountedBar();
      }
      return;
    }

    if (dismissedFingerprints.has(messageInfo.fingerprint)) {
      if (mountedHost) {
        removeMountedBar();
      }
      return;
    }

    if (
      mountedHost &&
      mountedHost.isConnected &&
      isVisible(mountedHost) &&
      mountedFingerprint === messageInfo.fingerprint &&
      mountedAnchorEl === messageInfo.anchorEl
    ) {
      return;
    }

    void mountForMessage(messageInfo);
  }

  function scheduleSync() {
    if (observerTimer !== null) {
      window.clearTimeout(observerTimer);
    }
    observerTimer = window.setTimeout(() => {
      observerTimer = null;
      syncActiveMessage();
    }, DEBOUNCE_MS);
  }

  function checkUrlChange() {
    const currentHref = window.location ? window.location.href : "";
    if (currentHref !== lastKnownHref) {
      lastKnownHref = currentHref;
      scheduleSync();
      return true;
    }
    return false;
  }

  function handleUrlEvent() {
    lastKnownHref = window.location ? window.location.href : "";
    scheduleSync();
  }

  function isSelfMutation(mutations) {
    for (const m of mutations) {
      if (m.target && m.target.nodeType === 1 && m.target.hasAttribute && m.target.hasAttribute(HOST_ATTR)) {
        continue;
      }
      let allSelf = true;
      for (const n of m.addedNodes) {
        if (!(n && n.nodeType === 1 && n.hasAttribute && n.hasAttribute(HOST_ATTR))) {
          allSelf = false;
          break;
        }
      }
      if (allSelf) {
        for (const n of m.removedNodes) {
          if (!(n && n.nodeType === 1 && n.hasAttribute && n.hasAttribute(HOST_ATTR))) {
            allSelf = false;
            break;
          }
        }
      }
      if (!allSelf) {
        return false;
      }
    }
    return true;
  }

  function startObserver() {
    if (!document.body) {
      return;
    }
    lastKnownHref = window.location ? window.location.href : "";
    const observer = new MutationObserver((mutations) => {
      if (checkUrlChange()) {
        return;
      }
      if (isSelfMutation(mutations)) {
        return;
      }
      scheduleSync();
    });
    observer.observe(document.body, {
      childList: true,
      subtree: true
    });
    window.addEventListener("hashchange", handleUrlEvent);
    window.addEventListener("popstate", handleUrlEvent);
    if (window.navigation && typeof window.navigation.addEventListener === "function") {
      window.navigation.addEventListener("navigatesuccess", handleUrlEvent);
      window.navigation.addEventListener("currententrychange", handleUrlEvent);
    }
    document.addEventListener(
      "click",
      () => {
        window.setTimeout(checkUrlChange, 60);
      },
      true
    );
    syncActiveMessage();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", startObserver, { once: true });
  } else {
    startObserver();
  }
})();
