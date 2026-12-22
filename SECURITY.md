# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.x` (`main`) | Yes |

## Security Boundaries Enforced by Signet

- **Zero External Email Transmission**: Stage 1 DistilBERT runs with `local_files_only=True`; Stage 2 commentary strictly enforces loopback Ollama (`127.0.0.1:11434`), strips proxy environment variables, and blocks backslash URLs and redirects.
- **Verdict Invariance**: Stage 1 calibrated probabilities and decision thresholds are frozen and SHA-256 verified before optional Stage 2 commentary runs; the LLM can never mutate the verdict.
- **Frozen Weight Integrity**: `freeze_manifest.json` verifies 13 SHA-256 digests across weights, tokenizer, calibration (`T = 1.20`), and policy thresholds at startup.
- **Hardened Offline Docker Stack**: `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, isolated internal Docker network (`analysis`), and zero host telemetry.
- **Safe Email Handling**: Live URLs and attachment binaries are never fetched or executed; malformed/empty/strict-base64 `.eml` payloads fail closed via `InputValidationError`.

## Reporting a Vulnerability

If you discover a security bug, bypass, or unsafe default in **`Zselyka/signet`**, please report it privately rather than opening a public issue:

- **Contact**: `hi@khgan.com` (Subject: `[SECURITY] signet: <short summary>`)
- **GitHub Private Reporting**: Use the repository's **Security Advisories** tab if enabled.
- **Initial Acknowledgement**: Within **48 hours**.

## Scope & Authorship Disclaimer

Signet's AI-text resemblance probabilities reflect statistical similarity to corpus proxy groups and are **never** proof of human vs. AI authorship. All sample `.eml` fixtures use RFC 2606 synthetic domains; no personal or third-party email corpora are included in this repository.
