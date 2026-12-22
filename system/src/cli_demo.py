# -*- coding: utf-8 -*-
"""End-to-end smoke test without the UI:  py cli_demo.py"""
from pipeline import Pipeline

SAMPLE = """Subject: Your account will be suspended in 24 hours
Dear customer,

We detected unusual sign-in activity on your PayPal account. To avoid
suspension you must verify your identity within 24 hours by clicking
Verify Now: http://pp-secure-account.net/verify and confirming your
password and billing details.

PayPal Support Team
"""

if __name__ == "__main__":
    pipe = Pipeline()
    result = pipe.analyse_text(SAMPLE)
    c = result.classification
    print("trained head:", c.trained)
    print("probabilities:", c.probabilities)
    print("verdict:", c.display_verdict(), f"(confidence {c.confidence})")
    print("latency_ms:", c.latency_ms)
    cm = result.commentary
    if cm:
        print(f"\ncommentary ({cm.model}, {cm.latency_s}s, "
              f"{cm.tokens_per_s} tok/s, refused={cm.refused}):\n")
        print(cm.text)
