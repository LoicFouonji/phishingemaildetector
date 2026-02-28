# Phishing Email Detector

This project classifies suspicious emails with transparent, rule based scoring.

The goal is not black box magic. It explains exactly why a message is likely phishing by highlighting risky traits such as urgent language, spoofed sender patterns, suspicious links, and credential requests.

## What it analyzes

1. Subject line urgency patterns
2. Sender domain mismatch and lookalike indicators
3. Link and URL characteristics
4. Request for passwords, MFA codes, or payment details
5. Grammar and pressure language signals

## Quick start

```bash
python3 src/cli.py --input samples/suspicious_email.txt
```

## Run tests

```bash
python3 -m unittest discover -s tests -v
```

## Next improvements

1. Add a small labeled dataset for calibration
2. Add optional FastAPI endpoint
3. Add HTML report mode for SOC triage
