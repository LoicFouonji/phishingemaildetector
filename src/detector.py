import json
import re
from dataclasses import dataclass, asdict
from typing import Dict, List

URL_RE = re.compile(r"https?://[^\s)>'\"]+")
EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")

URGENT_WORDS = [
    "urgent",
    "immediately",
    "action required",
    "verify now",
    "account suspended",
    "limited time",
]

SENSITIVE_REQUESTS = [
    "password",
    "mfa code",
    "one-time code",
    "bank account",
    "gift card",
    "wire transfer",
    "social security",
]

TRUSTED_DOMAINS = {"github.com", "microsoft.com", "google.com", "apple.com", "amazon.com"}


@dataclass
class Finding:
    name: str
    weight: int
    detail: str


def _domain(addr: str) -> str:
    return addr.split("@", 1)[-1].lower().strip()


def _severity(score: int) -> str:
    if score >= 75:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


def analyze_email(raw_email: str) -> Dict:
    lowered = raw_email.lower()
    findings: List[Finding] = []

    subject_line = ""
    sender = ""
    for line in raw_email.splitlines():
        if line.lower().startswith("subject:"):
            subject_line = line.split(":", 1)[1].strip()
        elif line.lower().startswith("from:"):
            sender = line.split(":", 1)[1].strip()

    for term in URGENT_WORDS:
        if term in lowered:
            findings.append(Finding("urgency_language", 12, f"contains '{term}'"))
            break

    for term in SENSITIVE_REQUESTS:
        if term in lowered:
            findings.append(Finding("sensitive_data_request", 25, f"mentions '{term}'"))
            break

    urls = URL_RE.findall(raw_email)
    if urls:
        findings.append(Finding("contains_links", 10, f"message contains {len(urls)} link(s)"))

    from_email_match = EMAIL_RE.search(sender)
    if from_email_match:
        sender_domain = _domain(from_email_match.group(0))
        if sender_domain not in TRUSTED_DOMAINS:
            findings.append(Finding("unknown_sender_domain", 18, f"domain '{sender_domain}' not in trusted list"))
        if sender_domain.replace("rn", "m") in TRUSTED_DOMAINS and sender_domain not in TRUSTED_DOMAINS:
            findings.append(Finding("lookalike_domain", 22, f"domain '{sender_domain}' may imitate trusted brand"))

    if re.search(r"dear\s+customer|dear\s+user", lowered):
        findings.append(Finding("generic_greeting", 10, "generic greeting found"))

    if re.search(r"click\s+here|verify\s+your\s+account", lowered):
        findings.append(Finding("credential_harvest_pattern", 20, "possible credential harvest text"))

    score = min(100, sum(f.weight for f in findings))

    return {
        "subject": subject_line,
        "sender": sender,
        "risk_score": score,
        "severity": _severity(score),
        "findings": [asdict(f) for f in findings],
        "url_count": len(urls),
    }


def format_report(report: Dict) -> str:
    return json.dumps(report, indent=2)
