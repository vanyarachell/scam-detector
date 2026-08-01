"""
Lightweight scam/phishing message detector.

Self-contained: no external APIs or network calls. Uses keyword lists and
regex patterns to flag suspicious language and produces a Low/Medium/High
risk score with the specific reasons that drove the score.
"""

import re
from dataclasses import dataclass, field


@dataclass
class DetectionResult:
    score: int
    risk_level: str
    reasons: list[str] = field(default_factory=list)
    matched_categories: list[str] = field(default_factory=list)


# Each category: (weight per match, phrases/patterns, human-readable label)
_URGENCY_PHRASES = [
    "act now", "act immediately", "urgent", "immediate action required",
    "verify your account", "account will be suspended", "account has been suspended",
    "account will be closed", "account will be locked", "within 24 hours",
    "within 12 hours", "limited time", "expire", "expires today",
    "final notice", "immediately or", "failure to", "your account will be",
    "suspended", "locked out", "avoid suspension", "response required",
    "time sensitive", "last chance",
]

_CREDENTIAL_REQUEST_PHRASES = [
    "one time password", "otp", "one-time password", "verification code",
    "password", "pin number", "pin code", "social security number", "ssn",
    "account number", "card number", "cvv", "security code", "login details",
    "username and password", "confirm your identity", "confirm your details",
    "update your payment", "update your billing", "banking details",
    "wire transfer", "gift card", "gift cards", "bitcoin", "crypto wallet",
]

_REWARD_OR_THREAT_PHRASES = [
    "you have won", "you've won", "claim your prize", "claim your reward",
    "congratulations you", "free gift", "you are a winner", "lottery",
    "tax refund", "unclaimed", "inheritance", "legal action", "arrest warrant",
    "irs", "your package could not be delivered", "delivery failed",
    "click here to", "click below", "act fast",
]

_GENERIC_SUSPICIOUS_PATTERNS = [
    (re.compile(r"https?://[^\s]*(bit\.ly|tinyurl|t\.co|goo\.gl|is\.gd|[a-z0-9-]+\.(xyz|top|click|link))", re.I),
     "shortened or unusual-looking link"),
    (re.compile(r"\b\d{4,6}\b.{0,15}(code|pin|otp)", re.I),
     "numeric code requested alongside a code/PIN/OTP reference"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", re.I),
     "email address embedded in message"),
    (re.compile(r"\$\s?\d[\d,]*|\b\d[\d,]*\s?(usd|dollars)\b", re.I),
     "specific monetary amount mentioned"),
]

_WEIGHT_URGENCY = 2
_WEIGHT_CREDENTIAL = 3
_WEIGHT_REWARD_THREAT = 2
_WEIGHT_PATTERN = 1

# Score thresholds -> risk level
_LOW_MAX = 2
_MEDIUM_MAX = 5


def _find_phrase_matches(text_lower: str, phrases: list[str]) -> list[str]:
    found = []
    for phrase in phrases:
        if phrase in text_lower:
            found.append(phrase)
    return found


def analyze_message(message: str) -> DetectionResult:
    """Analyze a message and return a DetectionResult with score, risk level, and reasons."""
    if not message or not message.strip():
        return DetectionResult(score=0, risk_level="Low", reasons=["Empty message"], matched_categories=[])

    text_lower = message.lower()
    score = 0
    reasons: list[str] = []
    matched_categories: list[str] = []

    urgency_hits = _find_phrase_matches(text_lower, _URGENCY_PHRASES)
    if urgency_hits:
        score += _WEIGHT_URGENCY * len(urgency_hits)
        matched_categories.append("Urgency language")
        reasons.append(
            f"Urgency language detected: {', '.join(sorted(set(urgency_hits))[:5])}"
        )

    cred_hits = _find_phrase_matches(text_lower, _CREDENTIAL_REQUEST_PHRASES)
    if cred_hits:
        score += _WEIGHT_CREDENTIAL * len(cred_hits)
        matched_categories.append("Credential/sensitive info request")
        reasons.append(
            f"Requests for sensitive info: {', '.join(sorted(set(cred_hits))[:5])}"
        )

    reward_hits = _find_phrase_matches(text_lower, _REWARD_OR_THREAT_PHRASES)
    if reward_hits:
        score += _WEIGHT_REWARD_THREAT * len(reward_hits)
        matched_categories.append("Reward/threat bait")
        reasons.append(
            f"Reward or threat bait: {', '.join(sorted(set(reward_hits))[:5])}"
        )

    for pattern, label in _GENERIC_SUSPICIOUS_PATTERNS:
        if pattern.search(message):
            score += _WEIGHT_PATTERN
            matched_categories.append(label)
            reasons.append(f"Suspicious pattern: {label}")

    if score <= _LOW_MAX:
        risk_level = "Low"
    elif score <= _MEDIUM_MAX:
        risk_level = "Medium"
    else:
        risk_level = "High"

    if not reasons:
        reasons.append("No suspicious keywords or patterns detected")

    return DetectionResult(
        score=score,
        risk_level=risk_level,
        reasons=reasons,
        matched_categories=matched_categories,
    )


if __name__ == "__main__":
    sample = "URGENT: Your account will be suspended. Verify your account and enter your OTP now: http://bit.ly/abc123"
    result = analyze_message(sample)
    print(f"Risk: {result.risk_level} (score={result.score})")
    for r in result.reasons:
        print(f" - {r}")
