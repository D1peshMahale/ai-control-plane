import re
from app.config import get_settings

# (label, compiled_regex, replacement)
SECRET_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    ("anthropic_api_key", re.compile(r"sk-ant-[A-Za-z0-9\-]{20,}"), "[API_KEY_HIDDEN]"),
    ("openai_api_key", re.compile(r"sk-[A-Za-z0-9]{20,}"), "[API_KEY_HIDDEN]"),
    ("groq_api_key", re.compile(r"gsk_[A-Za-z0-9]{20,}"), "[API_KEY_HIDDEN]"),
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}"), "[AWS_KEY_HIDDEN]"),
    (
        "generic_secret",
        re.compile(
            r"(?i)(password|passwd|pwd|secret|api_key|apikey)\s*[:=]\s*['\"]?([^'\"&\s]{6,})"
        ),
        r"\1=[SECRET_HIDDEN]",
    ),
    ("bearer_token", re.compile(r"Bearer\s+[A-Za-z0-9\-\._~\+/]+=*"), "Bearer [TOKEN_HIDDEN]"),
    # Global + India DPDP PII patterns
    ("email_address", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[EMAIL_HIDDEN]"),
    ("indian_pan", re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"), "[PAN_HIDDEN]"),
    ("indian_aadhaar", re.compile(r"\b[2-9][0-9]{3}[\s-]?[0-9]{4}[\s-]?[0-9]{4}\b"), "[AADHAAR_HIDDEN]"),
    ("indian_phone", re.compile(r"(?:\+91[\s-]?|0)?[6-9][0-9]{9}\b"), "[PHONE_HIDDEN]"),
]


def inspect_and_scrub(text: str, mode: str | None = None) -> tuple[str, list[str]]:
    """
    Detect and optionally scrub secrets & PII.
    - mode == 'monitor': detects findings without modifying text.
    - mode in ('redact', 'enforce'): masks matched secrets & PII.
    """
    settings = get_settings()
    if not settings.enable_secret_scrubbing or not text:
        return text, []

    active_mode = (mode or settings.enforcement_mode).lower()
    findings: list[str] = []
    result = text

    for label, pattern, replacement in SECRET_PATTERNS:
        if pattern.search(result):
            findings.append(label)
            if active_mode != "monitor":
                result = pattern.sub(replacement, result)

    return result, findings


def scrub_secrets(text: str) -> str:
    cleaned, _ = inspect_and_scrub(text, mode="redact")
    return cleaned
