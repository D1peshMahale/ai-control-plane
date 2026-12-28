import re
from app.config import get_settings

# (label, compiled_regex, replacement)
SECRET_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    ("dhm_api_key", re.compile(r"\bdhm_(?:live|test)_[A-Za-z0-9_\-]{20,}\b"), "[DHM_KEY_HIDDEN]"),
    ("anthropic_api_key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}"), "[API_KEY_HIDDEN]"),
    ("openai_api_key", re.compile(r"sk-(?:proj-|svcacct-|live-|test-)?[A-Za-z0-9_\-]{20,}"), "[API_KEY_HIDDEN]"),
    ("stripe_api_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"), "[STRIPE_KEY_HIDDEN]"),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z\-_]{30,}"), "[API_KEY_HIDDEN]"),
    ("groq_api_key", re.compile(r"gsk_[A-Za-z0-9_\-]{20,}"), "[API_KEY_HIDDEN]"),
    ("github_token", re.compile(r"(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,})"), "[TOKEN_HIDDEN]"),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[AWS_KEY_HIDDEN]"),
    ("db_connection_url", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)://[^:\s/]+:[^@\s]+@[^\s]+"), "[DB_URL_HIDDEN]"),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), "[JWT_HIDDEN]"),
    (
        "generic_secret",
        re.compile(
            r"(?i)(password|passwd|pwd|secret|api_key|apikey)['\"]?\s*[:=]\s*['\"]?(?!your_key_here\b|your-key-here\b|placeholder\b|changeme\b|example\b)([^'\"&\s]{6,})"
        ),
        r"\1=[SECRET_HIDDEN]",
    ),
    ("bearer_token", re.compile(r"Bearer\s+(?=[A-Za-z0-9\-\._~\+/]*[\d._~\+/=-])[A-Za-z0-9\-\._~\+/]{10,}=*"), "Bearer [TOKEN_HIDDEN]"),
    # Global + tightened India DPDP PII patterns
    ("email_address", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[EMAIL_HIDDEN]"),
    ("indian_pan", re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"), "[PAN_HIDDEN]"),
    # Aadhaar: 12 digits starting 2-9; formatted 4-4-4 or preceded by aadhaar/aadhar/uid keyword
    (
        "indian_aadhaar",
        re.compile(
            r"(?i)(?:(?<=aadhaar[:\s#-])|(?<=aadhar[:\s#-])|(?<=uid[:\s#-]))\s*(?<!\d)[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?!\d)"
            r"|(?<!\d)[2-9]\d{3}[\s-]\d{4}[\s-]\d{4}(?!\d)"
        ),
        "[AADHAAR_HIDDEN]",
    ),
    # Indian mobile: strict non-digit boundaries so 12+ digit order IDs or timestamps do not false-match
    (
        "indian_phone",
        re.compile(r"(?<!\d)(?:\+91[\s-]?|0)?[6-9]\d{9}(?!\d)"),
        "[PHONE_HIDDEN]",
    ),
]

UNINSPECTABLE_CONTENT_TYPES = {"image_url", "input_audio", "file", "document", "image"}


def inspect_and_scrub(text: str, mode: str | None = None) -> tuple[str, list[str]]:
    """
    Detect and optionally scrub secrets, India DPDP PII, and custom company keywords.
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

    for kw in settings.get_custom_keywords():
        kw_pattern = re.compile(rf"(?i)(?<!\w){re.escape(kw)}(?!\w)")
        if kw_pattern.search(result):
            if "custom_keyword" not in findings:
                findings.append("custom_keyword")
            if active_mode != "monitor":
                result = kw_pattern.sub("[CONFIDENTIAL_HIDDEN]", result)

    return result, findings


def scrub_secrets(text: str) -> str:
    cleaned, _ = inspect_and_scrub(text, mode="redact")
    return cleaned


def sanitize_error_message(text: str) -> str:
    """Always mask any API keys, tokens, or secrets before returning or logging error text."""
    if not text:
        return ""
    cleaned, _ = inspect_and_scrub(str(text), mode="redact")
    return cleaned[:400]


def inspect_and_scrub_messages(
    messages: list[dict], mode: str
) -> tuple[list[dict], list[str], list[str]]:
    """Recursively inspect and scrub every outgoing text field in messages."""
    cleaned: list[dict] = []
    all_findings: list[str] = []
    uninspectable: list[str] = []

    for msg in messages:
        item = dict(msg)
        content = item.get("content")

        if isinstance(content, str):
            scrubbed, findings = inspect_and_scrub(content, mode=mode)
            item["content"] = scrubbed
            all_findings.extend(findings)
        elif isinstance(content, list):
            new_parts = []
            for part in content:
                if isinstance(part, dict):
                    part_copy = dict(part)
                    part_type = str(part_copy.get("type", "")).lower()
                    if part_type in UNINSPECTABLE_CONTENT_TYPES or "image_url" in part_copy:
                        uninspectable.append(part_type or "image_url")
                    if isinstance(part_copy.get("text"), str):
                        scrubbed, findings = inspect_and_scrub(part_copy["text"], mode=mode)
                        part_copy["text"] = scrubbed
                        all_findings.extend(findings)
                    new_parts.append(part_copy)
                elif isinstance(part, str):
                    scrubbed, findings = inspect_and_scrub(part, mode=mode)
                    new_parts.append(scrubbed)
                    all_findings.extend(findings)
                else:
                    new_parts.append(part)
            item["content"] = new_parts

        if isinstance(item.get("tool_calls"), list):
            new_tcs = []
            for tc in item["tool_calls"]:
                if isinstance(tc, dict):
                    tc_copy = dict(tc)
                    fn = tc_copy.get("function")
                    if isinstance(fn, dict):
                        fn_copy = dict(fn)
                        if isinstance(fn_copy.get("arguments"), str):
                            scrubbed, findings = inspect_and_scrub(fn_copy["arguments"], mode=mode)
                            fn_copy["arguments"] = scrubbed
                            all_findings.extend(findings)
                        tc_copy["function"] = fn_copy
                    new_tcs.append(tc_copy)
                else:
                    new_tcs.append(tc)
            item["tool_calls"] = new_tcs

        if isinstance(item.get("function_call"), dict):
            fc_copy = dict(item["function_call"])
            if isinstance(fc_copy.get("arguments"), str):
                scrubbed, findings = inspect_and_scrub(fc_copy["arguments"], mode=mode)
                fc_copy["arguments"] = scrubbed
                all_findings.extend(findings)
            item["function_call"] = fc_copy

        cleaned.append(item)

    return cleaned, all_findings, uninspectable
