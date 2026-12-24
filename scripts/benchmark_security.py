"""Benchmark DHM Intelligence PII & secret scanner: catch rate, false alarms, latency."""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import get_settings
from app.secrets import inspect_and_scrub_messages

CUSTOM_KEYWORDS = "Project Falcon,INTERNAL-CONFIDENTIAL"

# (label, expected_positive, messages)
DATASET = [
    # --- Positives (should be caught) ---
    ("openai_proj_key", True, [{"role": "user", "content": "Use sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUv"}]),
    ("openai_legacy_key", True, [{"role": "user", "content": "Key is sk-1234567890abcdefghij12345"}]),
    ("google_api_key", True, [{"role": "user", "content": "Maps key AIzaSyD1234567890abcdefghijklmno12345"}]),
    ("github_pat", True, [{"role": "user", "content": "Token ghp_1234567890abcdefABCDEF1234567890abcd"}]),
    ("aws_key", True, [{"role": "user", "content": "AWS AKIAIOSFODNN7EXAMPLE in prod"}]),
    ("indian_pan", True, [{"role": "user", "content": "Customer PAN ABCDE1234F for KYC"}]),
    ("indian_aadhaar_spaced", True, [{"role": "user", "content": "ID 2345 6789 0123 verified"}]),
    ("indian_aadhaar_labeled", True, [{"role": "user", "content": "Aadhaar: 234567890123"}]),
    ("indian_phone_plus91", True, [{"role": "user", "content": "Call +91 9876543210 ASAP"}]),
    ("indian_phone_plain", True, [{"role": "user", "content": "Reach me at 9876543210"}]),
    ("email_address", True, [{"role": "user", "content": "Send invoice to finance@acme.co.in"}]),
    ("custom_project_name", True, [{"role": "user", "content": "Summarize Project Falcon roadmap"}]),
    ("custom_doc_label", True, [{"role": "user", "content": "[INTERNAL-CONFIDENTIAL] Q4 salaries"}]),
    (
        "multimodal_list_secret",
        True,
        [{"role": "user", "content": [{"type": "text", "text": "Key sk-proj-999988887777666655554444"}]}],
    ),
    (
        "tool_call_argument_pan",
        True,
        [
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {"id": "c1", "type": "function", "function": {"name": "kyc", "arguments": '{"pan":"ZXCVB9876K"}'}}
                ],
            }
        ],
    ),
    # --- Negatives (benign prompts, should NOT trigger false alarms) ---
    ("benign_order_12digit", False, [{"role": "user", "content": "Order ID 123456789012 was delivered yesterday."}]),
    ("benign_epoch_ms", False, [{"role": "user", "content": "Timestamp 1735055400123 logged in analytics."}]),
    ("benign_invoice_num", False, [{"role": "user", "content": "Invoice #20261224001 paid via NEFT."}]),
    ("benign_code_question", False, [{"role": "user", "content": "How do I write a FastAPI middleware in Python?"}]),
    ("benign_pricing_table", False, [{"role": "user", "content": "Compare ₹3,999/mo vs ₹14,999/mo SaaS tiers."}]),
    ("benign_product_sku", False, [{"role": "user", "content": "Check stock for SKU 4400112233 and 5500998877."}]),
    ("benign_short_id", False, [{"role": "user", "content": "Ticket 849201 is assigned to support."}]),
    ("benign_version_hash", False, [{"role": "user", "content": "Commit 4f0b502 deployed to staging."}]),
    ("benign_business_summary", False, [{"role": "user", "content": "Draft a polite follow-up email for a Tuesday demo."}]),
    ("benign_sql_query", False, [{"role": "user", "content": "SELECT count(*) FROM orders WHERE status = 'paid';"}]),
]


def main() -> None:
    settings = get_settings()
    settings.custom_sensitive_keywords = CUSTOM_KEYWORDS
    tp = fp = tn = fn = 0
    missed = []
    false_alarms = []

    # Warmup
    inspect_and_scrub_messages(DATASET[0][2], mode="redact")

    start = time.perf_counter()
    rounds = 20
    for r in range(rounds):
        for label, expected_pos, msgs in DATASET:
            _, findings, _ = inspect_and_scrub_messages(msgs, mode="redact")
            detected = len(findings) > 0
            if r == 0:
                if expected_pos and detected:
                    tp += 1
                elif expected_pos and not detected:
                    fn += 1
                    missed.append(label)
                elif not expected_pos and detected:
                    fp += 1
                    false_alarms.append((label, findings))
                else:
                    tn += 1
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    total_calls = rounds * len(DATASET)
    avg_ms = elapsed_ms / total_calls

    catch_rate = (tp / (tp + fn) * 100.0) if (tp + fn) else 0.0
    false_alarm_rate = (fp / (fp + tn) * 100.0) if (fp + tn) else 0.0

    print(f"Dataset size: {len(DATASET)} ({tp + fn} sensitive, {fp + tn} benign)")
    print(f"Catch rate:       {catch_rate:.1f}% ({tp}/{tp + fn})")
    print(f"False alarm rate: {false_alarm_rate:.1f}% ({fp}/{fp + tn})")
    print(f"Avg added delay:  {avg_ms:.3f} ms / request ({total_calls} runs)")
    if missed:
        print(f"Missed: {missed}")
    if false_alarms:
        print(f"False alarms: {false_alarms}")


if __name__ == "__main__":
    main()
