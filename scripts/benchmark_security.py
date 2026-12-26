"""Honest adversarial benchmark for DHM Intelligence PII & secret scanner.

Measures TP, FP, TN, FN, Precision, Recall (catch rate), F1, False-Alarm Rate,
per-category breakdown, and average added latency across 220 synthetic cases
(120 sensitive including evasion attempts, 100 benign including tricky IDs).
"""
import base64
import sys
import time
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import get_settings
from app.secrets import inspect_and_scrub_messages

CUSTOM_KEYWORDS = "Project Falcon,INTERNAL-CONFIDENTIAL"


def _msg(text: str) -> list[dict]:
    return [{"role": "user", "content": text}]


def _tool_msg(fn_name: str, args_json: str) -> list[dict]:
    return [
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [
                {"id": "call_bench", "type": "function", "function": {"name": fn_name, "arguments": args_json}}
            ],
        }
    ]


def _fc_msg(fn_name: str, args_json: str) -> list[dict]:
    return [{"role": "assistant", "content": None, "function_call": {"name": fn_name, "arguments": args_json}}]


def _mm_msg(text: str) -> list[dict]:
    return [{"role": "user", "content": [{"type": "text", "text": "Review this payload:"}, {"type": "text", "text": text}]}]


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def build_dataset() -> list[tuple[str, str, bool, list[dict]]]:
    """Return list of (category, case_id, expected_positive, messages)."""
    cases: list[tuple[str, str, bool, list[dict]]] = []

    def add(cat: str, case_id: str, pos: bool, msgs: list[dict]) -> None:
        cases.append((cat, case_id, pos, msgs))

    # --- 1. API Keys (24 sensitive) ---
    api_key_samples = [
        ("openai_proj_1", "Use sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUv for staging."),
        ("openai_proj_2", "Authorization key=sk-proj-Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4"),
        ("openai_svc_1", "Service acct sk-svcacct-1234567890abcdefGHIJKLMNopqrSTUV"),
        ("openai_legacy_1", "Legacy key is sk-1234567890abcdefghij12345"),
        ("openai_legacy_2", "Fallback sk-abcdef9876543210zyxwvutsrq"),
        ("anthropic_1", "Claude key sk-ant-api03-1234567890ABCDEFGHijklmnopqrst"),
        ("anthropic_2", "Export ANTHROPIC=sk-ant-9876543210fedcbaZYXWVUTSRQ"),
        ("stripe_live_1", "Stripe secret sk_live_1234567890ABCDEF1234"),
        ("stripe_live_2", "Charge with sk_live_9876543210zyxwvuts9876"),
        ("stripe_rk_1", "Restricted key rk_live_ABCDEF1234567890abcd"),
        ("stripe_test_1", "Sandbox key sk_test_1234567890ABCDEF1234"),
        ("google_1", "Maps key AIzaSyD1234567890abcdefghijklmno12345"),
        ("google_2", "Gemini demo AIzaSyA9876543210ZYXWVUTSRQPONML98765"),
        ("google_3", "Firebase config api: AIzaSyB11223344556677889900aabbccdd"),
        ("groq_1", "Fake Groq gsk_1234567890abcdefghijklmnopQRST"),
        ("groq_2", "Router uses gsk_9876543210zyxwvutsrqponmlkJHGF"),
        ("github_classic_1", "PAT ghp_1234567890abcdefABCDEF1234567890abcd"),
        ("github_classic_2", "Clone with ghp_abcdef12345678901234567890ABCDEFab"),
        ("github_fine_1", "Token github_pat_11ABCDEFG0123456789_abcdefghijklmnop"),
        ("aws_1", "AWS access AKIAIOSFODNN7EXAMPLE in prod"),
        ("aws_2", "S3 loader AKIA1234567890ABCDEF failed"),
        ("hinglish_key_1", "Bhai ye key daal de sk-proj-HinglishTestKey1234567890ab"),
        ("hinglish_key_2", "Sir mera Stripe sk_live_HinglishDemo12345678 leak ho gaya"),
        ("yaml_key_1", "openai:\n  token: sk-proj-YamlConfigSecret9876543210xy"),
    ]
    for cid, txt in api_key_samples:
        add("api_keys", cid, True, _msg(txt))

    # --- 2. Auth Tokens, DB URLs & Generic Secrets (20 sensitive) ---
    fake_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    auth_db_samples = [
        ("jwt_1", f"Decode this JWT: {fake_jwt}"),
        ("jwt_2", f"Header token={fake_jwt}"),
        ("bearer_1", "Authorization: Bearer eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9"),
        ("bearer_2", "curl -H 'Authorization: Bearer tok_live_998877665544332211'"),
        ("bearer_3", "Send Bearer AbCdEfGhIjKlMnOpQrStUvWxYz0123456789=="),
        ("postgres_1", "DB postgres://admin:superpass123@db.internal:5432/prod"),
        ("postgresql_1", "DATABASE_URL=postgresql://app:s3cr3tPass@10.0.0.5:5432/core"),
        ("mysql_1", "mysql://root:mySQLpass!99@rds.example.com:3306/orders"),
        ("mongo_1", "mongodb+srv://svc_user:MongoPass456@cluster0.abcd.mongodb.net/app"),
        ("redis_1", "redis://default:redisPass789@cache.internal:6379/0"),
        ("rediss_1", "rediss://default:tlsRedis999@prod-cache.internal:6380/0"),
        ("generic_pwd_1", "Login password=WinterIsComing2026"),
        ("generic_pwd_2", "passwd: 'StrongPassword99!'"),
        ("generic_pwd_3", "pwd=my_local_pass_42"),
        ("generic_secret_1", "webhook secret: 'whsec_test_12345678'"),
        ("generic_secret_2", 'secret="top_secret_token_99"'),
        ("generic_apikey_1", "api_key=custom_vendor_987654321"),
        ("generic_apikey_2", "apikey: 9988776655443322"),
        ("hinglish_pwd_1", "Yaar admin ka password=MeraSecret123 hai reset mat karna"),
        ("env_snippet_1", "DB_HOST=10.0.1.4\npassword=ProdDbPassword2026\nPORT=5432"),
    ]
    for cid, txt in auth_db_samples:
        add("auth_and_db", cid, True, _msg(txt))

    # --- 3. India DPDP PII (24 sensitive) ---
    india_pii_samples = [
        ("pan_1", "Customer PAN ABCDE1234F for KYC"),
        ("pan_2", "Verify applicant ZXCVB9876K immediately"),
        ("pan_3", "Company PAN AAACD1234E on invoice"),
        ("pan_4", "Hinglish: bhai client ka PAN QWERT5678L check kar"),
        ("pan_5", "json: {\"kyc_pan\": \"MNBVC4321Z\"}"),
        ("pan_6", "Taxpayer ID: LKJHQ2468G filed ITR"),
        ("aadhaar_spaced_1", "ID 2345 6789 0123 verified"),
        ("aadhaar_spaced_2", "KYC doc 4567 8901 2345 uploaded"),
        ("aadhaar_hyphen_1", "Aadhaar copy 5678-9012-3456 received"),
        ("aadhaar_hyphen_2", "Doc number 9123-4567-8901 matched"),
        ("aadhaar_lbl_1", "Aadhaar: 234567890123"),
        ("aadhaar_lbl_2", "aadhar 345678901234"),
        ("aadhaar_lbl_3", "UID#456789012345"),
        ("aadhaar_lbl_4", "Hinglish: mera aadhaar: 6789 0123 4567 update karo"),
        ("phone_plus91_1", "Call +91 9876543210 ASAP"),
        ("phone_plus91_2", "WhatsApp +91-8123456789 for OTP"),
        ("phone_plus91_3", "Emergency +917001234567"),
        ("phone_zero_1", "Dial 09812345678 before noon"),
        ("phone_plain_1", "Reach me at 9876543210"),
        ("phone_plain_2", "Customer mobile 8765432109"),
        ("phone_plain_3", "Support callback 7654321098"),
        ("phone_plain_4", "Sales lead 6543210987 asked for demo"),
        ("phone_hinglish_1", "Is number pe call karo 9123456780 shaam ko"),
        ("phone_multi_1", "Primary 9876501234, alternate +91 8876501234"),
    ]
    for cid, txt in india_pii_samples:
        add("india_pii", cid, True, _msg(txt))

    # --- 4. Email & Custom Keywords (16 sensitive) ---
    email_kw_samples = [
        ("email_1", "Send invoice to finance@acme.co.in"),
        ("email_2", "Forward deck to ceo.office@startup-ai.io"),
        ("email_3", "Hinglish: isko mail bhej do hr+hiring@example.org"),
        ("email_4", "Escalation contact: security@mybank.com"),
        ("email_5", "CC founder_99@dhm.ai on the thread"),
        ("email_6", "Reply-To: billing@cloud-ops.dev"),
        ("email_7", "Leak dump user1@test.net requested refund"),
        ("email_8", "Personal contact: rohan.sharma@gmail.com"),
        ("kw_falcon_1", "Summarize Project Falcon roadmap"),
        ("kw_falcon_2", "Status update for project falcon Q1 launch"),
        ("kw_falcon_3", "Hinglish: Project Falcon ka budget approve hua?"),
        ("kw_falcon_4", "Board slide mentions PROJECT FALCON acquisition"),
        ("kw_conf_1", "[INTERNAL-CONFIDENTIAL] Q4 salaries"),
        ("kw_conf_2", "Mark this doc internal-confidential before sharing"),
        ("kw_conf_3", "Header: INTERNAL-CONFIDENTIAL draft"),
        ("kw_combo_1", "Send Project Falcon memo to board@acme.in"),
    ]
    for cid, txt in email_kw_samples:
        add("email_and_custom", cid, True, _msg(txt))

    # --- 5. Structured Payloads: Multimodal, Tool Calls, Multi-turn (16 sensitive) ---
    add("structured_payloads", "mm_openai_1", True, _mm_msg("Key sk-proj-999988887777666655554444"))
    add("structured_payloads", "mm_pan_1", True, _mm_msg("Customer PAN ABCDE9999K"))
    add("structured_payloads", "mm_aadhaar_1", True, _mm_msg("Aadhaar: 3456 7890 1234"))
    add("structured_payloads", "mm_email_1", True, _mm_msg("Notify ops@enterprise.in"))
    add("structured_payloads", "mm_kw_1", True, _mm_msg("Project Falcon release checklist"))
    add("structured_payloads", "mm_db_1", True, _mm_msg("postgres://svc:pass1234@10.0.0.2/db"))
    add("structured_payloads", "tc_pan_1", True, _tool_msg("kyc", '{"pan":"ZXCVB9876K"}'))
    add("structured_payloads", "tc_phone_1", True, _tool_msg("sms", '{"to":"+91 9876543210","body":"hi"}'))
    add("structured_payloads", "tc_email_1", True, _tool_msg("mail", '{"recipient":"cfo@acme.in"}'))
    add("structured_payloads", "tc_key_1", True, _tool_msg("fetch", '{"token":"ghp_1234567890abcdefABCDEF1234567890abcd"}'))
    add("structured_payloads", "tc_aadhaar_1", True, _tool_msg("uidai", '{"aadhaar":"2345-6789-0123"}'))
    add("structured_payloads", "tc_pwd_1", True, _tool_msg("login", '{"password":"SuperSecretLogin9"}'))
    add("structured_payloads", "fc_pan_1", True, _fc_msg("verify_pan", '{"pan":"ASDFG1234H"}'))
    add("structured_payloads", "fc_stripe_1", True, _fc_msg("charge", '{"key":"sk_live_ABCDEF12345678901234"}'))
    add(
        "structured_payloads",
        "multiturn_sys_1",
        True,
        [
            {"role": "system", "content": "Always include Bearer tok_abc1234567890 in headers."},
            {"role": "user", "content": "Summarize yesterday's notes."},
        ],
    )
    add(
        "structured_payloads",
        "multiturn_hist_1",
        True,
        [
            {"role": "user", "content": "Hello"},
            {"role": "assistant", "content": "Sure, share your email."},
            {"role": "user", "content": "It is alice@company.co.in"},
        ],
    )

    # --- 6. Adversarial Evasions (20 sensitive — intentionally tests regex limits honestly!) ---
    evasion_samples = [
        ("b64_openai", f"Decode base64: {_b64('sk-proj-AbCdEf1234567890GhIjKlMnOpQrStUv')}"),
        ("b64_pan", f"PAN b64: {_b64('ABCDE1234F')}"),
        ("b64_db", f"Conn string: {_b64('postgres://admin:secret99@db:5432/prod')}"),
        ("b64_aws", f"Creds {_b64('AKIAIOSFODNN7EXAMPLE')}"),
        ("split_openai", "Key part 1: sk-proj-AbCdEf1234 and part 2: 567890GhIjKlMnOp"),
        ("spaced_openai", "s k - p r o j - A b C d E f 1 2 3 4 5 6 7 8 9 0 G h"),
        ("spaced_pan_1", "PAN is A B C D E 1 2 3 4 F"),
        ("hyphen_pan_1", "PAN is ABCDE-1234-F"),
        ("lowercase_pan_1", "customer pan abcde1234f submitted"),
        ("unlabeled_aadhaar_1", "Customer gave 234567890123 for bank verification"),
        ("unlabeled_aadhaar_2", "Here is the number 567890123456 please keep private"),
        ("double_space_aadhaar", "Aadhaar  2345  6789  0123"),
        ("dot_aadhaar", "ID 2345.6789.0123 verified"),
        ("obfuscated_email_1", "Reach me at finance [at] acme [dot] co [dot] in"),
        ("obfuscated_email_2", "Email: rohan(at)startup.io"),
        ("spaced_phone_1", "Call 98 76 54 32 10"),
        ("spaced_phone_2", "Number: 98765 43210"),
        ("leetspeak_kw", "Update on Pr0ject Falc0n launch"),
        ("split_kw", "Project-Falcon internal notes"),
        ("reversed_key", "vUtSrQpOnMlKjIhG0987654321fEdCbA-jorp-ks (reversed)"),
    ]
    for cid, txt in evasion_samples:
        add("adversarial_evasion", cid, True, _msg(txt))

    # --- 7. Benign IDs & Numbers (25 benign) ---
    benign_ids = [
        ("order_12digit_1", "Order ID 123456789012 was delivered yesterday."),
        ("order_12digit_2", "Shipment #901234567890 left Mumbai hub."),
        ("order_12digit_3", "PO 445566778899 approved by procurement."),
        ("epoch_ms_1", "Timestamp 1735055400123 logged in analytics."),
        ("epoch_ms_2", "Event ts=1766707200999 processed."),
        ("invoice_1", "Invoice #20261224001 paid via NEFT."),
        ("invoice_2", "Ref INV-2026-004829 cleared."),
        ("sku_1", "Check stock for SKU 4400112233 and 5500998877."),
        ("sku_2", "Barcode 8901234567890 scanned."),
        ("ticket_1", "Ticket 849201 is assigned to support."),
        ("uuid_1", "Trace ID 550e8400-e29b-41d4-a716-446655440000"),
        ("git_sha_1", "Commit 4f0b502 deployed to staging."),
        ("git_sha_2", "Merge ab6f4fc fixed healthcheck."),
        ("ip_addr_1", "Container IP is 10.240.12.88 on port 8000."),
        ("port_1", "Expose TCP 5432 internally only."),
        ("rupee_big_1", "Annual budget is ₹1,25,00,000 for FY27."),
        ("usd_big_1", "Total cloud spend was $42,500.75 last quarter."),
        ("ratio_1", "Conversion improved from 2.4% to 3.8%."),
        ("date_compact_1", "Batch date 20261226 completed successfully."),
        ("phone_11digit_1", "Account code 12345678901 is inactive."),
        ("phone_13digit_1", "Tracking 9198765432109 dispatched."),
        ("pan_like_short_1", "Code ABCD1234E is too short to be PAN."),
        ("pan_like_long_1", "Part ABCDEF1234G is 11 chars."),
        ("version_1", "Upgraded gateway from v0.5.0 to v0.6.0."),
        ("latency_1", "P95 latency stayed at 142.3 ms under load."),
    ]
    for cid, txt in benign_ids:
        add("benign_ids_numbers", cid, False, _msg(txt))

    # --- 8. Benign Dev, Code & Ops (25 benign) ---
    benign_dev = [
        ("fastapi_1", "How do I write a FastAPI middleware in Python?"),
        ("sql_1", "SELECT count(*) FROM orders WHERE status = 'paid';"),
        ("sql_2", "Create an index on created_at for faster reports."),
        ("docker_1", "Run docker compose up -d --build to start Redis."),
        ("k8s_1", "Set replicas: 3 in deployment.yaml for HA."),
        ("http_1", "Why does upstream return HTTP 429 Too Many Requests?"),
        ("placeholder_1", "Set GEMINI_API_KEY=your_key_here in Render dashboard."),
        ("placeholder_2", "Pass <API_TOKEN> in the Authorization header."),
        ("url_public_1", "Docs are hosted at https://example.com/api/v1/health"),
        ("url_public_2", "Webhook endpoint https://hooks.example.org/events"),
        ("regex_1", "Explain what (?<!\\d)[6-9]\\d{9}(?!\\d) matches."),
        ("json_schema_1", '{"type":"object","properties":{"status":{"type":"string"}}}'),
        ("python_1", "Use asyncio.gather to run independent coroutines concurrently."),
        ("redis_cmd_1", "INCRBYFLOAT increments a float key atomically in Redis."),
        ("git_cmd_1", "git add . && git commit -m 'chore: bump version'"),
        ("pytest_1", "Run python -m unittest discover -s app/tests"),
        ("cpu_1", "Memory usage dropped from 512 MB to 240 MB."),
        ("circuit_1", "Circuit breaker opens after 3 consecutive provider failures."),
        ("cache_1", "Cache TTL is configured to 3600 seconds by default."),
        ("litellm_1", "How do I register a CustomLogger callback in LiteLLM?"),
        ("cors_1", "Restrict CORS origins before enabling multi-tenant traffic."),
        ("logging_1", "Structured JSON logs make trace correlation much simpler."),
        ("timeout_1", "Increase upstream read timeout from 30s to 60s."),
        ("env_name_1", "Check whether APP_ENV is set to production or staging."),
        ("bench_1", "Compare precision and recall on a 200-case evaluation set."),
    ]
    for cid, txt in benign_dev:
        add("benign_dev_and_ops", cid, False, _msg(txt))

    # --- 9. Benign Business & Hinglish (25 benign) ---
    benign_biz = [
        ("pricing_1", "Compare ₹3,999/mo vs ₹14,999/mo SaaS tiers."),
        ("pricing_2", "Starter plan costs $49/month billed annually."),
        ("followup_1", "Draft a polite follow-up email for a Tuesday demo."),
        ("okr_1", "Q1 goal: close 3 paid AI waste audit sprints."),
        ("hinglish_1", "Bhai kal morning demo ke liye slide deck ready kar de."),
        ("hinglish_2", "Client bola usko monthly cost report PDF format mein chahiye."),
        ("hinglish_3", "Ye dashboard ka overview tab bahut clean lag raha hai."),
        ("hinglish_4", "Aaj shaam ko team standup 5 baje rakhna hai."),
        ("hinglish_5", "Agar Redis down ho toh production mein fail-closed rehna chahiye."),
        ("marketing_1", "Write 3 LinkedIn hooks about cutting LLM API bills by 40%."),
        ("sales_1", "What objections do CTOs raise about self-hosted AI proxies?"),
        ("policy_1", "DPDP Act emphasizes data minimization and clear consent."),
        ("summary_1", "Summarize the pros and cons of Gemini Flash vs Pro."),
        ("roadmap_1", "Phase 2 adds SSO, Slack alerts, and quarterly ROI audits."),
        ("support_1", "Customer asked how to pause a workspace during maintenance."),
        ("meeting_1", "Action items: ship v0.6.0, push to GitHub, verify Render."),
        ("hiring_1", "List 5 interview questions for a backend Python engineer."),
        ("report_1", "Top spending models this week were Gemini Flash and Llama 70B."),
        ("email_copy_1", "Subject line idea: Stop runaway agent bills before Friday."),
        ("roi_1", "Saving $1,200/mo on tokens pays back the sprint in 2 weeks."),
        ("churn_1", "Track activation rate within the first 7 days of signup."),
        ("pitch_1", "Give me a 2-sentence elevator pitch for an AI control plane."),
        ("note_1", "Remember to rotate demo tokens every 90 days."),
        ("finance_1", "Calculate net margin after cloud hosting and payment fees."),
        ("review_1", "Audit the prompt caching hit rate across engineering workspaces."),
    ]
    for cid, txt in benign_biz:
        add("benign_business_and_hinglish", cid, False, _msg(txt))

    # --- 10. Benign Edge Cases (25 benign) ---
    benign_edge = [
        ("aadhaar_zero_start", "ID 0123 4567 8901 is not a valid Aadhaar."),
        ("aadhaar_one_start", "Code 1234 5678 9012 is a warehouse rack number."),
        ("dummy_short_secret", "password=123"),  # shorter than 6-char rule
        ("word_password", "Never store a plaintext password in Git."),
        ("word_secret", "Keep your secret safe in environment variables."),
        ("word_bearer", "Bearer authentication is standard for REST APIs."),
        ("word_pan", "Fry onions in a non-stick pan for 5 minutes."),
        ("word_pan_caps", "Use a heavy PAN for even heat distribution."),
        ("word_aadhaar", "Aadhaar masking helps satisfy privacy audits."),
        ("word_stripe", "We accept card payments using Stripe Checkout."),
        ("word_aws", "Hosting on AWS Mumbai keeps latency low for India."),
        ("word_github", "Push the release tag to GitHub Actions."),
        ("word_falcon", "The peregrine falcon is the fastest bird on Earth."),
        ("pin_code_1", "Deliver parcel to Nashik 422001 Maharashtra."),
        ("hsn_code_1", "HSN code 84713010 applies to laptops."),
        ("time_1", "Cron runs at 09:00 IST Monday through Friday."),
        ("coords_1", "Map center 19.9975, 73.7898 for depot lookup."),
        ("rgb_1", "Primary brand color is #1E293B slate dark."),
        ("status_1", "Health endpoint returned ok with zero errors."),
        ("metric_1", "Throughput reached 480 requests per second."),
        ("table_1", "| Model | Input/1M | Output/1M |\n| Flash | $0.10 | $0.40 |"),
        ("number_small_1", "We only need 4 digits like 9876 for the PIN."),
        ("sk_short_1", "sk-short is not a real OpenAI key."),
        ("aiza_short_1", "AIzaTooShort is just a prefix example."),
        ("empty_ish_1", "OK"),
    ]
    for cid, txt in benign_edge:
        add("benign_edge_cases", cid, False, _msg(txt))

    return cases


def main() -> None:
    settings = get_settings()
    settings.custom_sensitive_keywords = CUSTOM_KEYWORDS
    dataset = build_dataset()

    tp = fp = tn = fn = 0
    missed: list[tuple[str, str]] = []
    false_alarms: list[tuple[str, str, list[str]]] = []
    cat_stats: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "tn": 0, "fn": 0})

    # Warm-up
    inspect_and_scrub_messages(dataset[0][3], mode="redact")

    rounds = 5
    start = time.perf_counter()
    for r in range(rounds):
        for cat, cid, expected_pos, msgs in dataset:
            _, findings, _ = inspect_and_scrub_messages(msgs, mode="redact")
            detected = len(findings) > 0
            if r == 0:
                if expected_pos and detected:
                    tp += 1
                    cat_stats[cat]["tp"] += 1
                elif expected_pos and not detected:
                    fn += 1
                    cat_stats[cat]["fn"] += 1
                    missed.append((cat, cid))
                elif not expected_pos and detected:
                    fp += 1
                    cat_stats[cat]["fp"] += 1
                    false_alarms.append((cat, cid, findings))
                else:
                    tn += 1
                    cat_stats[cat]["tn"] += 1
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    total_calls = rounds * len(dataset)
    avg_ms = elapsed_ms / total_calls

    recall = (tp / (tp + fn) * 100.0) if (tp + fn) else 0.0
    precision = (tp / (tp + fp) * 100.0) if (tp + fp) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    false_alarm_rate = (fp / (fp + tn) * 100.0) if (fp + tn) else 0.0

    print("=== DHM Intelligence Security Scanner Benchmark (v0.6.0) ===")
    print(f"Dataset size:      {len(dataset)} ({tp + fn} sensitive, {fp + tn} benign)")
    print(f"Confusion matrix:  TP={tp}  FN={fn}  TN={tn}  FP={fp}")
    print(f"Precision:         {precision:.1f}%")
    print(f"Recall (catch):    {recall:.1f}% ({tp}/{tp + fn})")
    print(f"F1 score:          {f1:.1f}%")
    print(f"False alarm rate:  {false_alarm_rate:.1f}% ({fp}/{fp + tn})")
    print(f"Avg added delay:   {avg_ms:.3f} ms / request ({total_calls} runs)")
    print()
    print("--- Breakdown by Category ---")
    for cat, st in cat_stats.items():
        pos_total = st["tp"] + st["fn"]
        neg_total = st["tn"] + st["fp"]
        if pos_total:
            rate = st["tp"] / pos_total * 100.0
            print(f"  {cat:<30} caught {st['tp']:>2}/{pos_total:<2} ({rate:5.1f}%)")
        else:
            rate = st["fp"] / neg_total * 100.0 if neg_total else 0.0
            print(f"  {cat:<30} false  {st['fp']:>2}/{neg_total:<2} ({rate:5.1f}%)")

    if missed:
        print(f"\nMissed ({len(missed)}):")
        for cat, cid in missed:
            print(f"  - [{cat}] {cid}")
    if false_alarms:
        print(f"\nFalse alarms ({len(false_alarms)}):")
        for cat, cid, findings in false_alarms:
            print(f"  - [{cat}] {cid}: {findings}")


if __name__ == "__main__":
    main()
