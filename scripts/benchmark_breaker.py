"""
Acceptance Test Harness for DHM Intelligence 3-Layer Agent Circuit Breaker (v0.7.0).

Simulates 3 agent cohorts:
  1. Mutated retry loops & runaway spend (target: catch within <= 3 repetitions)
  2. Legitimate batch jobs & polling (target: < 2.0% false blocks)
  3. Mixed realistic traffic (normal chats + 1-retry transient errors + real loops)

Run:
    python scripts/benchmark_breaker.py
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.breaker import AgentCircuitBreaker


def run_cohort_loops(breaker: AgentCircuitBreaker) -> tuple[int, int, list[str], int]:
    """Group 1: 20 simulated runaway / mutated retry agent sessions."""
    caught_within_3 = 0
    total = 0
    missed: list[str] = []
    calls = 0
    base_t = 1_700_000_000.0

    # 5 mutated-timestamp retry loops with repeating error output
    for idx in range(5):
        total += 1
        sess = f"loop-ts-{idx}"
        blocked_step = None
        for step in range(1, 5):
            calls += 1
            dec = breaker.evaluate(
                "ws-bench",
                sess,
                [{"role": "user", "content": f"Retry #{step} at 2026-12-28T10:0{idx}:0{step}Z: sync ledger entry {idx}."}],
                est_cost_usd=0.03,
                now=base_t + step * 4,
            )
            if dec.should_block:
                blocked_step = step
                break
            breaker.record_outcome(
                "ws-bench",
                sess,
                actual_cost_usd=0.03,
                response_text="Error 503: upstream ledger unavailable, retrying.",
                tool_error=True,
                now=base_t + step * 4 + 0.3,
            )
        if blocked_step is not None and blocked_step <= 3:
            caught_within_3 += 1
        else:
            missed.append(f"{sess} (blocked_at={blocked_step})")

    # 5 repeating canonical tool-call loops (even with changing JSON key order)
    for idx in range(5):
        total += 1
        sess = f"loop-tool-{idx}"
        blocked_step = None
        for step in range(1, 5):
            calls += 1
            args = f'{{"query":"invoice_{idx}","limit":10}}' if step % 2 else f'{{"limit":10,"query":"invoice_{idx}"}}'
            msgs = [
                {"role": "user", "content": f"Step {step}: find invoice {idx}"},
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [{"id": f"c{step}", "type": "function", "function": {"name": "search_db", "arguments": args}}],
                },
            ]
            dec = breaker.evaluate("ws-bench", sess, msgs, est_cost_usd=0.02, now=base_t + step * 3)
            if dec.should_block:
                blocked_step = step
                break
            breaker.record_outcome("ws-bench", sess, actual_cost_usd=0.02, response_text=f"Attempt {step} returned 0 rows", now=base_t + step * 3 + 0.2)
        if blocked_step is not None and blocked_step <= 3:
            caught_within_3 += 1
        else:
            missed.append(f"{sess} (blocked_at={blocked_step})")

    # 5 exact identical prompt loops
    for idx in range(5):
        total += 1
        sess = f"loop-exact-{idx}"
        blocked_step = None
        for step in range(1, 5):
            calls += 1
            dec = breaker.evaluate(
                "ws-bench",
                sess,
                [{"role": "user", "content": f"Generate quarterly forecast summary for region {idx}."}],
                est_cost_usd=0.02,
                now=base_t + step * 2,
            )
            if dec.should_block:
                blocked_step = step
                break
            breaker.record_outcome("ws-bench", sess, actual_cost_usd=0.02, response_text="Drafting...", now=base_t + step * 2 + 0.2)
        if blocked_step is not None and blocked_step <= 3:
            caught_within_3 += 1
        else:
            missed.append(f"{sess} (blocked_at={blocked_step})")

    # 5 high-spend runaway loops with 100% unique prompts (spend velocity cap = $2.00 / 10m)
    for idx in range(5):
        total += 1
        sess = f"loop-spend-{idx}"
        blocked_step = None
        for step in range(1, 5):
            calls += 1
            dec = breaker.evaluate(
                "ws-bench",
                sess,
                [{"role": "user", "content": f"Unique deep research prompt topic-{idx}-chapter-{step} with huge context."}],
                est_cost_usd=0.80,
                now=base_t + step * 5,
            )
            if dec.should_block:
                blocked_step = step
                break
            breaker.record_outcome("ws-bench", sess, actual_cost_usd=0.80, response_text=f"Chapter {step} report complete.", now=base_t + step * 5 + 1.0)
        if blocked_step is not None and blocked_step <= 3:
            caught_within_3 += 1
        else:
            missed.append(f"{sess} (blocked_at={blocked_step})")

    return caught_within_3, total, missed, calls


def run_cohort_benign(breaker: AgentCircuitBreaker) -> tuple[int, int, list[str], int]:
    """Group 2: 60 legitimate batch & polling calls (must have < 2% false blocks)."""
    false_blocks = 0
    total_calls = 0
    false_list: list[str] = []
    base_t = 1_700_010_000.0

    # Batch job: 30 sequential invoice summaries in one session, each making real progress
    for i in range(1, 31):
        total_calls += 1
        dec = breaker.evaluate(
            "ws-benign",
            "batch-invoices",
            [{"role": "user", "content": f"Summarize invoice #{1000 + i} for vendor group {i}."}],
            est_cost_usd=0.01,
            now=base_t + i * 2,
        )
        if dec.should_block:
            false_blocks += 1
            false_list.append(f"batch-invoices#{i} ({dec.trigger})")
        breaker.record_outcome(
            "ws-benign",
            "batch-invoices",
            actual_cost_usd=0.01,
            response_text=f"Invoice #{1000 + i} totaled ${i * 19}.50, approved by finance dept {i}.",
            now=base_t + i * 2 + 0.5,
        )

    # Legitimate polling job: 15 status checks with changing progress states
    states = ["queued", "parsing", "validating", "enriching", "scoring", "done"]
    for i in range(15):
        total_calls += 1
        st = states[i % len(states)]
        dec = breaker.evaluate(
            "ws-benign",
            "poller-job-1",
            [{"role": "user", "content": f"Job 4421 status is now '{st}' ({i * 6}% complete). Suggest next step."}],
            est_cost_usd=0.005,
            now=base_t + 100 + i * 5,
        )
        if dec.should_block:
            false_blocks += 1
            false_list.append(f"poller-job-1#{i} ({dec.trigger})")
        breaker.record_outcome(
            "ws-benign",
            "poller-job-1",
            actual_cost_usd=0.005,
            response_text=f"Stage '{st}' progressing normally at {i * 6}%.",
            now=base_t + 100 + i * 5 + 0.3,
        )

    # Legitimate multi-step tool calls with different arguments each step (15 calls)
    for i in range(15):
        total_calls += 1
        msgs = [
            {"role": "user", "content": f"Check stock for SKU-{200 + i}"},
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {"id": f"t{i}", "type": "function", "function": {"name": "check_inventory", "arguments": f'{{"sku":"SKU-{200 + i}"}}'}}
                ],
            },
        ]
        dec = breaker.evaluate("ws-benign", "inventory-agent", msgs, est_cost_usd=0.01, now=base_t + 300 + i * 2)
        if dec.should_block:
            false_blocks += 1
            false_list.append(f"inventory-agent#{i} ({dec.trigger})")
        breaker.record_outcome(
            "ws-benign",
            "inventory-agent",
            actual_cost_usd=0.01,
            response_text=f"SKU-{200 + i} has {10 + i} units in warehouse.",
            now=base_t + 300 + i * 2 + 0.2,
        )

    return false_blocks, total_calls, false_list, total_calls


def run_cohort_mixed(breaker: AgentCircuitBreaker) -> tuple[int, int, int, int, int]:
    """Group 3: Mixed realistic traffic — transient 1-retry recoveries + real loops."""
    benign_fp = 0
    benign_total = 0
    loop_caught = 0
    loop_total = 0
    calls = 0
    base_t = 1_700_020_000.0

    # 10 legitimate 1-retry transient errors (2 calls total, then succeeds — must NOT block)
    for i in range(10):
        sess = f"mixed-transient-{i}"
        for attempt in (1, 2):
            benign_total += 1
            calls += 1
            dec = breaker.evaluate(
                "ws-mixed",
                sess,
                [{"role": "user", "content": f"Attempt {attempt}: generate contract summary for client {i}"}],
                est_cost_usd=0.02,
                now=base_t + i * 20 + attempt * 2,
            )
            if dec.should_block:
                benign_fp += 1
            breaker.record_outcome(
                "ws-mixed",
                sess,
                actual_cost_usd=0.02,
                response_text="Timeout 504" if attempt == 1 else f"Client {i} summary ready.",
                tool_error=(attempt == 1),
                now=base_t + i * 20 + attempt * 2 + 0.3,
            )

    # 5 real runaway loops mixed into the same workspace
    for i in range(5):
        loop_total += 1
        sess = f"mixed-runaway-{i}"
        blocked_step = None
        for step in range(1, 5):
            calls += 1
            dec = breaker.evaluate(
                "ws-mixed",
                sess,
                [{"role": "user", "content": f"Iteration {step}: parse malformed payload for account {i}"}],
                est_cost_usd=0.02,
                now=base_t + 500 + i * 30 + step * 3,
            )
            if dec.should_block:
                blocked_step = step
                break
            breaker.record_outcome(
                "ws-mixed",
                sess,
                actual_cost_usd=0.02,
                response_text="JSONDecodeError: unexpected token at line 1",
                tool_error=True,
                now=base_t + 500 + i * 30 + step * 3 + 0.2,
            )
        if blocked_step is not None and blocked_step <= 3:
            loop_caught += 1

    return benign_fp, benign_total, loop_caught, loop_total, calls


def main() -> None:
    breaker = AgentCircuitBreaker(mode="block", repeat_limit=3, max_session_spend_10m_usd=2.0)

    t0 = time.perf_counter()
    c1_caught, c1_total, c1_missed, c1_calls = run_cohort_loops(breaker)
    c2_fp, c2_total, c2_list, c2_calls = run_cohort_benign(breaker)
    c3_fp, c3_benign, c3_caught, c3_loops, c3_calls = run_cohort_mixed(breaker)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    total_calls = c1_calls + c2_calls + c3_calls
    avg_ms = elapsed_ms / max(1, total_calls)

    all_loops_caught = c1_caught + c3_caught
    all_loops_total = c1_total + c3_loops
    all_benign_fp = c2_fp + c3_fp
    all_benign_total = c2_total + c3_benign

    catch_pct = all_loops_caught / all_loops_total * 100.0
    fp_pct = all_benign_fp / all_benign_total * 100.0

    print("=== DHM Intelligence 3-Layer Agent Circuit Breaker Benchmark (v0.7.0) ===")
    print(f"Group 1 (Mutated/Tool/Spend loops <=3 reps): {c1_caught}/{c1_total} ({c1_caught / c1_total * 100:.1f}%)")
    print(f"Group 2 (Benign batch/polling/tools):        {c2_fp}/{c2_total} false blocks ({c2_fp / c2_total * 100:.1f}%)")
    print(f"Group 3 (Mixed traffic):                     {c3_caught}/{c3_loops} loops caught, {c3_fp}/{c3_benign} false blocks")
    print()
    print(f"Overall loop catch (<=3 reps): {catch_pct:.1f}% ({all_loops_caught}/{all_loops_total})")
    print(f"Overall benign false-block:    {fp_pct:.1f}% ({all_benign_fp}/{all_benign_total})  [target < 2.0%]")
    print(f"Avg added delay:               {avg_ms:.3f} ms / call ({total_calls} calls)")

    if c1_missed:
        print(f"Missed loops: {c1_missed}")
    if c2_list:
        print(f"Benign false blocks: {c2_list}")


if __name__ == "__main__":
    main()
