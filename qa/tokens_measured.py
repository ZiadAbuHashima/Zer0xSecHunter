"""Measure what the model costs: a real run, then the worst case, priced exactly.

Two numbers, both measurements:

  1. **The run that actually happened.** `self-test` against the loopback
     fixture, through the real `GeminiClient` (its transport points at the local
     stub). Every call left a row with the prompt characters and the counted
     tokens; `state.ai_tokens` is the charged sum (input estimate +
     output reserve per call, preflight included).
  2. **The worst case the quotas allow.** 44 calls, each carrying the largest
     packet the code will build (3000 characters) and the largest batch its
     quota allows. The prompt for each one is built by the real client and
     counted by the same counter. Nothing is sent. (Was 54 before the senior
     review retired version inference, advisory leads and correlate as model
     decisions; a default run plans at most 36, explain off.)

The counter is named in the output, so a heuristic can never be read as a
measurement.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from zer0x import tokens as tokencount
from zer0x.actions import DecisionKind
from zer0x.ai import (
    MAX_PACKET_CHARS,
    QUOTAS,
    AiQuestion,
    AiRequest,
    build_packet,
    worst_case_calls,
)
from zer0x.apikey import ApiConfig
from zer0x.runner import GeminiClient
from zer0x.selftest import run_self_test

QUESTION = {
    DecisionKind.SECRET_TRIAGE: AiQuestion.SECRET_TRIAGE,
    DecisionKind.RESULT_REALITY: AiQuestion.RESULT_REALITY,
    DecisionKind.HOST_KIND: AiQuestion.HOST_KIND,
    DecisionKind.DEEP_CRAWL: AiQuestion.DEEP_CRAWL,
    DecisionKind.EXPLAIN: AiQuestion.EXPLAIN,
    DecisionKind.TOOL_REMEDY: AiQuestion.RESULT_REALITY,
}


def measure_a_real_run(out: Path) -> dict:
    result = run_self_test(out)
    state = result.state
    per_kind: dict[str, dict] = {}
    for row in state.ai_usage:
        bucket = per_kind.setdefault(
            row["kind"], {"calls": 0, "items": 0, "chars": 0, "tokens": 0}
        )
        bucket["calls"] += 1
        bucket["items"] += int(row.get("items", 0))
        bucket["chars"] += int(row.get("prompt_chars", 0))
        bucket["tokens"] += int(row.get("charged_tokens", 0))
    return {
        "calls": state.ai_calls,
        "tokens": state.ai_tokens,
        "counter": state.ai_token_counter,
        "per_kind": per_kind,
        "totals": result.state.host_counts(),
    }


def measure_the_worst_case() -> dict:
    config = ApiConfig.create(api_key="q" * 20, model="gemini-3.5-flash-lite", source="qa")
    client = GeminiClient(config, transport=lambda url, payload: {"candidates": []})
    rows: list[dict] = []
    total_tokens = 0
    total_chars = 0
    old_accounting = 0
    for kind, quota in QUOTAS.items():
        for call in range(quota.max_calls):
            packets = [
                build_packet(
                    QUESTION[kind],
                    host=f"host-{index}.example.com",
                    summary="a" * 600,
                    evidence=[f"evidence line {index} " + "b" * 280] * 12,
                )
                for index in range(quota.batch)
            ]
            request = AiRequest(kind, [f"item-{i}" for i in range(quota.batch)], packets)
            priced = client.price(request)
            total_tokens += priced
            total_chars += sum(len(str(p)) for p in packets)
            old_accounting += sum(int(p.get("bytes", 0)) for p in packets)
            rows.append(
                {
                    "kind": kind.value,
                    "call": call + 1,
                    "items": quota.batch,
                    "packet_chars": sum(p["chars"] for p in packets),
                    "charged_tokens": priced,
                }
            )
    return {
        "calls": len(rows),
        "tokens": total_tokens,
        "counter": tokencount.counter_name(),
        "old_accounting_would_have_charged": old_accounting,
        "packet_chars": total_chars,
        "max_packet_chars": MAX_PACKET_CHARS,
        "per_call_avg_tokens": round(total_tokens / len(rows), 1),
        "largest_call": max(rows, key=lambda r: r["charged_tokens"]),
        "rows": rows,
    }


def main() -> int:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp/qa-tokens")
    out.mkdir(parents=True, exist_ok=True)
    real = measure_a_real_run(out / "run")
    worst = measure_the_worst_case()
    summary = {
        "counter": tokencount.counter_name(),
        "caps": {"max_ai_calls": 60, "max_ai_tokens": 400_000},
        "real_run": real,
        "worst_case": worst,
        "worst_case_calls_allowed": worst_case_calls(),
    }
    path = out / "tokens.json"
    path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "worst_case"}, indent=2)[:4000])
    print("worst case:", json.dumps({k: v for k, v in worst.items() if k != "rows"}, indent=2))
    print("written:", path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
