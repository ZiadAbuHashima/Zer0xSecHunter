"""What a run will cost in model calls, before it starts.

The arithmetic uses the batching the code actually does: each decision kind has a
quota (batch size, max calls) and the plan chunks candidates by that batch. What
is an assumption is the number of candidates a host produces, and those
assumptions are named here so the operator can judge the estimate instead of
trusting it. After a run, the report has the measured number.
"""

from __future__ import annotations

from math import ceil

from .actions import DecisionKind
from .ai import PRIORITY, QUOTAS

#: How many questions one host produces, per kind. A model, named as one.
#: Retired kinds (version inference, advisory leads, correlate) produce
#: zero questions now: versions are extracted deterministically, CVEs come
#: from the local table / searchsploit, and grouping is deterministic.
PER_HOST: dict[DecisionKind, float] = {
    DecisionKind.HOST_KIND: 1.0,          # every answering host is asked once
    DecisionKind.DEEP_CRAWL: 0.5,         # the ambiguous band, not every host
}

#: Candidates a bundle produces for the secret questions.
PER_JS_ASSET: dict[DecisionKind, float] = {
    DecisionKind.SECRET_TRIAGE: 20.0,
}

#: Kinds that cost at most one call on a run that reaches them.
#: EXPLAIN is in here but only counts when `explain=True` (opt-in).
FLAT: dict[DecisionKind, int] = {
    DecisionKind.RESULT_REALITY: 1,
    DecisionKind.EXPLAIN: 1,
    DecisionKind.TOOL_REMEDY: 1,
    # v1.12 bounded kinds: at most one planned call each; API +
    # parameter merge into one sent call (see ai.PHASES), so the
    # three together add at most 3 sent calls to a default run.
    DecisionKind.JS_LOGIC_REVIEW: 1,
    DecisionKind.API_SURFACE_REVIEW: 1,
    DecisionKind.PARAMETER_RISK: 1,
    DecisionKind.SCENARIO_CORRELATION: 1,
}

#: A frugal run asks bigger batches and skips prose + scenario.
FRUGAL_BATCH_FACTOR = 3
FRUGAL_SKIPS = (DecisionKind.EXPLAIN, DecisionKind.SCENARIO_CORRELATION)


def estimate_calls(hosts: int, *, js_assets: int = 0, frugal: bool = False,
                   explain: bool = False) -> dict:
    rows: list[dict] = []
    low_total = high_total = 0
    for kind in PRIORITY:
        quota = QUOTAS[kind]
        if frugal and kind in FRUGAL_SKIPS:
            rows.append({"kind": kind.value, "candidates": 0, "batch": 0, "low": 0, "high": 0,
                         "note": "skipped by the frugal profile"})
            continue
        if kind is DecisionKind.EXPLAIN and not explain:
            rows.append({"kind": kind.value, "candidates": 0, "batch": 0, "low": 0, "high": 0,
                         "note": "opt-in only (--explain); off by default"})
            continue
        if kind in PER_HOST:
            candidates = hosts * PER_HOST[kind]
        elif kind in PER_JS_ASSET:
            candidates = js_assets * PER_JS_ASSET[kind]
        elif kind in FLAT:
            candidates = float(FLAT[kind])
        else:
            candidates = 0.0
        from .ai import BOUNDED_KINDS

        batch = quota.batch * (
            FRUGAL_BATCH_FACTOR
            if frugal and kind not in BOUNDED_KINDS else 1)
        # chunk_requests also splits by prompt size/output: at most
        # MAX_ITEMS_PER_CALL items and ~MAX_PROMPT_CHARS per call.
        # Model an average packet so the estimate cannot promise
        # fewer calls than chunking will actually send.
        from .batching import MAX_ITEMS_PER_CALL, MAX_PROMPT_CHARS
        avg_packet_chars = 900
        by_size = max(1, (MAX_PROMPT_CHARS - 2000) // avg_packet_chars)
        batch = min(batch, MAX_ITEMS_PER_CALL, by_size)
        high = min(quota.max_calls, ceil(candidates / batch)) if candidates else 0
        low = min(high, ceil(candidates * 0.5 / batch)) if candidates else 0
        low_total += low
        high_total += high
        rows.append({"kind": kind.value, "candidates": round(candidates, 1), "batch": batch,
                     "low": low, "high": high, "note": ""})
    #: Calls are spent per request, so kinds asked at the same moment share one.
    from .ai import merged_calls

    per_kind_low = {DecisionKind(row["kind"]): row["low"] for row in rows}
    per_kind_high = {DecisionKind(row["kind"]): row["high"] for row in rows}
    return {
        "hosts": hosts,
        "js_assets": js_assets,
        "frugal": frugal,
        "rows": rows,
        "low": low_total,
        "high": high_total,
        "merged_low": merged_calls(per_kind_low),
        "merged_high": merged_calls(per_kind_high),
        "hard_cap": sum(q.max_calls for q in QUOTAS.values()),
    }


def render(estimate: dict) -> list[str]:
    lines = [
        f"model calls for {estimate['hosts']} host(s)"
        + (f", {estimate['js_assets']} bundle(s)" if estimate["js_assets"] else "")
        + (" [frugal]" if estimate["frugal"] else "")
        + (
            f": about {estimate['merged_low']}-{estimate['merged_high']} calls with the kinds merged "
            f"({estimate['low']}-{estimate['high']} if each kind were its own call, "
            f"hard cap {estimate['hard_cap']})"
            if "merged_high" in estimate
            else f": about {estimate['low']}-{estimate['high']} calls (hard cap {estimate['hard_cap']})"
        ),
        "",
        "| kind | candidates | batch | calls |",
        "| --- | --- | --- | --- |",
    ]
    for row in estimate["rows"]:
        calls = f"{row['low']}-{row['high']}" if row["low"] != row["high"] else str(row["high"])
        lines.append(f"| {row['kind']} | {row['candidates']} | {row['batch']} | {calls} |")
    lines.append("")
    lines.append(
        "> Candidate counts are a model: one question per answering host for host_kind, "
        "and chunking by prompt size/output (max items per call, modelled average "
        "packet) is included in the batch sizes above. "
        "half of that for deep_crawl, and so on. The batching and the caps are the code's own. "
        "The measured number after a run is in the report."
    )
    return lines


def render_short(estimate: dict) -> str:
    """One line for a normal run; the full table is --verbose/--estimate-only."""
    low = estimate.get("merged_low", estimate["low"])
    high = estimate.get("merged_high", estimate["high"])
    return (f"[ai] ~{low}-{high} model calls expected "
            f"(hard cap {estimate['hard_cap']}) — --verbose for the table")
