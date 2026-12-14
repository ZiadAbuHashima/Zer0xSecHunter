"""Ask again the decisions the run had to make by rule.

A run that loses the model half way through still finishes: every item the model
did not answer is applied by a rule and recorded in `state.skipped_decisions`.
This module spends the model's allowance on exactly those items, later, without
touching the network again - the packets are rebuilt from the state, so nothing
is re-scanned and nothing can drift from the run that produced it.

That is also the resume path for a run whose AI limit ran out (`zer0x resume`
is the same command under a friendlier name): the items recorded with reason
`ai_limit_exhausted` are the pending ones, and this module asks only them,
through the same `run_requests` the stages use - so the cache, the per-kind
quotas, the retry-then-split and the limit latch all apply here too. If the
quota is still spent, it stops cleanly with the limit reason and leaves the
remaining records in place for the next attempt. After answers are applied,
the deterministic follow-up runs (advisory matching, findings rebuild,
re-scoring), so a recovered decision reaches the report's findings, not just
its own section.

What it does not do: widen a decision, invent an answer for an item that no
longer exists in the state, or re-run a stage. It asks, applies inside the same
action enum as the first time, writes the state back and re-renders the report.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .actions import DecisionKind
from .ai import AiRequest, merge_requests, plan
from .batching import chunk_requests
from .decide import run_requests
from .interfaces import BudgetExhausted
from .report import write_report
from .runner import build_context
from .state import RunState, StateStore


@dataclass
class ReaskResult:
    asked: int = 0
    answered: int = 0
    applied: list[str] = field(default_factory=list)
    calls: int = 0
    tokens: int = 0
    still_skipped: int = 0
    skipped_reason: str = ""
    report_path: Path | None = None
    payload_path: Path | None = None

    def summary(self) -> str:
        if self.skipped_reason:
            return f"reask: {self.skipped_reason}"
        return (
            f"reask: {self.asked} item(s) asked in {self.calls} call(s), "
            f"{self.applied.__len__()} decision(s) applied, {self.still_skipped} still by rule"
        )


def _requests_for(state: RunState, wanted: set[tuple[str, str]]) -> list[AiRequest]:
    """Only the recorded items, in the planner's own order and packets.

    A skipped EXPLAIN item was opted in during the original run, so the
    re-ask honours that recorded opt-in: the profile flag is set for this
    resumed run, and the planner then produces the explain packet it
    would have produced the first time. Retired kinds (version inference,
    advisory leads, correlate) never produce a request: `plan` has no
    branch for them, so a stale record for one simply asks nothing.
    """
    kinds: list[DecisionKind] = []
    for kind in (DecisionKind(row.kind) for row in state.skipped_decisions):
        if kind not in kinds:
            kinds.append(kind)
    if DecisionKind.EXPLAIN in kinds:
        state.profile.explain_enabled = True
    requests: list[AiRequest] = []
    # Plan regardless of the spent cap: cached answers cost no call
    # and must still apply; the budget gates only fresh calls.
    for request in plan(state, kinds=kinds, max_calls=10**6):
        items: list[str] = []
        packets: list[dict] = []
        for index, (item, packet) in enumerate(zip(request.items, request.packets)):
            if (request.kind_of(index).value, item) in wanted:
                items.append(item)
                packets.append(packet)
        if items:
            requests.append(AiRequest(request.kind, items, packets))
    return merge_requests(requests)


def _deterministic_follow_up(state: RunState, store: StateStore) -> int:
    """Let recovered decisions reach the findings, not just their own section.

    The same follow-up the single-shot pass runs: newly inferred versions get
    matched against the advisory table (the correlate stage ran before they
    existed), findings are rebuilt from the enriched state (host kinds and
    promoted secrets change them), and the run is re-scored. Findings already
    present are skipped by key, so a second resume is a no-op here.
    """
    from . import cve as cve_mod
    from . import risk as risk_mod
    from .correlate import build_findings

    advisories, _label = cve_mod.load_table(feed=state.advisory_feed or None)
    cve_mod.set_active_table(advisories)
    cve_mod.correlate(state, advisories=advisories)
    known = {(f.host, f.category, tuple(f.evidence[:2])) for f in state.findings}
    added = 0
    for finding in build_findings(state):
        key = (finding.host, finding.category, tuple(finding.evidence[:2]))
        if key in known:
            continue
        known.add(key)
        state.findings.append(finding)
        store.add_finding(finding)
        added += 1
    scores = risk_mod.score_state(state)
    if scores:
        top = max(scores.values(), key=lambda s: s.total)
        store.append_event(
            "reask_rescored",
            reason=f"scored {len(scores)} host(s) after the re-ask; "
                   f"highest {top.total} ({top.band.value})",
        )
    return added


def reask(db_path: str | Path, *, ai, out_dir: str | Path | None = None,
          ai_cache: bool = True) -> ReaskResult:
    """Answer the skipped decisions of a finished run, then rewrite the report."""
    db_path = Path(db_path)
    if not db_path.is_file():
        raise FileNotFoundError(f"run database not found: {db_path}")
    workdir = Path(out_dir) if out_dir else db_path.parent
    result = ReaskResult()
    with StateStore(db_path) as store:
        state = store.load()
        if not state.skipped_decisions:
            result.skipped_reason = "nothing was skipped in this run"
            return result
        if ai is None:
            result.skipped_reason = "no model configured"
            return result

        # Cache-first even when the call cap is spent: cached answers
        # cost no call. run_requests/budget refuse only fresh calls.

        wanted = {(row.kind, row.item) for row in state.skipped_decisions}
        requests = chunk_requests(_requests_for(state, wanted))
        if not requests:
            result.skipped_reason = "the skipped items are no longer in the state"
            return result

        ctx = build_context(state=state, store=store, workdir=workdir, ai=ai, ai_cache=ai_cache)
        #: The budget is fresh, but the run is not: seed it with what the
        #: run already spent, or the resume could spend the whole cap a
        #: second time. The sync-back below is what `run_pipeline` does
        #: from the client's usage rows, here from the budget counters.
        ctx.budget.ai_calls = state.ai_calls
        ctx.budget.ai_tokens = state.ai_tokens
        tokens_before = state.ai_tokens
        try:
            outcome = run_requests(ctx, requests, state=state, stage="reask")
        except BudgetExhausted:
            result.skipped_reason = "the call cap or the token budget is already spent"
            result.still_skipped = len(state.skipped_decisions)
            store.save(state)
            return result
        state.ai_calls = ctx.budget.ai_calls
        state.ai_tokens = ctx.budget.ai_tokens
        #: Merge this resume's usage rows into the run's accounting so
        #: provider/estimate totals stay unified across resumes (point
        #: 18). Legacy runs without rows keep the budget counters.
        new_rows = [dict(row) for row in (getattr(ai, "usage", None) or [])]
        archive = getattr(ctx, "ai_usage_archive", None) or []
        for row in archive:
            if row not in new_rows:
                new_rows.append(dict(row))
        if state.ai_usage and new_rows:
            from . import calllog

            state.ai_usage = [*state.ai_usage, *new_rows]
            state.ai_usage_summary = calllog.summarise(state.ai_usage)
            state.ai_calls = int(state.ai_usage_summary["generate_calls"])
            state.ai_tokens = int(state.ai_usage_summary["charged_tokens"])
        result.calls = outcome.calls
        result.tokens = state.ai_tokens - tokens_before
        result.asked = len(outcome.asked_items)
        result.applied = list(outcome.applied)
        result.answered = len(outcome.applied)
        state.ai_recovered += result.answered
        #: Only the records the model actually answered are cleared — an
        #: item the limit or the budget stopped is still pending, and a
        #: second resume asks it again. Clearing them all used to make a
        #: failed re-ask look like a finished one.
        answered = outcome.answered_items
        state.skipped_decisions = [
            row for row in state.skipped_decisions
            if (row.kind, row.item) not in answered
        ]
        if outcome.skipped:
            result.skipped_reason = outcome.skipped
            store.append_event("reask_stopped", reason=outcome.skipped)
        if result.answered:
            added = _deterministic_follow_up(state, store)
            store.append_event(
                "reask_follow_up",
                reason=f"{result.answered} decision(s) applied, {added} finding(s) added",
            )
        result.still_skipped = len(state.skipped_decisions)
        store.save(state)
        md_path, json_path = write_report(state, workdir)
        result.report_path, result.payload_path = md_path, json_path
    return result
