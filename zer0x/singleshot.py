"""Single-shot AI mode: one conversation at the end of the run.

In the default mode the model is asked a little at a time, as each stage
reaches a question it can act on. That costs one request per phase (and, on
a free-tier key, the per-minute request limit is the first thing that bites).

`--ai-single-shot` flips the order: the deterministic pipeline runs first
with no model calls at all — host kind and crawl depth fall back to the
rule-based defaults (`crawl.worth_deep`, title/tech heuristics), tool
remedies fall back to the deterministic error table — and only after the
correlate stage, every remaining question is collected, merged and sent in
as few `generateContent` calls as will honestly hold them, ideally one.

Honesty limits, all documented and all enforced here:

  * A question cannot be asked before its evidence exists, so "one call"
    means one call *at the end*, not one call for the whole run. The
    preflight probe (1 tiny call, made before the run to check the model
    answers at all) still happens: not a decision, but counted in the
    AI budget and usage accounting like every other model call.
  * A merged prompt has a safe size: 30,000 characters / ~8,000 tokens.
    A prompt that would exceed it is split into the smallest number of
    chunks that fit, and the split is recorded on the state and in the
    report — decisions are never silently truncated to fit.
  * One call's answer also has a size: the output cap ceiling is 2,400
    tokens, and a short JSON answer costs roughly 120 tokens per item, so
    a chunk holds at most 20 items. A chunk that would need more output
    is split too.
  * Quotas, budget, cache and safety rules are unchanged: the same
    `plan()` quotas, the same 60-call / 400k-token budget, the same
    persistent cache (a cache hit costs no call), and an answer can still
    never raise a finding to confirmed, change a host's state, or change
    the scope. The sending itself is `decide.run_requests`, the same
    function the in-stage path uses.

What the deferred answers can still change: host kinds, crawl-depth
flags (recorded for the report — the crawl already happened on the rule,
it is not re-run), secret triage, and finding explanations (opt-in only,
`--explain`). After they are applied, the deterministic correlate step
runs again — advisory matching, finding rebuild, risk scoring — so the
report reflects them.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .actions import DecisionKind
from .ai import (
    FRUGAL_SKIPS,
    PRIORITY,
    AiRequest,
    merge_requests,
    plan,
)
from .batching import (
    MAX_ITEMS_PER_CALL,
    MAX_OUTPUT_TOKENS,
    MAX_PROMPT_CHARS,
    MAX_PROMPT_TOKENS,
    OUTPUT_TOKENS_PER_ITEM,
    _prompt_size,
    chunk_requests,
)
from .decide import DecisionOutcome, run_requests
from .interfaces import StageContext

#: Re-exported so callers that imported them here keep working. The
#: batching itself lives in `zer0x/batching.py` now: the in-stage path and
#: this pass share one chunker, not two competing systems.
SINGLE_SHOT_MAX_PROMPT_CHARS = MAX_PROMPT_CHARS
SINGLE_SHOT_MAX_PROMPT_TOKENS = MAX_PROMPT_TOKENS
SINGLE_SHOT_MAX_ITEMS_PER_CALL = MAX_ITEMS_PER_CALL
SINGLE_SHOT_OUTPUT_TOKENS_PER_ITEM = OUTPUT_TOKENS_PER_ITEM
SINGLE_SHOT_MAX_OUTPUT_TOKENS = MAX_OUTPUT_TOKENS


@dataclass
class SingleShotOutcome:
    """What the end-of-run conversation did."""

    calls: int = 0
    chunks: int = 0
    items: int = 0
    applied: list[str] = field(default_factory=list)
    refused: int = 0
    skipped: str = ""
    split: bool = False
    findings_added: int = 0
    advisory_matches: int = 0

    def summary(self) -> str:
        if self.skipped and not self.calls:
            return f"AI single-shot skipped: {self.skipped}"
        return (
            f"AI single-shot: {self.calls} call(s) in {self.chunks} chunk(s), "
            f"{self.items} item(s), {len(self.applied)} decision(s) applied"
            + (" (split: the prompt did not fit in one call)" if self.split else "")
        )


def single_shot_kinds(state) -> list[DecisionKind]:
    """Every decision kind the end-of-run pass may ask.

    `tool_remedy` is not one of them: a remedy answers a tool failure
    while the tool is running, and by the end of the run the tool has
    already stopped. In single-shot mode an unknown tool error ends the
    tool by rule (see `executor.Executor`), it is not re-asked later.
    A frugal run still skips the prose pass, as in the default mode, and
    EXPLAIN is opt-in (`--explain`) in single-shot mode too: a default
    single-shot run spends no calls on prose.
    """
    kinds = [kind for kind in PRIORITY if kind is not DecisionKind.TOOL_REMEDY]
    if state.profile.frugal:
        kinds = [kind for kind in kinds if kind not in FRUGAL_SKIPS]
    if not state.profile.explain_enabled:
        kinds = [kind for kind in kinds if kind is not DecisionKind.EXPLAIN]
    return kinds


def run_single_shot(ctx: StageContext) -> SingleShotOutcome:
    """Ask every remaining question in as few calls as will hold them.

    Called by `runner.run_pipeline` after the correlate stage and before
    the report stage, only in single-shot mode. The stages before it made
    no model calls; this is the run's one conversation.
    """
    from . import cve as cve_mod
    from . import risk as risk_mod
    from .correlate import build_findings

    state = ctx.state
    state.ai_single_shot = True
    outcome = SingleShotOutcome()
    requests = merge_requests(plan(state, kinds=single_shot_kinds(state)))
    if not requests:
        outcome.skipped = "no item reached the threshold for a question"
        ctx.store.append_event("ai_single_shot", reason=outcome.skipped)
        ctx.store.save(state)
        return outcome

    chunks = chunk_requests(requests, cross_phase=True)
    outcome.chunks = len(chunks)
    outcome.items = sum(len(chunk.items) for chunk in chunks)
    outcome.split = len(chunks) > 1
    result: DecisionOutcome = run_requests(ctx, chunks, state=state, stage="single_shot")
    outcome.calls = result.calls
    outcome.applied = list(result.applied)
    outcome.refused = result.refused
    outcome.skipped = result.skipped
    state.ai_single_shot_calls = result.calls
    state.ai_single_shot_chunks = len(chunks)
    state.ai_single_shot_split = outcome.split
    state.ai_single_shot_items = outcome.items
    ctx.store.append_event("ai_single_shot", reason=outcome.summary())

    #: Deterministic follow-up, so the deferred answers reach the report.
    #: Advisory matching runs again against the table (or --feed), findings
    #: are rebuilt from the enriched state (host kinds and promoted secrets
    #: change them), and the run is re-scored.
    advisories, label = cve_mod.load_table(feed=state.advisory_feed or None)
    cve_mod.set_active_table(advisories)
    outcome.advisory_matches = cve_mod.correlate(state, advisories=advisories)
    known = {(f.host, f.category, tuple(f.evidence[:2])) for f in state.findings}
    for finding in build_findings(state):
        key = (finding.host, finding.category, tuple(finding.evidence[:2]))
        if key in known:
            continue
        known.add(key)
        state.findings.append(finding)
        ctx.store.add_finding(finding)
        outcome.findings_added += 1
    scores = risk_mod.score_state(state)
    if scores:
        top = max(scores.values(), key=lambda s: s.total)
        ctx.store.append_event(
            "ai_single_shot_rescored",
            reason=f"scored {len(scores)} host(s) after the single-shot pass; "
                   f"highest {top.total} ({top.band.value})",
        )
    ctx.store.save(state)
    return outcome
