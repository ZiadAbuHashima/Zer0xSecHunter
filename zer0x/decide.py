"""Running the model decisions: charge first, ask once, apply inside the enum.

The widening from the last round gave the AI more questions to answer. This
module is the only path that actually asks them, and it keeps the three things
that were promised:

  * every call is counted before it is sent (`budget.take_ai`), and a call that
    would break the cap is not sent at all;
  * the quota per decision kind still applies (`ai.QUOTAS`), so widening the
    surface did not widen the bill;
  * an answer outside its decision's action set is discarded by `apply_answer`,
    never coerced into something legal.

A stage that is not ready to act on an answer must not ask. That is why the
caller names the kinds it wants instead of asking for "everything".

Batching: `run_decisions` plans, merges kinds asked together
(`merge_requests`), and then chunks the merged calls by honest size
(`batching.chunk_requests`) — one call per stage when the merged prompt
fits in 30,000 characters, a split only when it would not. The single-shot
pass (`zer0x/singleshot.py`) uses the same chain with every kind planned
at the end, so there is one batching system, not two.

A call whose answer fails validation is retried once with the same batch,
then split in half and each half re-asked. The split bottoms out at single
items: a bad batch degrades to smaller batches, never to silence, and an
item that still has no answer is recorded as skipped (retryable via
`zer0x reask`), never dropped.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .actions import DecisionKind
from .ai import AiRequest, is_limit_error, merge_requests, plan, price_request
from .batching import chunk_requests, split_request
from .interfaces import BudgetExhausted, StageContext
from .state import SkippedDecision


@dataclass
class DecisionOutcome:
    calls: int = 0
    applied: list[str] = field(default_factory=list)
    refused: int = 0
    skipped: str = ""
    #: Distinct items actually sent to the client in this call (a retry
    #: does not count twice), and items that got an answer back (applied
    #: or refused). `zer0x reask` uses them to clear exactly the records
    #: it answered, and to report how much was asked.
    asked_items: set[tuple[str, str]] = field(default_factory=set)
    answered_items: set[tuple[str, str]] = field(default_factory=set)

    def summary(self) -> str:
        if self.skipped:
            return f"AI skipped: {self.skipped}"
        return f"AI {self.calls} call(s), {len(self.applied)} decision(s) applied"


def _record_skipped(state, request: AiRequest, *, reason: str, store=None) -> None:
    """Keep the item, not only the count: a skipped decision can be asked again.

    The packet is not stored - it is rebuilt from the state when the item is
    re-asked, so the record stays small and cannot drift from the run.
    """
    seen = {(row.kind, row.item) for row in state.skipped_decisions}
    for index, item in enumerate(request.items):
        kind = request.kind_of(index).value
        if (kind, item) in seen:
            continue
        state.skipped_decisions.append(SkippedDecision(kind=kind, item=item, reason=reason))
        seen.add((kind, item))
    #: Written through to the run file now, not at the end: a run that is killed
    #: after this point must still be able to say what it never asked.
    if store is not None:
        save = getattr(store, "save", None)
        if callable(save):
            save(state)


def _request_model(client, request: AiRequest) -> str:
    """The model that will answer this request, for the cache key.

    A client without routing (the offline stand-in, a test stub) answers
    "": its answers are keyed without a model, which is honest — they
    came from no model at all.
    """
    model_for = getattr(client, "model_for", None)
    if not callable(model_for):
        return ""
    try:
        return str(model_for(request) or "")
    except Exception:
        return ""


def run_decisions(
    ctx: StageContext,
    kinds: list[DecisionKind] | tuple[DecisionKind, ...],
    *,
    state=None,
) -> DecisionOutcome:
    """Ask the model only the decisions named here, inside every cap."""
    state = state or ctx.state
    #: Several kinds asked at the same moment go in one call: the allowance is
    #: spent per request, and every item still carries its own kind so the
    #: answer is validated against that kind's action set on the way back.
    #: The merged calls are then chunked by honest size: one call per stage
    #: when the prompt fits, a split only when it would not.
    requests = chunk_requests(merge_requests(plan(state, kinds=kinds)))
    if not requests:
        outcome = DecisionOutcome()
        outcome.skipped = "no item reached the threshold for a question"
        return outcome
    return run_requests(ctx, requests, state=state)


def _send_request(
    ctx: StageContext,
    request: AiRequest,
    state,
    outcome: DecisionOutcome,
    cache,
    applied_keys: set,
) -> tuple[str, str, bool]:
    """Send one request and apply its answers.

    Returns (status, reason, retryable): "sent" when the call went out
    (even if some answers were refused), "budget" when the run could not
    pay for it, "model_error" when the client raised, "parse_error" when
    the answer was not usable JSON. Only "sent" applies anything; the
    caller decides whether a failure is retried, split, or recorded as
    skipped. `retryable` is True for a failure a smaller batch might fix
    (bad JSON, an answer truncated at the output cap), False for the rest.
    """
    from .ai import apply_answer
    from .aicache import cache_key

    client = getattr(ctx, "ai", None)
    model = _request_model(client, request)
    label = "+".join(kind.value for kind in request.kinds)

    def _persist() -> None:
        """Write back what the decisions just changed.

        Model answers mutate the in-memory state only (see `state.save`).
        Without this, a promoted secret or a host kind would appear in the
        in-memory report and vanish from `run.db`. A failed write is
        recorded, not fatal: the run still finishes from memory.
        """
        save = getattr(getattr(ctx, "store", None), "save", None)
        if not callable(save):
            return
        try:
            save(state)
        except Exception as exc:  # noqa: BLE001 — bookkeeping must not kill a run
            ctx.store.append_event("state_save_failed", reason=f"{type(exc).__name__}: {exc}")

    #: The same question about the same evidence is asked once, ever: the
    #: persistent cache (`zer0x/aicache.py`, `ai-cache.json` in the workdir)
    #: is keyed on model + schema + kind + item + packet hash, so a re-run
    #: — or a later run against the same target — reuses the answer instead
    #: of re-paying for it. A cache hit costs no call and no tokens.
    #: `ctx.ai_cache` is None when the operator passed `--no-ai-cache`.
    reusable: list[tuple[DecisionKind, str, dict]] = []
    fresh_items: list[str] = []
    fresh_packets: list[dict] = []
    fresh_kinds: list[DecisionKind] = []
    for index, (item, packet) in enumerate(zip(request.items, request.packets)):
        kind = request.kind_of(index)
        key = cache_key(kind.value, item, packet, model=model)
        answer = cache.get(key) if cache is not None else None
        if answer is not None:
            reusable.append((kind, item, answer))
        else:
            fresh_items.append(item)
            fresh_packets.append(packet)
            fresh_kinds.append(kind)
    for kind, item, answer in reusable:
        #: A retry re-runs this loop for the same request: an answer
        #: already applied once must not be applied again (an advisory
        #: lead, for one, appends on every application). The set lives
        #: on the caller, across attempts.
        if (kind.value, item) in applied_keys:
            continue
        action = apply_answer(state, kind, item, answer)
        if answer:
            outcome.answered_items.add((kind.value, item))
        if action:
            applied_keys.add((kind.value, item))
            outcome.applied.append(f"{kind.value}:{action} (cached)")
    if not fresh_items:
        ctx.store.append_event(
            "ai_cached",
            reason=f"{label}: {len(reusable)} item(s) answered from the run cache",
        )
        _persist()
        return "sent", "", False
    request = AiRequest(request.kind, fresh_items, fresh_packets, item_kinds=fresh_kinds)
    try:
        ctx.budget.take_ai(price_request(client, request))
    except BudgetExhausted:
        return "budget", "budget exhausted", False
    #: The call is paid for, so the items count as asked even if the
    #: client then fails: a retry of the same items does not count twice
    #: (the set), and `zer0x reask` can tell asked from never-sent.
    outcome.asked_items.update(
        (request.kind_of(index).value, item) for index, item in enumerate(request.items)
    )
    outcome.calls += 1
    try:
        answers = client.decide(request)
    except Exception as exc:  # a model failure never stops the run
        if is_limit_error(exc):
            #: The provider's allowance is spent. Retrying inside this
            #: run only burns the backoff sleeps, because the allowance
            #: comes back at the provider's reset (RPD resets midnight
            #: Pacific), not by asking again — and `_post_json` already
            #: retried the 429 twice. The caller latches the run to the
            #: offline client and records every unanswered item as
            #: pending for `zer0x reask`, so the status is "limit", not
            #: a generic model error.
            reason = (
                f"ai_limit_exhausted: {type(exc).__name__}: {exc} — "
                f"resume with `zer0x reask {ctx.workdir}/run.db` when the quota is back"
            )
            return "limit", reason, False
        reason = f"model error ({type(exc).__name__})"
        retryable = "truncated at the output cap" in str(exc)
        return "model_error", reason, retryable
    #: A model that did not return JSON lost the whole call: the caller
    #: records every item as skipped with the reason, so `zer0x reask`
    #: can retry it.
    parse_error = getattr(client, "last_parse_error", "") or ""
    if parse_error:
        return "parse_error", parse_error, True
    state.ai_used = True
    for index, (item, answer) in enumerate(zip(request.items, answers or [])):
        kind = request.kind_of(index)
        #: The answers are positional: an object that carries an `index`
        #: for another item is not this item's answer, whatever it says.
        if (
            isinstance(answer, dict)
            and isinstance(answer.get("index"), int)
            and answer["index"] != index
        ):
            answer = {}
        action = apply_answer(state, kind, item, answer or {})
        if answer:
            outcome.answered_items.add((kind.value, item))
        if action:
            applied_keys.add((kind.value, item))
            outcome.applied.append(f"{kind.value}:{action}")
            #: Only an answer that was actually applied is worth caching:
            #: a refused answer is not a decision, and reusing it would
            #: only repeat the refusal.
            if cache is not None:
                cache.put(cache_key(kind.value, item, request.packets[index], model=model), answer)
        elif answer:
            outcome.refused += 1
    #: An item the client answered with nothing has no decision: a rule
    #: cannot infer a version or write prose, and the offline stand-in
    #: says so with `{}`. Before this, that item simply vanished — it was
    #: never recorded, so `zer0x reask` could never ask it. It is now
    #: recorded as pending, with the reason saying why: the limit ran out
    #: (ask again later), or the run had no model at all (ask later once
    #: a key is configured). An item the live model answered with `{}`
    #: is a refusal, not a pending item: it was asked, and the answer
    #: was "nothing", so it stays refused.
    unanswered = [index for index, answer in enumerate(answers or []) if not answer]
    unanswered.extend(range(len(answers or []), len(request.items)))
    if unanswered:
        if getattr(ctx, "ai_limit_hit", False):
            reason = (
                "ai_limit_exhausted: the limit ran out before this item was answered — "
                f"resume with `zer0x reask {ctx.workdir}/run.db` when the quota is back"
            )
        elif model == "offline":
            reason = (
                "no model in this run (offline) — ask later with "
                f"`zer0x reask {ctx.workdir}/run.db` once a key is configured"
            )
        else:
            reason = ""
        if reason:
            missing = AiRequest(
                request.kind,
                [request.items[i] for i in unanswered],
                [request.packets[i] for i in unanswered],
                item_kinds=[request.kind_of(i) for i in unanswered],
            )
            _record_skipped(state, missing, reason=reason, store=ctx.store)
        elif len(answers or []) < len(request.items):
            #: An answer list shorter than the request loses only its tail.
            tail = AiRequest(request.kind, request.items[len(answers or []):],
                             request.packets[len(answers or []):],
                             item_kinds=request.item_kinds[len(answers or []):]
                             if request.item_kinds else None)
            _record_skipped(state, tail, reason="model returned fewer answers than items",
                            store=ctx.store)
    _persist()
    ctx.store.append_event(
        "ai_decisions",
        reason=f"{label}: {len(request.items)} item(s), {outcome.calls} call(s)",
    )
    return "sent", "", False


def _latch_offline(ctx: StageContext, state, reason: str) -> None:
    """Switch the run to the offline rule-based client, mid-run.

    The stages after the latch keep running: recon, crawl, JS, API and
    correlate all run on deterministic rules, and the report stage still
    builds the report. The latch is recorded on the context (so an item
    the offline client cannot answer is recorded as pending, not
    dropped) and in the run's error reasons (so the report and the CLI
    can say the limit was hit, and name the resume command).
    """
    from .runner import OfflineAiClient

    ctx.ai_limit_hit = True
    ctx.ai = OfflineAiClient()
    executor = getattr(ctx, "executor", None)
    if executor is not None and hasattr(executor, "ai"):
        executor.ai = ctx.ai
    if len(state.ai_error_reasons) < 20:
        state.ai_error_reasons.append(reason)


def run_requests(
    ctx: StageContext,
    requests: list[AiRequest],
    *,
    state=None,
) -> DecisionOutcome:
    """Send already-planned requests, inside every cap.

    This is the only path that actually talks to the model. `run_decisions`
    plans and then calls it; the single-shot pass (`zer0x/singleshot.py`)
    plans the whole run at the end and calls it with its own chunks. Both
    get the same cache, budget, quotas and safety rules, so a deferred
    decision is charged and validated exactly like an in-stage one.

    A request whose answer fails validation is retried once, then split in
    half and each half re-asked; a single item that still fails is recorded
    as skipped with the reason. Nothing is dropped by the split.
    """
    state = state or ctx.state
    outcome = DecisionOutcome()
    client = getattr(ctx, "ai", None)
    if client is None:
        outcome.skipped = "no model configured"
        ctx.store.append_event("ai_skipped", reason=outcome.skipped)
        return outcome
    if not requests:
        outcome.skipped = "no item reached the threshold for a question"
        return outcome

    cache = getattr(ctx, "ai_cache", None)
    #: (request, attempts so far). Attempts count the retries of the same
    #: request; a split resets the count for each half.
    pending: list[tuple[AiRequest, int]] = [(request, 0) for request in requests]
    #: (kind, item) pairs already applied in this call, so a retry never
    #: applies the same cached answer twice.
    applied_keys: set[tuple[str, str]] = set()
    while pending:
        request, attempts = pending.pop(0)
        label = "+".join(kind.value for kind in request.kinds)
        status, reason, retryable = _send_request(ctx, request, state, outcome, cache, applied_keys)
        if status == "sent":
            continue
        if status == "budget":
            outcome.skipped = "budget exhausted mid-run"
            state.ai_errors += 1
            if len(state.ai_error_reasons) < 20:
                state.ai_error_reasons.append(f"{label}: budget exhausted")
            _record_skipped(state, request, reason="budget exhausted", store=ctx.store)
            ctx.store.append_event("ai_budget_exhausted", reason=f"{label} not sent")
            break
        if status == "limit":
            #: The provider's allowance is spent. The run does not die
            #: and does not lose work: this request's items are recorded
            #: as pending for `zer0x reask`, every request still queued
            #: is recorded the same way without being sent (sending them
            #: would only hit the same limit), and the run latches to the
            #: offline rule-based client so the deterministic stages
            #: still finish. The state is written through now, not at the
            #: end, so a run killed after this point still resumes.
            outcome.skipped = reason
            state.ai_errors += 1
            _record_skipped(state, request, reason=reason, store=ctx.store)
            _latch_offline(ctx, state, reason)
            for queued, _queued_attempts in pending:
                _record_skipped(state, queued, reason=reason, store=ctx.store)
            pending.clear()
            ctx.store.append_event("ai_limit_exhausted", reason=reason)
            break
        if retryable and attempts == 0:
            ctx.store.append_event("ai_retry", reason=f"{label}: {reason} — retrying once")
            pending.insert(0, (request, attempts + 1))
            continue
        if retryable and len(request.items) > 1:
            first, second = split_request(request)
            ctx.store.append_event(
                "ai_split",
                reason=f"{label}: {reason} — splitting {len(request.items)} items in half",
            )
            pending.insert(0, (second, 0))
            pending.insert(0, (first, 0))
            continue
        #: No retry left, or a single item that still failed: the item is
        #: skipped with the reason, so `zer0x reask` can ask it again.
        outcome.skipped = reason
        state.ai_errors += 1
        if len(state.ai_error_reasons) < 20:
            state.ai_error_reasons.append(f"{label}: {reason}")
        _record_skipped(state, request, reason=reason, store=ctx.store)
        ctx.store.append_event("ai_error", reason=f"{label}: {reason}")
    return outcome
