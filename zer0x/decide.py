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

Answer validation (phase-3 point 12): every answer array passes
`ai.validate_answers` before anything is applied — expected vs received
count, every item id present exactly once, no unknown ids, structure
valid for the item's kind. A call whose answer fails validation is
retried once (only the missing/invalid subset, inside the same budget),
then those items are recorded as `pending_ai_review` skipped decisions
that survive for `zer0x resume`/`reask`. A call whose answer is not
JSON at all is retried once with the same batch, then split in half.
Nothing is padded into an answer and nothing is silently dropped:
budget and limit stops record every queued item too.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .actions import DecisionKind
from .ai import (
    AiRequest,
    is_limit_error,
    merge_requests,
    plan,
    price_request,
    validate_answers,
)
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
    #: does not count twice), and items that got a *valid* answer back.
    #: `zer0x reask` uses them to clear exactly the records it answered:
    #: an invalid/missing answer does not clear a record, so the item
    #: stays pending for the next resume.
    asked_items: set[tuple[str, str]] = field(default_factory=set)
    answered_items: set[tuple[str, str]] = field(default_factory=set)
    #: One validation summary per call sent (expected/received/problems/
    #: unknown/duplicate ids), so a short or malformed array is visible
    #: in the outcome, not only in the skipped records it left.
    validations: list[dict] = field(default_factory=list)

    def summary(self) -> str:
        if self.skipped:
            return f"AI skipped: {self.skipped}"
        return f"AI {self.calls} call(s), {len(self.applied)} decision(s) applied"


def _record_skipped(state, request: AiRequest, *, reason: str, store=None,
                    reasons: dict[int, str] | None = None) -> None:
    """Keep the item, not only the count: a skipped decision can be asked again.

    The packet is not stored - it is rebuilt from the state when the item is
    re-asked, so the record stays small and cannot drift from the run.
    `reasons` gives a per-item reason (validation problems differ per
    item); an existing record's reason is refreshed, never duplicated,
    so a re-ask that fails differently says why it failed this time.
    """
    existing = {(row.kind, row.item): row for row in state.skipped_decisions}
    for index, item in enumerate(request.items):
        kind = request.kind_of(index).value
        item_reason = (reasons or {}).get(index, reason)
        row = existing.get((kind, item))
        if row is not None:
            row.reason = item_reason
            continue
        row = SkippedDecision(kind=kind, item=item, reason=item_reason)
        state.skipped_decisions.append(row)
        existing[(kind, item)] = row
    #: Written through to the run file now, not at the end: a run that is killed
    #: after this point must still be able to say what it never asked.
    if store is not None:
        save = getattr(store, "save", None)
        if callable(save):
            save(state)


def _record_decision(state, request: AiRequest, index: int, answer: dict,
                     *, source: str) -> None:
    """Link an applied decision to its evidence ids, durably (point 13)."""
    record = {
        "item_id": request.item_id(index),
        "kind": request.kind_of(index).value,
        "item": request.items[index],
        "action": answer.get("action", ""),
        "evidence_ids": list(answer.get("evidence_ids") or []),
        "source": source,
        "stage": request.stage or "",
    }
    if record not in state.ai_decisions:
        state.ai_decisions.append(record)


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
    stage: str = "",
) -> DecisionOutcome:
    """Ask the model only the decisions named here, inside every cap."""
    state = state or ctx.state
    #: Several kinds asked at the same moment go in one call: the allowance is
    #: spent per request, and every item still carries its own kind so the
    #: answer is validated against that kind's action set on the way back.
    #: The merged calls are then chunked by honest size: one call per stage
    #: when the merged prompt fits, a split only when it would not.
    requests = chunk_requests(merge_requests(plan(state, kinds=kinds)))
    if stage:
        for request in requests:
            request.stage = request.stage or stage
    if not requests:
        outcome = DecisionOutcome()
        outcome.skipped = "no item reached the threshold for a question"
        return outcome
    return run_requests(ctx, requests, state=state, stage=stage)


def _subset(request: AiRequest, indices: list[int], *,
            force_array: bool = False) -> AiRequest:
    return AiRequest(
        request.kind,
        [request.items[i] for i in indices],
        [request.packets[i] for i in indices],
        item_kinds=[request.kind_of(i) for i in indices],
        stage=request.stage,
        force_array=force_array or request.force_array,
    )


def _send_request(
    ctx: StageContext,
    request: AiRequest,
    state,
    outcome: DecisionOutcome,
    cache,
    applied_keys: set,
    *,
    attempts: int = 0,
) -> tuple[str, str, bool, AiRequest | None]:
    """Send one request, validate its answers, apply the valid ones.

    Returns (status, reason, retryable, retry_request): "sent" when the
    call went out and every item is accounted for (applied, or recorded
    pending), "invalid" when some items were missing/invalid and a
    one-time retry of just that subset is worth making, "budget" when
    the run could not pay, "limit" on a provider limit, "model_error" /
    "parse_error" for a failed call. Only valid answers are ever
    applied; invalid items are retried once, then recorded
    `pending_ai_review` — never padded, never dropped.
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

    def _apply(index: int, answer: dict, *, source: str) -> bool:
        kind = request.kind_of(index)
        item = request.items[index]
        action = apply_answer(state, kind, item, answer)
        if not action:
            return False
        outcome.answered_items.add((kind.value, item))
        applied_keys.add((kind.value, item))
        outcome.applied.append(
            f"{kind.value}:{action}" + (" (cached)" if source == "cache" else "")
        )
        _record_decision(state, request, index, answer, source=source)
        return True

    #: The same question about the same evidence is asked once, ever: the
    #: persistent cache (`zer0x/aicache.py`, `ai-cache.json` in the workdir)
    #: is keyed on model + schema + kind + item + packet hash, so a re-run
    #: — or a later run against the same target — reuses the answer instead
    #: of re-paying for it. A cache hit costs no call and no tokens.
    #: `ctx.ai_cache` is None when the operator passed `--no-ai-cache`.
    #: A cached answer still passes validation: a stale or hand-edited
    #: cache entry that does not echo this item's id is not reused.
    reusable: list[tuple[int, dict]] = []
    fresh_indices: list[int] = []
    for index, (item, packet) in enumerate(zip(request.items, request.packets)):
        kind = request.kind_of(index)
        key = cache_key(kind.value, item, packet, model=model)
        answer = cache.get(key) if cache is not None else None
        if answer is not None:
            single = _subset(request, [index])
            # Cached answers carry the index of their original batch
            # position; as a single-item request the only valid index
            # is 0. item_id still must echo, so identity is unchanged.
            answer = {**answer, "index": 0} if isinstance(answer, dict) else answer
            checked = validate_answers(single, [answer])
            if 0 in checked.valid:
                reusable.append((index, checked.valid[0]))
                continue
        fresh_indices.append(index)
    for index, answer in reusable:
        kind = request.kind_of(index)
        item = request.items[index]
        #: A retry re-runs this loop for the same request: an answer
        #: already applied once must not be applied again. The set lives
        #: on the caller, across attempts.
        if (kind.value, item) in applied_keys:
            outcome.answered_items.add((kind.value, item))
            continue
        if not _apply(index, answer, source="cache"):
            outcome.refused += 1
            _record_skipped(
                state, _subset(request, [index]),
                reason="pending_ai_review: cached answer could not be applied "
                       "(item no longer in state)",
                store=ctx.store,
            )
    if not fresh_indices:
        ctx.store.append_event(
            "ai_cached",
            reason=f"{label}: {len(reusable)} item(s) answered from the run cache",
        )
        _persist()
        return "sent", "", False, None
    request = _subset(request, fresh_indices)
    label = "+".join(kind.value for kind in request.kinds)
    try:
        ctx.budget.take_ai(price_request(client, request))
    except BudgetExhausted:
        return "budget", "budget exhausted", False, request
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
            return "limit", reason, False, request
        reason = f"model error ({type(exc).__name__})"
        retryable = "truncated at the output cap" in str(exc)
        return "model_error", reason, retryable, request
    #: A model that did not return JSON lost the whole call: the caller
    #: retries/splits, then records every item as skipped with the
    #: reason, so `zer0x reask` can retry it.
    parse_error = getattr(client, "last_parse_error", "") or ""
    if parse_error:
        return "parse_error", parse_error, True, request
    state.ai_used = True
    validation = validate_answers(request, answers)
    outcome.validations.append({
        "kinds": [kind.value for kind in request.kinds],
        "stage": request.stage or "",
        **validation.as_dict(),
    })
    if not validation.ok:
        ctx.store.append_event(
            "ai_answer_validation",
            reason=f"{label}: {validation.summary()}",
        )
    outcome.refused += len(validation.unknown_ids) + validation.malformed
    source = "offline" if model == "offline" else "model"
    unapplied: dict[int, str] = {}
    for index, answer in sorted(validation.valid.items()):
        if (request.kind_of(index).value, request.items[index]) in applied_keys:
            outcome.answered_items.add(
                (request.kind_of(index).value, request.items[index]))
            continue
        if _apply(index, answer, source=source):
            if cache is not None and source == "model":
                #: Only an answer that was actually applied is worth
                #: caching: a refused/invalid answer is not a decision,
                #: and reusing it would only repeat the refusal.
                kind = request.kind_of(index)
                cache.put(
                    cache_key(kind.value, request.items[index],
                              request.packets[index], model=model),
                    {**answer, "index": 0},
                )
        else:
            unapplied[index] = (
                "validated answer could not be applied (item no longer in state)"
            )
    problems = {**validation.problems, **unapplied}
    if problems:
        offline = model == "offline" or getattr(ctx, "ai_limit_hit", False)
        if offline:
            #: The offline stand-in (or a latched limit) cannot answer
            #: these items — retrying it would only ask the same rule
            #: again. Record them pending with the reason, so `reask`
            #: asks a real model later. Offline mode itself is
            #: unaffected: the deterministic pipeline already ran.
            if getattr(ctx, "ai_limit_hit", False):
                reason = (
                    "ai_limit_exhausted: the limit ran out before this item was answered — "
                    f"resume with `zer0x reask {ctx.workdir}/run.db` when the quota is back"
                )
            else:
                reason = (
                    "no model in this run (offline) — ask later with "
                    f"`zer0x reask {ctx.workdir}/run.db` once a key is configured"
                )
            _record_skipped(
                state, _subset(request, sorted(problems)), reason=reason,
                store=ctx.store,
            )
        elif attempts == 0:
            #: One retry, of just the missing/invalid subset, inside
            #: the same budget (charged like any call). Valid answers
            #: already applied are not re-asked.
            _persist()
            return ("invalid", validation.summary(), True,
                    _subset(request, sorted(problems), force_array=True))
        else:
            outcome.refused += len(problems)
            _record_skipped(
                state, _subset(request, sorted(problems)),
                reason="pending_ai_review: model answer missing/invalid after one retry",
                reasons={
                    new_index: f"pending_ai_review: {problems[old_index]} "
                               f"(expected {validation.expected}, "
                               f"received {validation.received}; one retry made)"
                    for new_index, old_index in enumerate(sorted(problems))
                },
                store=ctx.store,
            )
    _persist()
    ctx.store.append_event(
        "ai_decisions",
        reason=f"{label}: {len(request.items)} item(s), {outcome.calls} call(s)",
    )
    return "sent", "", False, None


def _latch_offline(ctx: StageContext, state, reason: str) -> None:
    """Switch the run to the offline rule-based client, mid-run.

    The stages after the latch keep running: recon, crawl, JS, API and
    correlate all run on deterministic rules, and the report stage still
    builds the report. The latch is recorded on the context (so an item
    the offline client cannot answer is recorded as pending, not
    dropped) and in the run's error reasons (so the report and the CLI
    can say the limit was hit, and name the resume command). The spent
    client's usage rows are archived on the context first, so the
    report's token accounting still includes the calls made before
    the limit hit (point 18).
    """
    from .runner import OfflineAiClient

    archive = getattr(ctx, "ai_usage_archive", None) or []
    usage = getattr(getattr(ctx, "ai", None), "usage", None) or []
    for row in usage:
        if row not in archive:
            archive.append(row)
    ctx.ai_usage_archive = archive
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
    stage: str = "",
) -> DecisionOutcome:
    """Send already-planned requests, inside every cap.

    This is the only path that actually talks to the model. `run_decisions`
    plans and then calls it; the single-shot pass (`zer0x/singleshot.py`)
    plans the whole run at the end and calls it with its own chunks. Both
    get the same cache, budget, quotas and safety rules, so a deferred
    decision is charged and validated exactly like an in-stage one.

    A request whose answer is not JSON is retried once, then split in
    half; a request with missing/invalid items retries just that subset
    once, then records those items `pending_ai_review`. A budget or
    limit stop records every queued item. Nothing is dropped.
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
    if stage:
        for request in requests:
            request.stage = request.stage or stage

    cache = getattr(ctx, "ai_cache", None)
    #: (request, attempts so far). Attempts count the retries of the same
    #: request/subset; a split resets the count for each half.
    pending: list[tuple[AiRequest, int]] = [(request, 0) for request in requests]
    #: (kind, item) pairs already applied in this call, so a retry never
    #: applies the same cached answer twice.
    applied_keys: set[tuple[str, str]] = set()
    while pending:
        request, attempts = pending.pop(0)
        label = "+".join(kind.value for kind in request.kinds)
        status, reason, retryable, retry_request = _send_request(
            ctx, request, state, outcome, cache, applied_keys, attempts=attempts,
        )
        if status == "sent":
            continue
        if status == "invalid" and retry_request is not None and attempts == 0:
            ctx.store.append_event(
                "ai_retry_validation",
                reason=f"{label}: {reason} — retrying {len(retry_request.items)} "
                       "missing/invalid item(s) once",
            )
            pending.insert(0, (retry_request, attempts + 1))
            continue
        if status == "budget":
            outcome.skipped = "budget exhausted mid-run"
            state.ai_errors += 1
            if len(state.ai_error_reasons) < 20:
                state.ai_error_reasons.append(f"{label}: budget exhausted")
            #: Every queued item is recorded, not only the one that hit
            #: the cap: an unrecorded item is a silently dropped one.
            _record_skipped(state, retry_request or request,
                            reason="budget exhausted", store=ctx.store)
            for queued, _queued_attempts in pending:
                _record_skipped(state, queued, reason="budget exhausted",
                                store=ctx.store)
            pending.clear()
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
            _record_skipped(state, retry_request or request, reason=reason,
                            store=ctx.store)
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
        _record_skipped(state, retry_request or request, reason=reason,
                        store=ctx.store)
        ctx.store.append_event("ai_error", reason=f"{label}: {reason}")
    return outcome
