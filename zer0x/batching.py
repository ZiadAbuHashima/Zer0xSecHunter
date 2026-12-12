"""Batching: one model call per stage, split only when it would not fit.

This is the one place that decides how many requests a set of planned
decisions becomes. Both callers use it, so there is no second system:

  * the in-stage path (`decide.run_decisions`): `plan` -> `merge_requests`
    -> `chunk_requests` -> `run_requests`. One call per stage when it fits.
  * the single-shot path (`singleshot.run_single_shot`): the same chain,
    with every kind planned at the end instead of per stage.

Honesty limits, enforced here and nowhere else:

  * A merged prompt has a safe size: 30,000 characters / ~8,000 tokens.
    A prompt that would exceed it is split into the smallest number of
    chunks that fit, and the split is recorded on the state and in the
    report — decisions are never silently truncated to fit.
  * One call's answer also has a size: the output-cap ceiling is 2,400
    tokens, and a short JSON answer costs roughly 120 tokens per item, so
    a chunk holds at most 20 items. A chunk that would need more output
    is split too.
  * A single oversized item still gets a chunk of its own: an item is
    never dropped because it does not fit.
"""

from __future__ import annotations

import json

from .actions import DecisionKind
from .ai import AiRequest, packet_for_prompt
from . import tokens as tokencount

#: A merged prompt bigger than this is split. 30,000 characters is roughly
#: 8,000 tokens of mostly-JSON packets; Gemini's own context is far larger,
#: but a prompt this size already makes a model lose the shape of its
#: answer, and the free tier bills per token either way.
MAX_PROMPT_CHARS = 30_000
MAX_PROMPT_TOKENS = 8_000
#: One call may carry at most this many items: the same cap the merge path
#: uses, for the same reason (every item is another chance for the model
#: to lose the shape of its answer).
MAX_ITEMS_PER_CALL = 20
#: A short JSON answer costs roughly this many output tokens per item.
#: 20 items x 120 = 2,400, the output-cap ceiling, so the item cap and
#: the output cap agree instead of fighting each other.
OUTPUT_TOKENS_PER_ITEM = 120
MAX_OUTPUT_TOKENS = 2_400

#: The header text of a merged multi-kind prompt, for size estimation.
#: Measured against `runner.GeminiClient._prompt_for`: ~1,100 chars of
#: fixed text plus one line per decision kind in the call.
_PROMPT_HEADER_CHARS = 2_000
_PROMPT_HEADER_TOKENS = 500


def _flat_items(requests: list[AiRequest]) -> list[tuple[DecisionKind, str, dict, str]]:
    """Every planned item, in plan order, with its kind, packet and stage."""
    flat: list[tuple[DecisionKind, str, dict, str]] = []
    for request in requests:
        for index, (item, packet) in enumerate(zip(request.items, request.packets)):
            flat.append((request.kind_of(index), item, packet, request.stage))
    return flat


def _prompt_size(items: list[tuple[DecisionKind, str, dict, str]]) -> tuple[int, int]:
    """(characters, tokens) of the merged prompt these items would make."""
    blob = json.dumps(
        [
            {"item_id": f"{kind.value}:{item}", "index": i, "kind": kind.value,
             **packet_for_prompt(packet)}
            for i, (kind, item, packet, *_stage) in enumerate(items)
        ],
        ensure_ascii=False,
    )
    chars = _PROMPT_HEADER_CHARS + len(blob)
    tokens = _PROMPT_HEADER_TOKENS + tokencount.count(blob)
    return chars, tokens


def _fits(items: list[tuple[DecisionKind, str, dict, str]]) -> bool:
    """Would these items fit in one honest call?"""
    if len(items) > MAX_ITEMS_PER_CALL:
        return False
    if len(items) * OUTPUT_TOKENS_PER_ITEM > MAX_OUTPUT_TOKENS:
        return False
    chars, tokens = _prompt_size(items)
    return chars <= MAX_PROMPT_CHARS and tokens <= MAX_PROMPT_TOKENS


def _chunk_flat(flat: list[tuple[DecisionKind, str, dict, str]]) -> list[AiRequest]:
    """Pack one flat item list into the fewest chunks that fit."""
    chunks: list[list[tuple[DecisionKind, str, dict]]] = []
    current: list[tuple[DecisionKind, str, dict, str]] = []
    for entry in flat:
        if current and not _fits([*current, entry]):
            chunks.append(current)
            current = [entry]
        else:
            current.append(entry)
    if current:
        chunks.append(current)
    out: list[AiRequest] = []
    for chunk in chunks:
        out.append(
            AiRequest(
                kind=chunk[0][0],
                items=[item for _kind, item, _packet, _stage in chunk],
                packets=[packet for _kind, _item, packet, _stage in chunk],
                item_kinds=[kind for kind, _item, _packet, _stage in chunk],
                stage=chunk[0][3] if chunk else "",
            )
        )
    return out


def chunk_requests(requests: list[AiRequest], *, cross_phase: bool = False) -> list[AiRequest]:
    """Pack planned requests into the fewest chunks that fit.

    Items keep their plan order and every item lands in exactly one chunk:
    a chunk is closed only when the next item would break a limit, and an
    item is never dropped because it does not fit — a single oversized
    item still gets a chunk of its own.

    By default a chunk never crosses the boundary between two input
    requests: `merge_requests` already grouped kinds by the phase that
    asks for them, and a stage must not pay for an answer it is not yet
    ready to consume. The single-shot pass sets `cross_phase=True` —
    at the end of the run every kind's evidence exists, so all of them
    may ride in one conversation.
    """
    if cross_phase:
        return _chunk_flat(_flat_items(requests))
    out: list[AiRequest] = []
    for request in requests:
        out.extend(_chunk_flat(_flat_items([request])))
    return out


def split_request(request: AiRequest) -> tuple[AiRequest, AiRequest]:
    """One request in two halves, keeping item order and kinds.

    Used when a call's answer fails validation twice: the halves are
    re-asked instead of the whole batch, so a bad batch degrades to
    smaller batches and then to single items, never to silence.
    """
    half = max(1, len(request.items) // 2)
    first = AiRequest(
        request.kind,
        request.items[:half],
        request.packets[:half],
        item_kinds=request.item_kinds[:half] if request.item_kinds else None,
        stage=request.stage,
    )
    second = AiRequest(
        request.kind,
        request.items[half:],
        request.packets[half:],
        item_kinds=request.item_kinds[half:] if request.item_kinds else None,
        stage=request.stage,
    )
    return first, second
