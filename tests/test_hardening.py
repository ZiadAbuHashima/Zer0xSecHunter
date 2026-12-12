"""Hardening pass (Dec 2026): token charging, AI cache, malformed answers,
read-only stores, secret masking, and probe disclosure.

Each test pins one fix so a later change cannot silently restore the old
behaviour.
"""

from __future__ import annotations

import json
from datetime import date

import pytest

from zer0x.actions import DecisionKind
from zer0x.aicache import AiCache, cache_key
from zer0x.ai import (
    OUTPUT_CAP_BY_KIND,
    AiQueue,
    AiQuestion,
    build_packet,
)
from zer0x.apikey import ApiConfig
from zer0x.decide import run_decisions
from zer0x.interfaces import Budget, BudgetExhausted
from zer0x.runner import GeminiClient, _parse_answers, build_context
from zer0x.state import (
    AssetState,
    Authorization,
    Budgets,
    Host,
    JsCandidate,
    RunState,
    SkippedDecision,
    StateStore,
    TargetScope,
)
from tests.test_report import make_state


def _state_with_candidate():
    state = RunState(
        authorization=Authorization(program="t", scope_text="*.example.com",
                                    issued_on=date(2026, 12, 1)),
        scope=TargetScope(apex="example.com"),
    )
    state.hosts["a.example.com"] = Host(host="a.example.com", state=AssetState.ALIVE,
                                        state_reason="200 ok")
    state.js_candidates.append(JsCandidate(id="c1", host="a.example.com", file="a.js",
                                           line=3, value="9f2bK7xQ1mZ8pR4tL6vN3wY5",
                                           entropy=4.5, kind_hint="generic"))
    return state


# -- persistent AI cache ---------------------------------------------------- #


def test_cache_key_is_stable_and_packet_sensitive():
    packet = build_packet(AiQuestion.SECRET_TRIAGE, host="a.example.com",
                          summary="candidate", evidence=["line one"])
    assert cache_key("secret_triage", "c1", packet) == cache_key("secret_triage", "c1", packet)
    other = build_packet(AiQuestion.SECRET_TRIAGE, host="a.example.com",
                         summary="different", evidence=["line two"])
    assert cache_key("secret_triage", "c1", packet) != cache_key("secret_triage", "c1", other)


def test_cache_survives_a_reload(tmp_path):
    path = tmp_path / "ai-cache.json"
    cache = AiCache(path)
    assert cache.get("k1") is None
    cache.put("k1", {"action": "keep_result"})
    assert AiCache(path).get("k1") == {"action": "keep_result"}


def test_cache_tolerates_a_corrupt_file(tmp_path):
    path = tmp_path / "ai-cache.json"
    path.write_text("{not json", encoding="utf-8")
    assert AiCache(path).get("k1") is None


class KeepAi:
    """Answers secret_triage with keep_result and counts its calls."""

    def __init__(self):
        self.calls = 0

    def price(self, request):
        return 10

    def decide(self, request):
        self.calls += 1
        return [{"action": "keep_result", "item_id": request.item_id(i), "index": i}
                for i in range(len(request.items))]

    def remedy(self, packet):
        return None


def test_cache_hit_costs_no_model_call(tmp_path):
    """Same question twice, two clients: the second never calls the model."""
    state = _state_with_candidate()
    store = StateStore(tmp_path / "run.db")
    first_ai = KeepAi()
    ctx = build_context(state=state, store=store, workdir=tmp_path, ai=first_ai)
    first = run_decisions(ctx, [DecisionKind.SECRET_TRIAGE], state=state)
    assert first.calls == 1
    assert first_ai.calls == 1
    state2 = _state_with_candidate()
    second_ai = KeepAi()
    ctx2 = build_context(state=state2, store=store, workdir=tmp_path, ai=second_ai)
    second = run_decisions(ctx2, [DecisionKind.SECRET_TRIAGE], state=state2)
    assert second.calls == 0
    assert second_ai.calls == 0
    assert any("(cached)" in a for a in second.applied)


# -- token charging --------------------------------------------------------- #


def test_asking_charges_tokens_not_characters():
    from zer0x import tokens as tokencount

    budget = Budget(Budgets(max_ai_calls=10))
    queue = AiQueue(RunState(authorization=Authorization(program="t", scope_text="x",
                                                         issued_on=date(2026, 12, 1)),
                             scope=TargetScope(apex="example.com")),
                    budget)
    packet = build_packet(AiQuestion.FILTERED_HOST, host="a.example.com",
                          summary="x" * 100, evidence=["y" * 100])
    queue.ask(packet)
    assert budget.ai_tokens == tokencount.count(str(packet))
    assert budget.ai_tokens != packet.get("bytes", 0)


def test_output_caps_are_set_per_kind():
    from zer0x.ai import PRIORITY

    assert OUTPUT_CAP_BY_KIND[DecisionKind.EXPLAIN] > OUTPUT_CAP_BY_KIND[DecisionKind.HOST_KIND]
    assert all(v > 0 for v in OUTPUT_CAP_BY_KIND.values())
    # Caps cover exactly the active decision kinds (PRIORITY): the retired
    # kinds have no cap because they are never asked.
    assert set(OUTPUT_CAP_BY_KIND) == set(PRIORITY)


# -- malformed model answers ------------------------------------------------- #


def test_parse_answers_reports_malformed_json():
    answers, ok = _parse_answers("this is not json", expected=2)
    assert ok is False
    assert answers == []


def test_parse_answers_never_pads_a_short_list():
    # Phase-3 point 12: padding hid missing items from the caller.
    # The raw array is returned as received; validate_answers
    # accounts for the missing ids downstream.
    answers, ok = _parse_answers('[{"action": "keep_result"}]', expected=3)
    assert ok is True
    assert answers == [{"action": "keep_result"}]


def test_malformed_answer_is_recorded_skipped_not_dropped(tmp_path):
    cfg = ApiConfig.create(api_key="a" * 32, model="gemini-3.5-flash-lite", source="test")

    def transport(url, payload):
        return {"candidates": [{"content": {"parts": [{"text": "not json"}]},
                                "finishReason": "STOP"}]}

    state = _state_with_candidate()
    store = StateStore(tmp_path / "run.db")
    client = GeminiClient(cfg, transport=transport)
    ctx = build_context(state=state, store=store, workdir=tmp_path, ai=client)
    outcome = run_decisions(ctx, [DecisionKind.SECRET_TRIAGE], state=state)
    #: A single-item classification call uses text/x.enum, so the bad
    #: answer fails the enum check; it is retried once, then recorded as
    #: skipped with the reason — never silently dropped.
    assert outcome.calls == 2
    assert state.skipped_decisions, "malformed answer must leave a retryable record"
    assert state.skipped_decisions[0].reason == "model answer was not one of the allowed actions"
    assert state.ai_errors == 1


def test_ai_promoted_secret_survives_a_reload(tmp_path):
    """Regression: a secret the model promotes must be in run.db, not only in
    the in-memory report. Before the fix the correlate stage's promotion was
    lost on reload, so `zer0x report`/`export` rebuilt from the db dropped it."""
    state = _state_with_candidate()
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    ctx = build_context(state=state, store=store, workdir=tmp_path, ai=KeepAi())
    run_decisions(ctx, [DecisionKind.SECRET_TRIAGE], state=state)
    assert len(state.secrets) == 1
    with StateStore(tmp_path / "run.db", read_only=True) as reopened:
        reloaded = reopened.load()
    assert len(reloaded.secrets) == 1
    assert reloaded.secrets[0].value == "9f2bK7xQ1mZ8pR4tL6vN3wY5"


# -- read-only store --------------------------------------------------------- #


def test_read_only_store_refuses_to_create_a_missing_database(tmp_path):
    missing = tmp_path / "absent.db"
    with pytest.raises(FileNotFoundError):
        StateStore(missing, read_only=True)
    assert not missing.exists()


def test_read_only_store_opens_a_real_database(tmp_path):
    state = make_state()
    db = tmp_path / "run.db"
    with StateStore(db) as store:
        store.initialise(state)
        store.save(state)
    with StateStore(db, read_only=True) as store:
        assert store.load().run_id == state.run_id


# -- reask keeps the record on an empty answer ------------------------------- #


class EmptyAi:
    """The model was reached but answered nothing for every item."""

    def price(self, request):
        return 10

    def decide(self, request):
        return [{} for _ in request.items]

    def remedy(self, packet):
        return None


def test_reask_keeps_skipped_record_when_the_model_answers_nothing(tmp_path):
    from tests.test_reask import _skipped_state, _store
    from zer0x.reask import reask

    state = _skipped_state()
    db = _store(tmp_path, state)
    result = reask(db, ai=EmptyAi(), out_dir=tmp_path)
    assert result.applied == []
    with StateStore(db, read_only=True) as store:
        assert store.load().skipped_decisions, "empty answer must not erase the record"


# -- doctor probe disclosure -------------------------------------------------- #


def test_doctor_offline_reports_zero_probe_calls(tmp_path):
    from zer0x import doctor

    report = doctor.run_doctor(api_config=str(tmp_path / "nope.yaml"),
                               config=str(tmp_path / "nope.json"), probe=False)
    assert report["probe_calls"] == 0
    lines = doctor.render(report)
    assert any("probes" in line for line in lines)
