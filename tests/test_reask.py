"""Asking the model again for what the run had to decide by rule.

The run must survive a spent allowance, say what it did not ask, and be able to
ask only those items later without touching the target again.
"""

from __future__ import annotations

import pytest
from tests.test_report import make_state

from zer0x.reask import reask
from zer0x.state import SkippedDecision, StateStore


class RecordingAi:
    """Answers every item with a fixed answer and remembers what it was asked."""

    def __init__(self, answer: dict | None = None) -> None:
        self.answer = answer or {"action": "explain", "text": "a line from the model"}
        self.requests = []

    def price(self, request):
        return 10

    def decide(self, request):
        self.requests.append(request)
        return [
            {**self.answer, "item_id": request.item_id(i), "index": i}
            for i in range(len(request.items))
        ]

    def remedy(self, packet):
        return None


class DeadAi(RecordingAi):
    def decide(self, request):
        self.requests.append(request)
        # A generic failure, not a limit: a 429 is the limit path now
        # (`ai_limit_exhausted`, covered in tests/test_ai_limit.py), and
        # this test pins that any other model failure still leaves the
        # record where it was.
        raise RuntimeError("connection reset by peer")


def _store(tmp_path, state):
    db = tmp_path / "run.db"
    with StateStore(db) as store:
        store.initialise(state)
        store.save(state)
    return db


def _skipped_state():
    state = make_state()
    finding = state.findings[0]
    # a finding the model never got to explain is exactly what gets skipped
    finding.explanation = ""
    finding.explanation_source = ""
    state.skipped_decisions = [SkippedDecision(kind="explain", item=finding.id, reason="model error (TimeoutError)")]
    state.ai_errors = 1
    state.ai_error_reasons = ["explain: model error (TimeoutError)"]
    return state


def test_a_run_with_nothing_skipped_says_so_instead_of_calling_the_model(tmp_path):
    state = make_state()
    db = _store(tmp_path, state)
    ai = RecordingAi()
    result = reask(db, ai=ai, out_dir=tmp_path)
    assert result.skipped_reason == "nothing was skipped in this run"
    assert ai.requests == []


def test_only_the_skipped_items_are_asked(tmp_path):
    state = _skipped_state()
    wanted = {row.item for row in state.skipped_decisions}
    db = _store(tmp_path, state)
    ai = RecordingAi()
    result = reask(db, ai=ai, out_dir=tmp_path)
    asked = [item for request in ai.requests for item in request.items]
    assert set(asked) == wanted
    assert result.asked == len(wanted)


def test_the_answer_is_applied_and_the_record_cleared(tmp_path):
    state = _skipped_state()
    db = _store(tmp_path, state)
    result = reask(db, ai=RecordingAi(), out_dir=tmp_path)
    assert result.applied and result.answered == 1
    with StateStore(db) as store:
        after = store.load()
    assert after.skipped_decisions == []
    assert after.ai_recovered == 1
    assert after.findings[0].explanation


def test_the_rewritten_report_says_the_decisions_were_asked_again(tmp_path):
    db = _store(tmp_path, _skipped_state())
    result = reask(db, ai=RecordingAi(), out_dir=tmp_path)
    text = result.report_path.read_text(encoding="utf-8")
    head = text.split("## 1.")[0]
    assert "re-asked after the run and resolved" in head
    assert "`zer0x reask`" in head


def test_a_model_that_fails_leaves_the_record_where_it_was(tmp_path):
    db = _store(tmp_path, _skipped_state())
    result = reask(db, ai=DeadAi(), out_dir=tmp_path)
    assert "model error" in result.skipped_reason
    with StateStore(db) as store:
        after = store.load()
    assert len(after.skipped_decisions) == 1


def test_the_call_cap_is_a_backstop_for_reask_too(tmp_path):
    state = _skipped_state()
    state.budgets.max_ai_calls = 0
    db = _store(tmp_path, state)
    result = reask(db, ai=RecordingAi(), out_dir=tmp_path)
    assert "cap" in result.skipped_reason or "budget" in result.skipped_reason
    with StateStore(db) as store:
        assert len(store.load().skipped_decisions) == 1


def test_no_model_configured_is_reported_not_guessed(tmp_path):
    db = _store(tmp_path, _skipped_state())
    result = reask(db, ai=None, out_dir=tmp_path)
    assert result.skipped_reason == "no model configured"
