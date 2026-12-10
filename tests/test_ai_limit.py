"""The run must finish even when the Gemini limit runs out mid-run.

The design: a 429 / quota failure is not a generic model error. The first
one latches the run to the offline rule-based client, every unanswered
decision is recorded as pending (`ai_limit_exhausted`) with the resume
command in its reason, the deterministic stages still complete, and the
report lists the pending decisions. `zer0x resume` (alias of `reask`) asks
only those items later, through the cache, without re-doing recon. A run
that starts with the limit already spent degrades the same way at
preflight instead of dying; a 404 or a bad key still raises. `--no-ai` /
`--offline` runs the whole pipeline deterministically from the start, and
an item the offline client cannot answer is recorded as pending instead
of silently dropped, so it can be asked later too.
"""

from __future__ import annotations

import json
from datetime import date

import pytest

from tests.test_cli import run_cli
from tests.test_reask import RecordingAi, _skipped_state, _store
from tests.test_report import make_state
from tests.test_token_efficiency import _answering_host, _ctx, _state
from zer0x.actions import DecisionKind
from zer0x.ai import is_limit_error
from zer0x.apikey import ApiConfig
from zer0x.decide import run_decisions
from zer0x.report import write_report
from zer0x.runner import GeminiClient, OfflineAiClient, RunConfig, run_pipeline
from zer0x.state import JsCandidate, SkippedDecision, StateStore, TargetScope, VersionCandidate

MODEL = "gemini-3.5-flash-lite"


def _auth():
    from zer0x.state import Authorization

    return Authorization(
        program="ai-limit test",
        authorized_by="operator",
        scope_text="loopback fixture only",
        issued_on=date.today(),
    )


class _LimitAi:
    """A reask client whose every call hits the provider's limit."""

    def price(self, request):
        return 10

    def decide(self, request):
        raise RuntimeError("model HTTP 429: quota exceeded")

    def remedy(self, packet):
        return None


def _limit_client():
    """A client whose every call hits the provider's limit."""

    def transport(url, payload):
        raise RuntimeError("model HTTP 429: quota exceeded")

    config = ApiConfig.create(api_key="AIzaSyB7kQ2mX9pL4rT8vN3wZ6cF1hJ5sA0dE", model=MODEL, source="test")
    return GeminiClient(config, transport=transport)


# -- 1. telling a limit from any other failure ------------------------------ #


def test_is_limit_error_names_the_limit_not_other_failures():
    assert is_limit_error(RuntimeError("model HTTP 429"))
    assert is_limit_error("RESOURCE_EXHAUSTED: quota exceeded for the day")
    assert is_limit_error("Quota exceeded for quota metric")
    assert is_limit_error("rate limit exceeded, retry later")
    assert not is_limit_error(RuntimeError("model HTTP 404: not found"))
    assert not is_limit_error(RuntimeError("bad api key"))
    assert not is_limit_error("model error (TimeoutError)")


# -- 2. the limit, mid-run --------------------------------------------------- #


def test_a_429_mid_run_latches_to_offline_and_marks_everything_pending(tmp_path):
    state = _state()
    state.hosts["app.example.com"] = _answering_host("app.example.com")
    state.hosts["api.example.com"] = _answering_host("api.example.com")
    state.js_candidates = [
        JsCandidate(
            host="app.example.com",
            file="https://app.example.com/app.js",
            line=12,
            kind_hint="key",
            value="AKIAIOSFODNN7EXAMPLE",
            entropy=4.5,
            window="apiKey = 'AKIA...'",
        )
    ]
    client = _limit_client()
    calls = {"n": 0}
    original_transport = client.transport

    def counting_transport(url, payload):
        calls["n"] += 1
        return original_transport(url, payload)

    client.transport = counting_transport
    ctx = _ctx(tmp_path, state, client)

    outcome = run_decisions(
        ctx, [DecisionKind.SECRET_TRIAGE, DecisionKind.HOST_KIND], state=state
    )
    assert outcome.skipped.startswith("ai_limit_exhausted")
    assert "zer0x reask" in outcome.skipped
    #: One call, no retry against a limit that only the provider's reset fixes.
    assert calls["n"] == 1
    #: One candidate + two hosts, every one of them pending, none dropped.
    assert len(state.skipped_decisions) == 3
    assert all(row.reason.startswith("ai_limit_exhausted") for row in state.skipped_decisions)
    assert ctx.ai_limit_hit is True
    assert isinstance(ctx.ai, OfflineAiClient)
    #: The state was written through now, not at the end of the run.
    with StateStore(tmp_path / "run.db") as store:
        assert len(store.load().skipped_decisions) == 3

    #: The rest of the run still works, on rules, with no more model calls.
    outcome2 = run_decisions(ctx, [DecisionKind.HOST_KIND], state=state)
    assert calls["n"] == 1
    assert outcome2.applied
    assert state.hosts["app.example.com"].kind


def test_an_item_the_offline_client_cannot_answer_is_pending_not_dropped(tmp_path):
    # EXPLAIN is the decision the offline client cannot answer (it returns
    # {} for it): with --explain opted in, the item is recorded as pending
    # for `zer0x reask`, never dropped. Version inference used to be the
    # example here; it is retired — versions stay unknown instead.
    from zer0x.state import Finding, ScanProfile

    state = _state()
    state.profile = ScanProfile(explain_enabled=True)
    state.findings = [Finding(host="app.example.com", category="secret_api_key")]
    ctx = _ctx(tmp_path, state, OfflineAiClient())
    outcome = run_decisions(ctx, [DecisionKind.EXPLAIN], state=state)
    assert outcome.applied == []
    assert len(state.skipped_decisions) == 1
    row = state.skipped_decisions[0]
    assert row.kind == "explain"
    assert row.reason.startswith("no model in this run")
    assert "zer0x reask" in row.reason


# -- 3. the limit, before the run starts ------------------------------------- #


def test_a_429_at_preflight_degrades_to_offline_instead_of_killing_the_run(monkeypatch, tmp_path):
    import zer0x.doctor as doctor_mod
    import zer0x.runner as runner_mod
    from zer0x.interfaces import ManualCheckpoint

    monkeypatch.setattr(
        doctor_mod, "preflight",
        lambda ai: {"ok": False, "model": MODEL, "note": "model HTTP 429: quota exceeded"},
    )
    monkeypatch.setattr(runner_mod, "build_stages", lambda: [])
    config = ApiConfig.create(api_key="AIzaSyB7kQ2mX9pL4rT8vN3wZ6cF1hJ5sA0dE", model=MODEL, source="test")
    client = GeminiClient(config)
    run_config = RunConfig(
        apex="example.com", authorization=_auth(), workdir=tmp_path / "run",
        scope=TargetScope(apex="example.com"),
    )
    state, ctx = run_pipeline(run_config, ai=client, checkpoint=ManualCheckpoint())
    assert isinstance(ctx.ai, OfflineAiClient)
    assert ctx.ai_limit_hit is True
    assert any(reason.startswith("ai_limit_exhausted") for reason in state.ai_error_reasons)


def test_a_404_at_preflight_still_raises(monkeypatch, tmp_path):
    import zer0x.doctor as doctor_mod
    import zer0x.runner as runner_mod
    from zer0x.apikey import ApiKeyError
    from zer0x.interfaces import ManualCheckpoint

    monkeypatch.setattr(
        doctor_mod, "preflight",
        lambda ai: {"ok": False, "model": MODEL, "note": "model HTTP 404: not found"},
    )
    monkeypatch.setattr(runner_mod, "build_stages", lambda: [])
    config = ApiConfig.create(api_key="AIzaSyB7kQ2mX9pL4rT8vN3wZ6cF1hJ5sA0dE", model=MODEL, source="test")
    client = GeminiClient(config)
    run_config = RunConfig(
        apex="example.com", authorization=_auth(), workdir=tmp_path / "run",
        scope=TargetScope(apex="example.com"),
    )
    with pytest.raises(ApiKeyError):
        run_pipeline(run_config, ai=client, checkpoint=ManualCheckpoint())


# -- 4. resume ---------------------------------------------------------------- #


def test_resume_asks_only_the_pending_items_and_reuses_the_cache(tmp_path):
    from zer0x.reask import reask

    shared = tmp_path / "cache"
    shared.mkdir()
    db1 = _store(tmp_path / "a", _skipped_state())
    db2 = _store(tmp_path / "b", _skipped_state())
    first = reask(db1, ai=RecordingAi(), out_dir=shared)
    assert first.calls == 1
    assert first.answered == 1
    assert first.still_skipped == 0
    #: The same skipped item, in a second run, against the same cache dir:
    #: no call at all, the answer came from `ai-cache.json`.
    second = reask(db2, ai=RecordingAi(), out_dir=shared)
    assert second.calls == 0
    assert second.answered == 1
    assert second.applied
    assert second.still_skipped == 0


def test_resume_keeps_the_limit_pending_items_when_the_quota_is_still_spent(tmp_path):
    from zer0x.reask import reask

    state = _skipped_state()
    state.skipped_decisions = [
        SkippedDecision(
            kind=row.kind, item=row.item,
            reason="ai_limit_exhausted: model HTTP 429: quota exceeded — "
                   "resume with `zer0x reask run.db` when the quota is back",
        )
        for row in state.skipped_decisions
    ]
    db = _store(tmp_path, state)
    result = reask(db, ai=_LimitAi(), out_dir=tmp_path)
    assert result.skipped_reason.startswith("ai_limit_exhausted")
    with StateStore(db) as store:
        assert len(store.load().skipped_decisions) == 1


# -- 5. the report ------------------------------------------------------------- #


def test_the_report_lists_the_pending_decisions_and_the_resume_command(tmp_path):
    state = make_state()
    state.skipped_decisions = [
        SkippedDecision(
            kind="explain", item=state.findings[0].id,
            reason="ai_limit_exhausted: model HTTP 429: quota exceeded — "
                   "resume with `zer0x reask run.db` when the quota is back",
        )
    ]
    md_path, json_path = write_report(state, tmp_path)
    text = md_path.read_text(encoding="utf-8")
    assert "الحد بتاع الموديل خلص" in text
    assert "zer0x reask run.db" in text
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    pending = payload["coverage"]["ai_limit_pending"]
    assert len(pending) == 1
    assert pending[0]["kind"] == "explain"


# -- 6. the CLI ----------------------------------------------------------------- #


def test_resume_is_a_reask_alias_and_offline_is_a_no_ai_alias():
    result = run_cli("resume", "--help")
    assert result.returncode == 0
    assert "resume" in result.stdout
    result = run_cli("run", "--help")
    assert result.returncode == 0
    assert "--offline" in result.stdout


def test_no_ai_skips_the_call_estimate(monkeypatch, tmp_path, capsys):
    import zer0x.__main__ as cli
    import zer0x.runner as runner_mod
    from zer0x.state import RunState

    def fake_run_pipeline(config, **kwargs):
        return RunState(authorization=_auth(), scope=config.scope), None

    monkeypatch.setattr(runner_mod, "run_pipeline", fake_run_pipeline)
    code = cli.main(
        [
            "run",
            "--apex", "example.com",
            "--program", "P",
            "--scope-text", "s",
            "--issued", "2026-12-01",
            "--out", str(tmp_path / "run"),
            "--no-ai",
            "--yes",
        ]
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "AI: off" in out
    assert "model calls for" not in out
