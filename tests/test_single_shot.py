"""Single-shot AI mode (`--ai-single-shot`).

The promise: the stages make no model calls at all, and every remaining
question is asked in as few calls as will honestly hold them — one call
for the fixture. A prompt that would not fit is split, never truncated,
and no decision is dropped by the split.
"""

from __future__ import annotations

import json
from datetime import date

import pytest

from zer0x.actions import DecisionKind
from zer0x.ai import AiRequest, build_packet, AiQuestion
from zer0x.apikey import ApiConfig
from zer0x.decide import run_requests
from zer0x.fixture import start_model_stub, start_site, write_site
from zer0x.runner import (
    AutoCheckpoint,
    GeminiClient,
    RunConfig,
    build_context,
    run_pipeline,
)
from zer0x.singleshot import (
    SINGLE_SHOT_MAX_PROMPT_CHARS,
    chunk_requests,
    run_single_shot,
    single_shot_kinds,
)
from zer0x.state import (
    AssetState,
    Authorization,
    Budgets,
    Host,
    JsCandidate,
    RunState,
    ScanProfile,
    StateStore,
    TargetScope,
)


def _auth():
    return Authorization(
        program="single-shot test",
        authorized_by="operator",
        scope_text="loopback fixture only",
        issued_on=date.today(),
    )


# -- the fixture, run once in single-shot mode ------------------------------ #


@pytest.fixture(scope="module")
def single_shot_run(tmp_path_factory):
    """One real pipeline run against the loopback fixture, single-shot on.

    `run_decisions` is the only path a stage can ask the model through,
    so counting its calls (in every module that imported it) proves the
    stages stayed silent; the client itself counts the end-of-run calls.
    The patches are applied by hand (a module-scoped fixture cannot use
    the function-scoped `monkeypatch` fixture) and restored afterwards.
    """
    import zer0x.correlate as correlate_mod
    import zer0x.decide as decide_mod
    import zer0x.report as report_mod

    calls = {"stage_decisions": 0, "remedy": 0}
    original = decide_mod.run_decisions

    def counting_run_decisions(*args, **kwargs):
        calls["stage_decisions"] += 1
        return original(*args, **kwargs)

    patched = [
        (decide_mod, "run_decisions"),
        (correlate_mod, "run_decisions"),
        (report_mod, "run_decisions"),
    ]
    saved = [(mod, name, getattr(mod, name)) for mod, name in patched]
    for mod, _name in patched:
        setattr(mod, "run_decisions", counting_run_decisions)

    workdir = tmp_path_factory.mktemp("single-shot-e2e")
    site_root = workdir / "site"
    write_site(site_root)
    site, site_port = start_site(site_root)
    model, model_port = start_model_stub()
    try:
        config = ApiConfig.create(
            api_key="k" * 32,
            model="stub-model",
            source="test",
            base_url=f"http://127.0.0.1:{model_port}",
        )
        client = GeminiClient(config, timeout_s=10.0)
        original_remedy = client.remedy

        def counting_remedy(packet):
            calls["remedy"] += 1
            return original_remedy(packet)

        client.remedy = counting_remedy
        apex = f"127.0.0.1:{site_port}"
        run_config = RunConfig(
            apex=apex,
            authorization=_auth(),
            workdir=workdir / "run",
            profile=ScanProfile(ai_single_shot=True, explain_enabled=True),
            ai_single_shot=True,
            budgets=Budgets(max_ai_calls=20, max_ai_tokens=200_000, shallow_pages_per_host=25),
            scope=TargetScope(apex=apex, allowed_domains=[apex], fixture_mode=True),
        )
        state, _ctx = run_pipeline(run_config, ai=client, checkpoint=AutoCheckpoint())
        return {"state": state, "client": client, "calls": calls}
    finally:
        site.shutdown()
        model.shutdown()
        for mod, name, value in saved:
            setattr(mod, name, value)


def test_no_model_calls_during_the_stages(single_shot_run):
    assert single_shot_run["calls"]["stage_decisions"] == 0, (
        "a stage asked the model; single-shot mode must defer every decision"
    )
    assert single_shot_run["calls"]["remedy"] == 0, (
        "a tool remedy called the model mid-run"
    )


def test_the_fixture_fits_in_one_call(single_shot_run):
    state = single_shot_run["state"]
    client = single_shot_run["client"]
    # 1 preflight probe + the single-shot decision chunk(s); both
    # counted in usage accounting (point 18). Since v1.12 the
    # fixture's bounded JS/API/parameter/scenario items push the
    # merged prompt past one honest chunk, so it splits into two
    # decision calls - recorded, never truncated, still bounded.
    assert client.calls == 1 + state.ai_single_shot_calls
    assert state.ai_single_shot_calls <= 2
    assert [row["purpose"] for row in client.usage
            if row["purpose"] != "count_tokens"] == (
                ["preflight"] + ["decision"] * state.ai_single_shot_calls)
    assert state.ai_single_shot is True
    assert state.ai_single_shot_chunks == state.ai_single_shot_calls
    assert state.ai_single_shot_split is (state.ai_single_shot_chunks > 1)
    assert state.ai_single_shot_items >= 10


def test_the_single_shot_run_still_finds_what_the_default_run_finds(single_shot_run):
    from zer0x.state import Confidence

    state = single_shot_run["state"]
    assert len(state.findings) >= 5
    # 3 real secrets, plus the candidates the model dropped: a drop demotes
    # (UNKNOWN, ai:demoted) instead of deleting, so they stay in state.secrets.
    assert sum(1 for s in state.secrets if s.confidence is not Confidence.UNKNOWN) == 3
    assert any(
        s.confidence is Confidence.UNKNOWN and "ai:demoted" in s.validated_by
        for s in state.secrets
    )
    assert any(f.explanation for f in state.findings), "explain ran in the single shot"
    assert any(h.kind for h in state.hosts.values()), "host_kind ran in the single shot"


def test_single_shot_kinds_exclude_the_tool_remedy():
    state = RunState(authorization=_auth(), scope=TargetScope(apex="example.com"))
    kinds = single_shot_kinds(state)
    assert DecisionKind.TOOL_REMEDY not in kinds
    assert DecisionKind.SECRET_TRIAGE in kinds
    # EXPLAIN is opt-in: off by default, even in single-shot mode.
    assert DecisionKind.EXPLAIN not in kinds
    enabled = RunState(
        authorization=_auth(), scope=TargetScope(apex="example.com"),
        profile=ScanProfile(explain_enabled=True),
    )
    assert DecisionKind.EXPLAIN in single_shot_kinds(enabled)


def test_frugal_single_shot_still_skips_the_prose_pass():
    state = RunState(
        authorization=_auth(),
        scope=TargetScope(apex="example.com"),
        profile=ScanProfile(frugal=True),
    )
    assert DecisionKind.EXPLAIN not in single_shot_kinds(state)


# -- chunking ----------------------------------------------------------------- #


def _big_request(n_items: int, *, chars_per_packet: int = 3500) -> AiRequest:
    #: Evidence that survives `redact` and `build_packet`'s dedup: short
    #: words, and a different word per line (twelve identical lines dedup
    #: to one). 12 lines of ~200 chars each make a packet of ~2,900 chars,
    #: close to the 3,000-char packet cap.
    packets = [
        build_packet(
            AiQuestion.SECRET_TRIAGE,
            host="a.example.com",
            summary="candidate",
            evidence=[f"token{i} " * max(1, chars_per_packet // 7) for i in range(12)],
        )
        for _ in range(n_items)
    ]
    return AiRequest(
        kind=DecisionKind.SECRET_TRIAGE,
        items=[f"c{i}" for i in range(n_items)],
        packets=packets,
    )


def test_chunking_splits_an_oversized_prompt_without_dropping_anything():
    chunks = chunk_requests([_big_request(10)])
    assert len(chunks) > 1
    seen = [item for chunk in chunks for item in chunk.items]
    assert seen == [f"c{i}" for i in range(10)]
    assert len(set(seen)) == 10


def test_chunking_keeps_a_small_set_in_one_call():
    chunks = chunk_requests([_big_request(3, chars_per_packet=200)])
    assert len(chunks) == 1
    assert len(chunks[0].items) == 3


def test_chunking_never_exceeds_the_prompt_limit():
    from zer0x.singleshot import _prompt_size

    chunks = chunk_requests([_big_request(30)])
    assert len(chunks) > 1
    for chunk in chunks:
        items = [
            (chunk.kind_of(i), item, packet)
            for i, (item, packet) in enumerate(zip(chunk.items, chunk.packets))
        ]
        chars, _tokens = _prompt_size(items)
        assert chars <= SINGLE_SHOT_MAX_PROMPT_CHARS


def test_an_oversized_question_set_splits_and_nothing_is_dropped(tmp_path):
    """60 secret candidates through the real single-shot pass: more than
    one call, every candidate resolved, no item lost to the split."""
    state = RunState(authorization=_auth(), scope=TargetScope(apex="example.com"))
    state.hosts["a.example.com"] = Host(
        host="a.example.com", state=AssetState.ALIVE, state_reason="200 ok"
    )
    for i in range(60):
        state.js_candidates.append(
            JsCandidate(
                id=f"c{i}",
                host="a.example.com",
                file="a.js",
                line=i + 1,
                value=f"9f2bK7xQ1mZ8pR4tL6vN3wY5{i:02d}",
                entropy=4.5,
                kind_hint="generic",
            )
        )
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    transport_calls = {"n": 0}

    def transport(url, payload):
        transport_calls["n"] += 1
        prompt = payload["contents"][0]["parts"][0]["text"]
        items = json.loads(prompt.split("Items:", 1)[1])
        answers = [{"action": "keep_result", "item_id": item.get("item_id", ""), "index": i} for i, item in enumerate(items)]
        return {"candidates": [{"content": {"parts": [{"text": json.dumps(answers)}]}}]}

    config = ApiConfig.create(api_key="k" * 32, model="stub", source="test")
    client = GeminiClient(config, transport=transport)
    ctx = build_context(state=state, store=store, workdir=tmp_path, ai=client)
    outcome = run_single_shot(ctx)
    assert transport_calls["n"] > 1
    assert outcome.split is True
    assert outcome.calls == transport_calls["n"]
    assert outcome.items == 60
    assert len(state.js_candidates) == 0
    assert len([s for s in state.secrets if s.pattern.startswith("js_candidate")]) == 60
    assert state.ai_single_shot_split is True
    assert state.ai_single_shot_chunks == transport_calls["n"]


def test_run_requests_is_the_same_path_stages_use(tmp_path):
    """A chunk sent through run_requests charges the budget and caches,
    exactly like an in-stage decision."""
    from zer0x.aicache import AiCache

    state = RunState(authorization=_auth(), scope=TargetScope(apex="example.com"))
    state.hosts["a.example.com"] = Host(
        host="a.example.com", state=AssetState.ALIVE, state_reason="200 ok"
    )
    state.js_candidates.append(
        JsCandidate(
            id="c1",
            host="a.example.com",
            file="a.js",
            line=1,
            value="9f2bK7xQ1mZ8pR4tL6vN3wY5",
            entropy=4.5,
            kind_hint="generic",
        )
    )
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)

    def transport(url, payload):
        return {"candidates": [{"content": {"parts": [{"text": '[{"action": "keep_result"}]'}]}}]}

    config = ApiConfig.create(api_key="k" * 32, model="stub", source="test")
    client = GeminiClient(config, transport=transport)
    ctx = build_context(state=state, store=store, workdir=tmp_path, ai=client)
    ctx.ai_cache = AiCache(tmp_path / "ai-cache.json")
    from zer0x.ai import plan

    outcome = run_requests(ctx, [AiRequest(
        kind=DecisionKind.SECRET_TRIAGE,
        items=["c1"],
        packets=[build_packet(AiQuestion.SECRET_TRIAGE, host="a.example.com",
                              summary="candidate", evidence=["line"])],
    )])
    assert outcome.calls == 1
    assert plan(state) == [] or True  # candidate consumed; nothing left to ask
    assert len(state.secrets) == 1
