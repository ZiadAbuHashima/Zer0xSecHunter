"""Token-efficiency work (2026-12-10): model migration, batching, cache,
tiny outputs, usage logging, deterministic-first planning.

Every test here pins a behaviour the research report asked for, with the
number it asked for: Flash-Lite for classification, Flash only for the
prose pass, one call per stage, retry-then-split, a model-keyed cache,
`text/x.enum` for single-item classification, thinking minimal/low, and
per-call usage rows that make a saving measurable.
"""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest

from zer0x.actions import DecisionKind
from zer0x.ai import (
    MODEL_CLASSIFY,
    MODEL_SYNTHESIS,
    RETIRED_MODELS,
    AiRequest,
    build_packet,
    AiQuestion,
    plan,
)
from zer0x.aicache import AiCache, SCHEMA_VERSION, cache_key
from zer0x.apikey import ApiConfig, load_api_config
from zer0x.decide import run_decisions, run_requests
from zer0x.runner import GeminiClient, build_context
from zer0x.state import (
    AssetState,
    Authorization,
    Budgets,
    Host,
    HttpFingerprint,
    JsCandidate,
    RunState,
    ScanProfile,
    Secret,
    StateStore,
    TargetScope,
)


def _auth():
    return Authorization(
        program="token-efficiency test",
        authorized_by="operator",
        scope_text="loopback fixture only",
        issued_on=date.today(),
    )


def _state():
    return RunState(authorization=_auth(), scope=TargetScope(apex="example.com"))


def _answering_host(name: str, *, kind: str = "") -> Host:
    return Host(
        host=name,
        state=AssetState.ALIVE,
        state_reason="200 ok",
        kind=kind,
        http=HttpFingerprint(url=f"https://{name}/", status_code=200, title="App", server="nginx"),
    )


def _stub_transport(counter, *, answers_by_kind=None, usage=None):
    """Answer every item from its kind, the way the fixture stub does."""
    defaults = {
        "host_kind": {"action": "tag_host", "kind": "application"},
        "deep_crawl": {"action": "crawl_deep"},
        "secret_triage": {"action": "keep_result"},
        "result_reality": {"action": "keep_result"},
        "version_inference": {"action": "record_version", "version": "1.2.3", "component": "x"},
        "correlate": {"action": "group_hosts", "group": "g1", "hosts": []},
        "advisory_lead": {"action": "propose_advisory", "advisories": []},
        "explain": {"action": "explain", "text": "a short explanation"},
    }
    table = {**defaults, **(answers_by_kind or {})}

    def transport(url, payload):
        counter["n"] += 1
        counter.setdefault("payloads", []).append(payload)
        counter.setdefault("urls", []).append(url)
        prompt = payload["contents"][0]["parts"][0]["text"]
        kind = ""
        for line in prompt.splitlines():
            if line.startswith("Decision: "):
                kind = line.split("Decision: ", 1)[1].strip()
                break
        try:
            items = json.loads(prompt.split("Items:", 1)[1])
        except (IndexError, ValueError):
            items = [{"kind": "host_kind"}]
        answers = [
            {**table.get(str(item.get("kind") or kind), {}),
             "item_id": item.get("item_id", ""), "index": i,
             "evidence_ids": item.get("evidence_ids", [])}
            for i, item in enumerate(items)
        ]
        body = {"candidates": [{"content": {"parts": [{"text": json.dumps(answers)}]}}]}
        if usage is not None:
            body["usageMetadata"] = dict(usage)
        return body

    return transport


def _client(tmp_path, counter, *, model=MODEL_CLASSIFY, usage=None, answers_by_kind=None):
    config = ApiConfig.create(api_key="k" * 32, model=model, source="test")
    return GeminiClient(
        config,
        transport=_stub_transport(counter, answers_by_kind=answers_by_kind, usage=usage),
    )


def _ctx(tmp_path, state, client):
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    return build_context(state=state, store=store, workdir=tmp_path, ai=client)


# -- 1. model migration ----------------------------------------------------- #


def test_model_constants_are_the_live_models_not_the_dead_one():
    assert MODEL_CLASSIFY == "gemini-3.5-flash-lite"
    assert MODEL_SYNTHESIS == "gemini-3.8-flash"
    assert "gemini-2.0-flash" in RETIRED_MODELS
    assert "gemini-2.5-flash" in RETIRED_MODELS
    assert MODEL_CLASSIFY not in RETIRED_MODELS
    assert MODEL_SYNTHESIS not in RETIRED_MODELS


def test_model_for_routes_prose_to_synthesis_and_classification_to_lite():
    config = ApiConfig.create(api_key="k" * 32, model=MODEL_CLASSIFY, source="test")
    client = GeminiClient(config, transport=lambda u, p: {})
    explain = AiRequest(DecisionKind.EXPLAIN, ["f1"], [{"summary": "x"}])
    assert client.model_for(explain) == MODEL_SYNTHESIS
    kinds = AiRequest(DecisionKind.HOST_KIND, ["h1"], [{"summary": "x"}])
    assert client.model_for(kinds) == MODEL_CLASSIFY
    mixed = AiRequest(
        DecisionKind.HOST_KIND, ["h1", "f1"], [{"summary": "x"}, {"summary": "y"}],
        item_kinds=[DecisionKind.HOST_KIND, DecisionKind.EXPLAIN],
    )
    assert client.model_for(mixed) == MODEL_CLASSIFY
    assert client.synthesis_model == MODEL_SYNTHESIS


def test_an_explicit_synthesis_model_wins_over_the_default():
    config = ApiConfig.create(
        api_key="k" * 32, model=MODEL_CLASSIFY, source="test",
        synthesis_model="gemini-3.6-flash",
    )
    client = GeminiClient(config, transport=lambda u, p: {})
    assert client.synthesis_model == "gemini-3.6-flash"
    explain = AiRequest(DecisionKind.EXPLAIN, ["f1"], [{"summary": "x"}])
    assert client.model_for(explain) == "gemini-3.6-flash"


def test_config_example_names_the_live_default():
    text = (Path(__file__).resolve().parents[1] / "config.yaml.example").read_text()
    assert 'model: "gemini-3.5-flash-lite"' in text
    assert 'synthesis_model: "gemini-3.8-flash"' in text
    assert 'model: "gemini-2.0-flash"' not in text


def test_synthesis_model_round_trips_through_a_config_file(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text(
        'api_key: "kKkKkKkKkKkKkKkKkKkKkKkKkKkKkK"\n'
        'model: "gemini-3.5-flash-lite"\n'
        'synthesis_model: "gemini-3.6-flash"\n',
        encoding="utf-8",
    )
    config = load_api_config(path, environ={})
    assert config.model == "gemini-3.5-flash-lite"
    assert config.synthesis_model == "gemini-3.6-flash"


# -- 2. deterministic rules before the LLM ---------------------------------- #


def test_plan_counts_what_the_rules_already_settled():
    state = _state()
    state.hosts["a.example.com"] = _answering_host("a.example.com", kind="application")
    state.hosts["b.example.com"] = _answering_host("b.example.com")
    requests = plan(state, kinds=[DecisionKind.HOST_KIND])
    assert [r.items for r in requests] == [["b.example.com"]]
    assert state.ai_deterministic_skipped == {"host_kind": 1}


def test_plan_dedups_secret_candidates_and_skips_what_is_already_a_secret():
    state = _state()
    state.hosts["a.example.com"] = _answering_host("a.example.com")
    state.secrets.append(Secret(
        host="a.example.com", file="a.js", line=1, kind="api_key",
        pattern="rule", value="SAMEVALUE123456", entropy=4.0,
    ))
    for i, value in enumerate(["SAMEVALUE123456", "NEWVALUE123456", "NEWVALUE123456"]):
        state.js_candidates.append(JsCandidate(
            id=f"c{i}", host="a.example.com", file="a.js", line=i + 1,
            value=value, entropy=4.5, kind_hint="generic",
        ))
    requests = plan(state, kinds=[DecisionKind.SECRET_TRIAGE])
    assert [item for r in requests for item in r.items] == ["c1"]
    assert state.ai_deterministic_skipped == {"secret_triage": 2}


def test_plan_asks_nothing_when_the_rules_settled_everything():
    state = _state()
    state.hosts["a.example.com"] = _answering_host("a.example.com", kind="application")
    assert plan(state, kinds=[DecisionKind.HOST_KIND]) == []
    assert state.ai_deterministic_skipped == {"host_kind": 1}


# -- 3. batching: one call per stage ---------------------------------------- #


def test_run_decisions_batches_many_items_into_one_call_per_stage(tmp_path):
    state = _state()
    for i in range(12):
        state.hosts[f"h{i}.example.com"] = _answering_host(f"h{i}.example.com")
    for i in range(25):
        state.js_candidates.append(JsCandidate(
            id=f"c{i}", host="h0.example.com", file="a.js", line=i + 1,
            value=f"V{i:03d}alueSecret123456", entropy=4.5, kind_hint="generic",
        ))
    counter = {"n": 0}
    client = _client(tmp_path, counter)
    ctx = _ctx(tmp_path, state, client)
    outcome = run_decisions(ctx, [DecisionKind.HOST_KIND, DecisionKind.SECRET_TRIAGE])
    # host_kind is one phase (1 call), secret_triage is another (25 items ->
    # 2 chunks of 20 + 5). No per-item calls, no per-kind-per-batch calls.
    assert counter["n"] == 3
    assert outcome.calls == 3
    assert len(outcome.applied) == 12 + 25
    assert not state.skipped_decisions


def test_an_oversized_stage_batch_splits_by_prompt_size_without_dropping(tmp_path):
    """12 near-max packets cannot fit in one 30,000-char prompt: they split,
    and every item is still applied."""
    state = _state()
    state.hosts["a.example.com"] = _answering_host("a.example.com")
    packets = [
        build_packet(
            AiQuestion.SECRET_TRIAGE, host="a.example.com",
            summary="candidate",
            evidence=[f"token{i} " * 40 for i in range(12)],
        )
        for _ in range(12)
    ]
    assert all(p["bytes"] > 2000 for p in packets)
    for i in range(12):
        state.js_candidates.append(JsCandidate(
            id=f"c{i}", host="a.example.com", file="a.js", line=i + 1,
            value=f"V{i}alueSecret123456", entropy=4.5, kind_hint="generic",
        ))
    counter = {"n": 0}
    client = _client(tmp_path, counter)
    ctx = _ctx(tmp_path, state, client)
    #: Chunking happens in `run_decisions`/`run_single_shot`, not in
    #: `run_requests` (which sends what it is given): chunk first, then
    #: send the chunks.
    from zer0x.batching import chunk_requests

    request = AiRequest(
        kind=DecisionKind.SECRET_TRIAGE,
        items=[f"c{i}" for i in range(12)],
        packets=packets,
    )
    chunks = chunk_requests([request])
    assert len(chunks) > 1
    outcome = run_requests(ctx, chunks)
    assert counter["n"] == len(chunks) > 1
    assert len(state.secrets) == 12
    assert not state.skipped_decisions
    assert len(outcome.applied) == 12


def test_a_failed_answer_is_retried_once_then_split_in_half(tmp_path):
    state = _state()
    state.hosts["a.example.com"] = _answering_host("a.example.com")
    for i in range(4):
        state.js_candidates.append(JsCandidate(
            id=f"c{i}", host="a.example.com", file="a.js", line=i + 1,
            value=f"V{i}alueSecret123456", entropy=4.5, kind_hint="generic",
        ))
    calls = {"n": 0}

    def transport(url, payload):
        calls["n"] += 1
        if calls["n"] <= 2:
            return {"candidates": [{"content": {"parts": [{"text": "not json"}]}}]}
        prompt = payload["contents"][0]["parts"][0]["text"]
        items = json.loads(prompt.split("Items:", 1)[1])
        answers = [{"action": "keep_result", "item_id": item.get("item_id", ""),
                    "index": i} for i, item in enumerate(items)]
        return {"candidates": [{"content": {"parts": [{"text": json.dumps(answers)}]}}]}

    config = ApiConfig.create(api_key="k" * 32, model=MODEL_CLASSIFY, source="test")
    client = GeminiClient(config, transport=transport)
    ctx = _ctx(tmp_path, state, client)
    outcome = run_decisions(ctx, [DecisionKind.SECRET_TRIAGE])
    # Send 1 fails, retry 2 fails, then the split halves both answer.
    assert calls["n"] == 4
    assert outcome.calls == 4
    assert len(state.secrets) == 4
    assert not state.skipped_decisions


def test_a_batch_that_never_parses_splits_down_to_singles_and_nothing_is_dropped(tmp_path):
    state = _state()
    state.hosts["a.example.com"] = _answering_host("a.example.com")
    for i in range(4):
        state.js_candidates.append(JsCandidate(
            id=f"c{i}", host="a.example.com", file="a.js", line=i + 1,
            value=f"V{i}alueSecret123456", entropy=4.5, kind_hint="generic",
        ))
    calls = {"n": 0}

    def transport(url, payload):
        calls["n"] += 1
        return {"candidates": [{"content": {"parts": [{"text": "not json"}]}}]}

    config = ApiConfig.create(api_key="k" * 32, model=MODEL_CLASSIFY, source="test")
    client = GeminiClient(config, transport=transport)
    ctx = _ctx(tmp_path, state, client)
    outcome = run_decisions(ctx, [DecisionKind.SECRET_TRIAGE])
    # 2 (whole) + 2 x 2 (halves) + 4 x 2 (singles) = 14 sends, then give up.
    assert calls["n"] == 14
    assert len(state.skipped_decisions) == 4
    assert {row.item for row in state.skipped_decisions} == {"c0", "c1", "c2", "c3"}
    assert not state.secrets
    assert outcome.skipped


def test_an_answer_with_another_items_index_is_not_applied(tmp_path):
    state = _state()
    state.hosts["a.example.com"] = _answering_host("a.example.com")
    for i in range(2):
        state.js_candidates.append(JsCandidate(
            id=f"c{i}", host="a.example.com", file="a.js", line=i + 1,
            value=f"V{i}alueSecret123456", entropy=4.5, kind_hint="generic",
        ))

    def transport(url, payload):
        answers = [
            {"action": "keep_result", "index": 1},
            {"action": "keep_result", "index": 0},
        ]
        return {"candidates": [{"content": {"parts": [{"text": json.dumps(answers)}]}}]}

    config = ApiConfig.create(api_key="k" * 32, model=MODEL_CLASSIFY, source="test")
    client = GeminiClient(config, transport=transport)
    ctx = _ctx(tmp_path, state, client)
    outcome = run_decisions(ctx, [DecisionKind.SECRET_TRIAGE])
    assert len(state.secrets) == 0
    assert outcome.applied == []


# -- 4. exact-hash cache, keyed on model + schema --------------------------- #


def test_cache_key_changes_with_the_model_but_not_with_key_order():
    packet = build_packet(AiQuestion.SECRET_TRIAGE, host="a.example.com",
                          summary="candidate", evidence=["line"])
    same = build_packet(AiQuestion.SECRET_TRIAGE, host="a.example.com",
                        summary="candidate", evidence=["line"])
    assert cache_key("secret_triage", "c1", packet, model=MODEL_CLASSIFY) == cache_key(
        "secret_triage", "c1", same, model=MODEL_CLASSIFY
    )
    assert cache_key("secret_triage", "c1", packet, model=MODEL_CLASSIFY) != cache_key(
        "secret_triage", "c1", packet, model=MODEL_SYNTHESIS
    )
    assert cache_key("secret_triage", "c1", packet, model=MODEL_CLASSIFY) != cache_key(
        "secret_triage", "c1", packet, model=MODEL_CLASSIFY, schema="v3"
    )
    assert SCHEMA_VERSION == "v2"


def test_a_different_model_re_asks_instead_of_reusing_the_answer(tmp_path):
    state = _state()
    state.hosts["a.example.com"] = _answering_host("a.example.com")
    counter = {"n": 0}
    cache = AiCache(tmp_path / "ai-cache.json")
    request = AiRequest(
        kind=DecisionKind.HOST_KIND, items=["a.example.com"],
        packets=[build_packet(AiQuestion.HOST_KIND, host="a.example.com",
                              summary="200 ok", evidence=["200"])],
    )
    for model in (MODEL_CLASSIFY, MODEL_SYNTHESIS):
        config = ApiConfig.create(api_key="k" * 32, model=model, source="test")
        client = GeminiClient(config, transport=_stub_transport(counter))
        ctx = _ctx(tmp_path, state, client)
        ctx.ai_cache = cache
        run_requests(ctx, [request])
    assert counter["n"] == 2
    assert len(cache._data) == 2


def test_only_an_applied_answer_is_cached(tmp_path):
    state = _state()
    state.hosts["a.example.com"] = _answering_host("a.example.com")
    state.js_candidates.append(JsCandidate(
        id="c1", host="a.example.com", file="a.js", line=1,
        value="V1alueSecret123456", entropy=4.5, kind_hint="generic",
    ))
    counter = {"n": 0}
    cache = AiCache(tmp_path / "ai-cache.json")
    config = ApiConfig.create(api_key="k" * 32, model=MODEL_CLASSIFY, source="test")
    client = GeminiClient(
        config,
        transport=_stub_transport(counter, answers_by_kind={"secret_triage": {"action": "not_a_real_action"}}),
    )
    ctx = _ctx(tmp_path, state, client)
    ctx.ai_cache = cache
    run_requests(ctx, [AiRequest(
        kind=DecisionKind.SECRET_TRIAGE, items=["c1"],
        packets=[build_packet(AiQuestion.SECRET_TRIAGE, host="a.example.com",
                              summary="candidate", evidence=["line"])],
    )])
    #: The refused answer is retried once (single item, so no split), then
    #: recorded as skipped — and never cached, so a later run asks again.
    assert counter["n"] == 2
    assert cache._data == {}
    assert not state.secrets


# -- 5. tiny structured output ---------------------------------------------- #


def test_a_single_classification_call_uses_text_x_enum(tmp_path):
    counter = {"n": 0}
    client = _client(tmp_path, counter)
    request = AiRequest(
        kind=DecisionKind.DEEP_CRAWL, items=["a.example.com"],
        packets=[build_packet(AiQuestion.DEEP_CRAWL, host="a.example.com",
                              summary="App | nginx", evidence=["App"])],
    )
    answers = client.decide(request)
    assert answers[0]["action"] == "crawl_deep"
    assert answers[0]["item_id"] == "deep_crawl:a.example.com"
    payload = counter["payloads"][0]
    generation = payload["generationConfig"]
    assert generation["responseMimeType"] == "text/x.enum"
    assert generation["responseSchema"] == {"type": "STRING", "enum": ["crawl_deep", "crawl_shallow"]}
    assert generation["maxOutputTokens"] == 16
    assert generation["thinkingConfig"] == {"thinkingLevel": "minimal"}
    assert "gemini-3.5-flash-lite" in counter["urls"][0]


def test_a_json_array_answer_is_still_accepted_for_an_enum_call(tmp_path):
    counter = {"n": 0}
    config = ApiConfig.create(api_key="k" * 32, model=MODEL_CLASSIFY, source="test")

    def transport(url, payload):
        counter["n"] += 1
        return {"candidates": [{"content": {"parts": [
            {"text": '[{"action": "crawl_deep"}]'}]}}]}

    client = GeminiClient(config, transport=transport)
    request = AiRequest(
        kind=DecisionKind.DEEP_CRAWL, items=["a.example.com"],
        packets=[build_packet(AiQuestion.DEEP_CRAWL, host="a.example.com",
                              summary="App | nginx", evidence=["App"])],
    )
    answers = client.decide(request)
    assert answers[0]["action"] == "crawl_deep"
    assert answers[0]["item_id"] == "deep_crawl:a.example.com"


def test_a_batch_call_stays_a_json_array_not_an_enum(tmp_path):
    counter = {"n": 0}
    client = _client(tmp_path, counter)
    request = AiRequest(
        kind=DecisionKind.HOST_KIND, items=["a.example.com", "b.example.com"],
        packets=[
            build_packet(AiQuestion.HOST_KIND, host="a.example.com", summary="200 ok", evidence=["200"]),
            build_packet(AiQuestion.HOST_KIND, host="b.example.com", summary="200 ok", evidence=["200"]),
        ],
    )
    client.decide(request)
    generation = counter["payloads"][0]["generationConfig"]
    assert "responseMimeType" not in generation
    assert generation["thinkingConfig"] == {"thinkingLevel": "minimal"}


def test_the_prose_pass_gets_thinking_low_and_the_synthesis_model(tmp_path):
    counter = {"n": 0}
    client = _client(tmp_path, counter)
    request = AiRequest(
        kind=DecisionKind.EXPLAIN, items=["f1"],
        packets=[build_packet(AiQuestion.EXPLAIN, host="a.example.com",
                              summary="finding", evidence=["e1"])],
    )
    client.decide(request)
    payload = counter["payloads"][0]
    assert "gemini-3.8-flash" in counter["urls"][0]
    assert payload["generationConfig"]["thinkingConfig"] == {"thinkingLevel": "low"}


def test_a_non_3x_model_gets_no_thinking_config(tmp_path):
    counter = {"n": 0}
    config = ApiConfig.create(api_key="k" * 32, model="stub-model", source="test")
    client = GeminiClient(config, transport=_stub_transport(counter))
    request = AiRequest(
        kind=DecisionKind.HOST_KIND, items=["a.example.com", "b.example.com"],
        packets=[
            build_packet(AiQuestion.HOST_KIND, host="a.example.com", summary="200 ok", evidence=["200"]),
            build_packet(AiQuestion.HOST_KIND, host="b.example.com", summary="200 ok", evidence=["200"]),
        ],
    )
    client.decide(request)
    assert "thinkingConfig" not in counter["payloads"][0]["generationConfig"]


def test_output_caps_are_256_classification_and_512_synthesis():
    from zer0x.ai import OUTPUT_CAP_BY_KIND, output_cap

    assert OUTPUT_CAP_BY_KIND[DecisionKind.HOST_KIND] == 256
    assert OUTPUT_CAP_BY_KIND[DecisionKind.SECRET_TRIAGE] == 256
    # No ADVISORY_LEAD cap any more: the model never proposes advisories.
    assert DecisionKind.ADVISORY_LEAD not in OUTPUT_CAP_BY_KIND
    assert OUTPUT_CAP_BY_KIND[DecisionKind.EXPLAIN] == 512
    request = AiRequest(
        DecisionKind.HOST_KIND, [f"h{i}" for i in range(20)],
        [{"summary": "x"} for _ in range(20)],
    )
    assert output_cap(request) == 2400  # 20 x 256, inside the ceiling


def test_a_chunked_prompts_items_json_is_never_cut_mid_item(tmp_path):
    """Regression: `_prompt_for` used to slice the items JSON at 20,000
    chars while the chunker allowed 30,000-char prompts, so a legal chunk
    arrived at the model as invalid JSON and the whole call was lost."""
    from zer0x.batching import chunk_requests

    packets = [
        build_packet(
            AiQuestion.SECRET_TRIAGE, host="a.example.com",
            summary="candidate",
            evidence=[f"token{i} " * 40 for i in range(12)],
        )
        for _ in range(12)
    ]
    request = AiRequest(
        kind=DecisionKind.SECRET_TRIAGE,
        items=[f"c{i}" for i in range(12)],
        packets=packets,
    )
    counter = {"n": 0}
    client = _client(tmp_path, counter)
    for chunk in chunk_requests([request]):
        prompt = client._prompt_for(chunk)
        items = json.loads(prompt.split("Items:", 1)[1])
        assert len(items) == len(chunk.items)
        assert [item["index"] for item in items] == list(range(len(chunk.items)))


# -- 6. truncated input ------------------------------------------------------ #


def test_a_packet_never_exceeds_3000_chars_and_lines_are_cut_to_200():
    from zer0x.ai import MAX_LINE_CHARS, MAX_PACKET_CHARS, redact

    assert MAX_PACKET_CHARS == 3000
    assert MAX_LINE_CHARS == 200
    assert len(redact("word " * 200)) == 200
    packet = build_packet(
        AiQuestion.UNKNOWN_ENDPOINT, host="a.example.com",
        evidence=[f"line {i} " + "word " * 80 for i in range(40)],
    )
    assert packet["bytes"] <= 3000


# -- 7. per-call usage logging + countTokens --------------------------------- #


def test_usage_rows_carry_cached_thoughts_latency_and_model(tmp_path):
    counter = {"n": 0}
    client = _client(tmp_path, counter, usage={
        "promptTokenCount": 100,
        "cachedContentTokenCount": 40,
        "thoughtsTokenCount": 12,
        "candidatesTokenCount": 30,
        "totalTokenCount": 142,
    })
    request = AiRequest(
        kind=DecisionKind.HOST_KIND, items=["a.example.com", "b.example.com"],
        packets=[
            build_packet(AiQuestion.HOST_KIND, host="a.example.com", summary="200 ok", evidence=["200"]),
            build_packet(AiQuestion.HOST_KIND, host="b.example.com", summary="200 ok", evidence=["200"]),
        ],
    )
    client.decide(request)
    row = client.usage[-1]
    assert row["model"] == MODEL_CLASSIFY
    assert row["prompt_tokens_provider"] == 100
    assert row["cached_tokens"] == 40
    assert row["thoughts_tokens"] == 12
    assert row["output_tokens_provider"] == 30
    assert isinstance(row["latency_ms"], float)
    assert row["latency_ms"] >= 0


def test_the_call_log_row_carries_the_same_fields(monkeypatch):
    from zer0x import runner as runner_mod

    from zer0x import calllog as calllog_mod

    recorded: list[dict] = []
    monkeypatch.setattr(calllog_mod, "record", lambda row: recorded.append(row) or True)
    monkeypatch.setattr(
        runner_mod, "_post_json",
        lambda url, payload, **kwargs: {
            "candidates": [{"content": {"parts": [{"text": "[]"}]}}],
            "usageMetadata": {
                "promptTokenCount": 50,
                "cachedContentTokenCount": 10,
                "thoughtsTokenCount": 3,
                "candidatesTokenCount": 5,
                "totalTokenCount": 58,
            },
        },
    )
    config = ApiConfig.create(api_key="k" * 32, model=MODEL_CLASSIFY, source="test")
    client = GeminiClient(config)
    request = AiRequest(
        kind=DecisionKind.HOST_KIND, items=["a.example.com", "b.example.com"],
        packets=[
            build_packet(AiQuestion.HOST_KIND, host="a.example.com", summary="200 ok", evidence=["200"]),
            build_packet(AiQuestion.HOST_KIND, host="b.example.com", summary="200 ok", evidence=["200"]),
        ],
    )
    client.decide(request)
    assert len(recorded) == 1
    row = recorded[0]
    assert row["model"] == MODEL_CLASSIFY
    assert row["cached_tokens"] == 10
    assert row["thoughts_tokens"] == 3
    assert isinstance(row["latency_ms"], float)


def test_count_tokens_uses_the_free_endpoint_and_returns_none_on_failure():
    counter = {"n": 0}
    config = ApiConfig.create(api_key="k" * 32, model=MODEL_CLASSIFY, source="test")

    def transport(url, payload):
        counter["n"] += 1
        assert url.endswith(":countTokens")
        return {"totalTokens": 42}

    client = GeminiClient(config, transport=transport)
    assert client.count_tokens("hello world") == 42
    assert counter["n"] == 1

    def failing(url, payload):
        raise RuntimeError("no network")

    client = GeminiClient(config, transport=failing)
    assert client.count_tokens("hello world") is None


def test_calllog_summarise_totals_cached_thoughts_and_latency():
    from zer0x import calllog

    rows = [
        {"ts": "2026-12-10T00:00:00+00:00", "kind": "host_kind", "model": MODEL_CLASSIFY,
         "status": "ok", "prompt_tokens": 100, "provider_tokens": 90,
         "cached_tokens": 40, "thoughts_tokens": 5, "latency_ms": 120.5},
        {"ts": "2026-12-10T01:00:00+00:00", "kind": "explain", "model": MODEL_SYNTHESIS,
         "status": "ok", "prompt_tokens": 200, "provider_tokens": 180,
         "cached_tokens": 0, "thoughts_tokens": 20, "latency_ms": 300.0},
    ]
    summary = calllog.summarise(rows, today="2026-12-10")
    assert summary["calls"] == 2
    assert summary["cached_tokens"] == 40
    assert summary["thoughts_tokens"] == 25
    assert summary["latency_ms"] == 420.5
    assert summary["by_model"] == {MODEL_CLASSIFY: 1, MODEL_SYNTHESIS: 1}
