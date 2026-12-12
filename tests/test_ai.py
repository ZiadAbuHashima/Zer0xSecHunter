import pytest

from zer0x.ai import (
    AiGate,
    AiQueue,
    AiQuestion,
    build_packet,
    gate_endpoint,
    gate_host,
    redact,
)
from zer0x.apidetect import from_js, from_observation
from zer0x.interfaces import Budget, BudgetExhausted
from zer0x.state import (
    AssetState,
    Budgets,
    Confidence,
    Host,
    RunState,
    ScanProfile,
    TargetScope,
    Authorization,
)
from datetime import date


def host(name="a.example.com", state=AssetState.ALIVE, reason="answered"):
    return Host(host=name, state=state, state_reason=reason)


def state_with(hosts=(), endpoints=()):
    state = RunState(
        authorization=Authorization(program="x", scope_text="*.example.com", issued_on=date(2026, 12, 1)),
        scope=TargetScope(apex="example.com"),
    )
    state.hosts = {h.host: h for h in hosts}
    state.endpoints = {e.key: e for e in endpoints}
    return state


def test_clean_states_never_ask():
    for asset_state in (AssetState.ALIVE, AssetState.NXDOMAIN, AssetState.HTTP_ERROR,
                        AssetState.REFUSED, AssetState.RESOLVED, AssetState.OUT_OF_SCOPE):
        assert not gate_host(host(state=asset_state))


def test_a_filtered_host_is_the_ambiguous_case():
    gate = gate_host(host(state=AssetState.FILTERED))
    assert gate.allowed
    assert gate.question is AiQuestion.FILTERED_HOST


def test_a_blocked_host_is_a_rule_not_a_question():
    assert not gate_host(host(state=AssetState.BLOCKED))


def test_a_confirmed_endpoint_is_decided():
    endpoint = from_observation(
        host="api.example.com", url="https://api.example.com/api/v1/users",
        method="GET", status_code=200, content_type="application/json", body_sample='{"a":1}',
    )
    js = from_js('fetch("/api/v1/users");', host="api.example.com", file="a.js")
    from zer0x.apidetect import merge
    merged = merge([endpoint, *js])[0]
    assert merged.confidence is Confidence.CONFIRMED
    assert not gate_endpoint(merged)


def test_an_endpoint_with_a_probe_is_decided():
    endpoint = from_js('fetch("/api/v1/users");', host="api.example.com", file="a.js")[0]
    endpoint.auth = "required"
    endpoint.response_shape = {"status": "401"}
    assert not gate_endpoint(endpoint)


def test_an_endpoint_with_one_weak_class_is_asked_about():
    endpoint = from_js('fetch("/api/v1/users");', host="api.example.com", file="a.js")[0]
    gate = gate_endpoint(endpoint)
    assert gate.allowed
    assert gate.question is AiQuestion.UNKNOWN_ENDPOINT


def test_redact_removes_scripts_tags_and_long_tokens():
    html = "<html><script>var key='" + "AK" + "IAQ7Z2XN4PLM8TKV3R" + "';</script><p>hello   world</p></html>"
    cleaned = redact(html)
    assert "AKIA" not in cleaned
    assert "<" not in cleaned
    assert "hello world" in cleaned


def test_redact_cuts_a_minified_line():
    assert redact("a" * 5000) == "[long-token]"
    assert len(redact("word " * 200)) == 200


def test_packet_is_bounded_and_deduplicated():
    packet = build_packet(
        AiQuestion.FILTERED_HOST, host="a.example.com",
        summary="filtered", evidence=["same line", "same line", "other line"],
    )
    items = packet["untrusted_evidence"]["items"]
    assert [i["text"] for i in items] == ["\u00absame line\u00bb", "\u00abother line\u00bb"]
    assert [i["id"] for i in items] == ["ev0", "ev1"]
    assert packet["evidence_ids"] == ["summary", "ev0", "ev1"]
    assert packet["trusted_metadata"] == {
        "question": "filtered_host", "host": "a.example.com"}
    assert packet["bytes"] <= 3000


def test_packet_never_exceeds_the_cap():
    packet = build_packet(AiQuestion.UNKNOWN_ENDPOINT, host="a.example.com",
                          evidence=[f"line {i} " + "word " * 80 for i in range(40)])
    assert packet["bytes"] <= 3000
    assert len(packet["untrusted_evidence"]["items"]) <= 12


def test_a_clean_run_asks_nothing():
    state = state_with(hosts=[host(), host("b.example.com", AssetState.NXDOMAIN, "no record")])
    queue = AiQueue(state, Budget(Budgets()))
    assert queue.collect() == []


def test_the_queue_collects_only_ambiguous_items():
    filtered = host("f.example.com", AssetState.FILTERED, "no answer after 2 retries")
    unknown = from_js('fetch("/api/v1/x");', host="f.example.com", file="a.js")[0]
    state = state_with(hosts=[filtered, host()], endpoints=[unknown])
    packets = AiQueue(state, Budget(Budgets())).collect()
    assert {p["question"] for p in packets} == {"filtered_host", "unknown_endpoint"}


def test_asking_charges_the_budget_and_the_cap_holds():
    budget = Budget(Budgets(max_ai_calls=1))
    queue = AiQueue(state_with(), budget)
    packet = build_packet(AiQuestion.FILTERED_HOST, host="a.example.com")
    queue.ask(packet)
    with pytest.raises(BudgetExhausted):
        queue.ask(packet)
