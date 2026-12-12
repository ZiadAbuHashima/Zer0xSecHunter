"""The token budget counts tokens, and the report names the counter.

The old code charged `len(str(packet))` as if it were a token count: characters
of a dict repr, about four times a real token count. Conservative, so nothing
broke, but a cap that says tokens has to count tokens. These tests pin the
measurement and the fallback.
"""

import json

import pytest

from zer0x import tokens as tokencount
from zer0x.ai import AiRequest, build_packet, execute
from zer0x.actions import DecisionKind
from zer0x.interfaces import Budget, BudgetExhausted
from zer0x.runner import GeminiClient, _record_ai_usage
from zer0x.state import Budgets


@pytest.fixture(autouse=True)
def _clear_counter_cache():
    tokencount.get_counter.cache_clear()
    yield
    tokencount.get_counter.cache_clear()


def test_the_heuristic_counter_is_chars_over_four_rounded_up():
    counter = tokencount.HeuristicCounter()
    assert counter.count("") == 0
    assert counter.count("abcd") == 1
    assert counter.count("abcde") == 2
    assert counter.name.startswith("heuristic")


def test_a_real_tokenizer_is_used_when_it_is_installed(monkeypatch):
    monkeypatch.delenv("ZER0X_TOKENIZER", raising=False)
    counter = tokencount.get_counter()
    try:
        import tiktoken  # noqa: F401
    except Exception:
        assert counter.name.startswith("heuristic")
        return
    assert counter.name.startswith("tiktoken")
    assert counter.count("hello world") == 2


def test_the_fallback_can_be_forced_and_says_so(monkeypatch):
    monkeypatch.setenv("ZER0X_TOKENIZER", "heuristic")
    tokencount.get_counter.cache_clear()
    assert tokencount.get_counter().name == "heuristic:ceil(chars/4)"


def _client(monkeypatch, *, model="stub-model"):
    monkeypatch.setenv("ZER0X_TOKENIZER", "heuristic")
    tokencount.get_counter.cache_clear()
    from zer0x.apikey import ApiConfig

    sent: list[str] = []

    def transport(url, payload):
        sent.append(payload["contents"][0]["parts"][0]["text"])
        return {"candidates": [{"content": {"parts": [{"text": "[]"}]}}]}

    config = ApiConfig.create(api_key="k" * 20, model=model, source="test")
    client = GeminiClient(config, transport=transport)
    return client, sent


def _request():
    packet = build_packet(DecisionKind.EXPLAIN, host="a.example.com", summary="x", evidence=["y"])
    return AiRequest(DecisionKind.EXPLAIN, ["fnd_1"], [packet])


def test_the_price_is_the_count_of_the_prompt_that_is_actually_sent(monkeypatch):
    client, sent = _client(monkeypatch)
    request = _request()
    priced = client.price(request)
    client.decide(request)
    assert sent, "the client must have sent one prompt"
    # Price = prompt tokens + conservative output reserve (point 18):
    # charging the prompt alone understates the call by its answer.
    assert priced == tokencount.count(sent[0]) + client.output_reserve(request)
    assert client.usage[0]["prompt_tokens"] == tokencount.count(sent[0])
    assert client.usage[0]["charged_tokens"] == priced
    assert client.usage[0]["prompt_chars"] == len(sent[0])
    assert client.usage[0]["kind"] == "explain"


def test_the_budget_is_charged_tokens_not_packet_characters(monkeypatch):
    client, _sent = _client(monkeypatch)
    budget = Budget(Budgets())
    request = _request()
    state = _empty_state()
    execute([request], client=client, state=state, budget=budget)
    charged = budget.ai_tokens
    packet_chars = sum(p["chars"] for p in request.packets)
    assert charged == client.usage[0]["charged_tokens"]
    assert charged > client.usage[0]["prompt_tokens"]  # output reserve included
    assert charged != packet_chars, "the old code charged characters; it must not any more"
    assert charged > 0


def test_a_call_that_would_break_the_token_cap_is_never_sent(monkeypatch):
    client, sent = _client(monkeypatch)
    budget = Budget(Budgets(max_ai_tokens=1))
    with pytest.raises(BudgetExhausted) as exc:
        execute([_request()], client=client, state=_empty_state(), budget=budget)
    assert "token cap" in str(exc.value)
    assert sent == []
    assert budget.ai_calls == 0


def test_the_call_cap_says_which_cap_was_hit():
    budget = Budget(Budgets(max_ai_calls=0))
    with pytest.raises(BudgetExhausted) as exc:
        budget.take_ai(0)
    assert "call cap" in str(exc.value)


def test_the_measured_total_lands_on_the_state(monkeypatch):
    client, _sent = _client(monkeypatch)
    client.price(_request())
    client.decide(_request())
    state = _empty_state()
    _record_ai_usage(state, None, client)
    assert state.ai_calls == 1
    assert state.ai_tokens == client.usage[0]["charged_tokens"]
    assert state.ai_usage_summary["input_tokens_estimated"] == \
        client.usage[0]["prompt_tokens"]
    assert state.ai_token_counter.startswith("heuristic")
    assert state.ai_usage and state.ai_usage[0]["kind"] == "explain"


def test_a_client_that_sends_nothing_is_charged_nothing():
    from zer0x.runner import OfflineAiClient

    client = OfflineAiClient()
    budget = Budget(Budgets())
    execute([_request()], client=client, state=_empty_state(), budget=budget)
    assert budget.ai_tokens == 0
    assert client.usage if hasattr(client, "usage") else True


def _empty_state():
    from datetime import date

    from zer0x.state import Authorization, RunState, TargetScope

    return RunState(
        authorization=Authorization(
            program="p", scope_text="*.example.com", issued_on=date(2026, 12, 1)
        ),
        scope=TargetScope(apex="example.com"),
    )
