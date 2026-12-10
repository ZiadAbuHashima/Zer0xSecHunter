"""The model transport must survive the failures a real key produces.

A scan that dies because a free-tier key answered 429 once is not a tool a
pentester can leave running, so these pin the retry and the degrade path.
"""

from __future__ import annotations

import io
import json
import urllib.error

import pytest

from zer0x import runner as runner_mod
from zer0x.actions import AiAction
from zer0x.executor import Executor
from zer0x.interfaces import ToolResult


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _http_error(code: int, retry_after: str | None = None):
    headers = {"Retry-After": retry_after} if retry_after else {}
    return urllib.error.HTTPError("https://x", code, "err", headers, io.BytesIO(b"{}"))


def test_post_json_retries_429_then_succeeds(monkeypatch):
    calls = {"n": 0}
    slept: list[float] = []

    def fake_urlopen(request, timeout=None):
        calls["n"] += 1
        if calls["n"] == 1:
            raise _http_error(429, retry_after="3")
        return _Resp(json.dumps({"ok": True}).encode())

    monkeypatch.setattr(runner_mod.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(runner_mod.time, "sleep", lambda s: slept.append(s))
    out = runner_mod._post_json("https://x", {}, timeout_s=1.0)
    assert out == {"ok": True}
    assert calls["n"] == 2
    assert slept == [3.0]  # the server's Retry-After, honoured


def test_post_json_backs_off_without_retry_after(monkeypatch):
    calls = {"n": 0}
    slept: list[float] = []

    def fake_urlopen(request, timeout=None):
        calls["n"] += 1
        if calls["n"] < 3:
            raise _http_error(503)
        return _Resp(json.dumps({"ok": 1}).encode())

    monkeypatch.setattr(runner_mod.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(runner_mod.time, "sleep", lambda s: slept.append(s))
    assert runner_mod._post_json("https://x", {}, timeout_s=1.0) == {"ok": 1}
    assert slept == [5.0, 10.0]


def test_post_json_does_not_retry_a_client_error(monkeypatch):
    calls = {"n": 0}

    def fake_urlopen(request, timeout=None):
        calls["n"] += 1
        raise _http_error(400)

    monkeypatch.setattr(runner_mod.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(runner_mod.time, "sleep", lambda s: None)
    with pytest.raises(RuntimeError, match="model HTTP 400"):
        runner_mod._post_json("https://x", {}, timeout_s=1.0)
    assert calls["n"] == 1


def test_post_json_gives_up_after_retries(monkeypatch):
    calls = {"n": 0}

    def fake_urlopen(request, timeout=None):
        calls["n"] += 1
        raise _http_error(429)

    monkeypatch.setattr(runner_mod.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(runner_mod.time, "sleep", lambda s: None)
    with pytest.raises(RuntimeError, match="model HTTP 429"):
        runner_mod._post_json("https://x", {}, timeout_s=1.0, retries=2)
    assert calls["n"] == 3


class _Boom:
    def remedy(self, packet):
        raise RuntimeError("model HTTP 429")

    def price_remedy(self, packet):
        return 10


class _Tool:
    def run(self, argv, *, host=None, timeout_s=0.0, group=None):
        return ToolResult(argv=list(argv), exit_code=3, stderr_tail="segfault at 0x0")


def test_executor_degrades_when_the_model_fails():
    executor = Executor(tools=_Tool(), ai=_Boom(), budget=None, max_retries=1)
    result = executor.run(["katana", "-u", "https://x"], host="x")
    assert result.exit_code == 3
    assert "model error" in result.note
    assert executor.attempts[-1].remedy == AiAction.STOP_TOOL.value


def test_a_retired_model_name_lists_what_the_key_can_reach(monkeypatch):
    """404 must say what to use instead: a retired name is the normal first run."""
    from zer0x.apikey import ApiConfig

    models = {
        "models": [
            {"name": "models/gemini-3.5-flash", "supportedGenerationMethods": ["generateContent"]},
            {"name": "models/embed-1", "supportedGenerationMethods": ["embedContent"]},
            {"name": "models/gemini-3.5-flash-lite", "supportedGenerationMethods": ["generateContent"]},
        ]
    }

    def fake_urlopen(request, timeout=None):
        if request.get_method() == "GET":
            return _Resp(json.dumps(models).encode())
        raise _http_error(404)

    monkeypatch.setattr(runner_mod.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(runner_mod.time, "sleep", lambda s: None)
    client = runner_mod.GeminiClient(ApiConfig.create(api_key="k" * 30, model="gemini-2.0-flash"), timeout_s=1.0)
    with pytest.raises(RuntimeError) as exc:
        client._generate("hello", kind="host_kind")
    message = str(exc.value)
    assert "gemini-2.0-flash" in message
    assert "gemini-3.5-flash" in message and "gemini-3.5-flash-lite" in message
    assert "embed-1" not in message  # only models that can answer a decision
