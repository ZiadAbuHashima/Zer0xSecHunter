"""Every failure path: what the tool does when something is wrong.

The rule the operator set is that a failure must not become a silent success. A
missing binary falls back to the built-in path, a dead model is recorded and the
run continues, a host that will not answer is recorded as silent, and a refusal
from the scope gate or the checkpoint stops the work rather than working around
it.
"""

import json
from datetime import date, timedelta

import pytest

from zer0x.actions import DecisionKind
from zer0x.apikey import ApiKeyError, load_api_config
from zer0x.challenge import ChallengeAction, detect_challenge, next_action
from zer0x.decide import run_decisions
from zer0x.executor import Executor
from zer0x.http import GovernedClient, ScopeRefusal
from zer0x.interfaces import (
    Artifact,
    ArtifactKind,
    AwaitingReview,
    ManualCheckpoint,
    PipelineRunner,
    ScopeGate,
    StateStore,
)
from zer0x.runner import GeminiClient, SubprocessToolRunner, build_context
from zer0x.state import (
    AssetState,
    Authorization,
    Budgets,
    Confidence,
    Finding,
    Host,
    IndicatorClass,
    PipelineStage,
    RunState,
    TargetScope,
)


# -- a missing tool --------------------------------------------------------- #


def test_a_missing_binary_is_a_typed_result_not_an_exception(tmp_path):
    runner = SubprocessToolRunner(tmp_path)
    result = runner.run(["definitely-not-installed-xyz", "--version"])
    assert result.exit_code == 127
    assert result.note == "binary_missing"


def test_a_missing_binary_stops_that_tool_without_killing_the_run(tmp_path):
    executor = Executor(tools=SubprocessToolRunner(tmp_path))
    result = executor.run(["definitely-not-installed-xyz"], host="a.example.com")
    assert result.exit_code == 127
    assert result.note.startswith("stop_tool")


def test_a_tool_that_hangs_is_killed_at_its_timeout(tmp_path):
    runner = SubprocessToolRunner(tmp_path)
    result = runner.run(["sleep", "5"], timeout_s=0.2)
    assert result.exit_code == 124
    assert result.note == "timeout"


# -- a missing or broken config --------------------------------------------- #


def test_a_missing_config_is_an_error_that_names_the_path(tmp_path):
    with pytest.raises(ApiKeyError) as exc:
        load_api_config(tmp_path / "nope.yaml", environ={})
    assert "not found" in str(exc.value)


def test_a_broken_config_is_refused(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text("this: [is not: valid yaml\n", encoding="utf-8")
    with pytest.raises(ApiKeyError):
        load_api_config(path, environ={})


def test_a_config_without_a_key_is_refused(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text("model: gemini-3.5-flash-lite\n", encoding="utf-8")
    with pytest.raises(ApiKeyError):
        load_api_config(path, environ={})


def test_the_error_never_contains_the_key(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text("api_key: super-secret-value-123\nmodel: ''\n", encoding="utf-8")
    with pytest.raises(ApiKeyError) as exc:
        load_api_config(path, environ={})
    assert "super-secret-value-123" not in str(exc.value)


# -- a model that fails ----------------------------------------------------- #


def _state_with_a_finding() -> RunState:
    state = RunState(
        authorization=Authorization(
            program="p", scope_text="*.example.com", issued_on=date(2026, 12, 1)
        ),
        scope=TargetScope(apex="example.com", allowed_domains=["example.com"]),
        ai_model="stub-model",
    )
    host = Host(host="www.example.com", state=AssetState.ALIVE, state_reason="200 on /")
    state.hosts[host.host] = host
    state.findings.append(
        Finding(
            host=host.host,
            category="idor_candidate",
            confidence=Confidence.INFERRED,
            indicator_classes=[IndicatorClass.HTTP],
        )
    )
    return state


def test_a_bad_key_stops_the_calls_and_keeps_the_run(tmp_path):
    from zer0x.apikey import ApiConfig

    def transport(url, payload):
        raise RuntimeError("model HTTP 401")

    config = ApiConfig.create(api_key="k" * 20, model="stub-model", source="test")
    client = GeminiClient(config, transport=transport)
    state = _state_with_a_finding()
    state.profile.explain_enabled = True  # EXPLAIN is opt-in; the test asks it explicitly
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    ctx = build_context(state=state, store=store, workdir=tmp_path, ai=client)

    outcome = run_decisions(ctx, [DecisionKind.EXPLAIN])
    assert outcome.calls >= 1
    assert "model error" in outcome.skipped
    assert state.ai_used is False


# -- a host that will not answer -------------------------------------------- #


class Boom:
    def __init__(self, exc):
        self.exc = exc
        self.calls = 0

    def get(self, url, *, timeout_s=0, max_bytes=0):
        self.calls += 1
        raise self.exc


def _client(transport):
    return GovernedClient(
        transport,
        gate=ScopeGate(TargetScope(apex="example.com", allowed_domains=["example.com"])),
    )


def test_an_unreachable_host_raises_and_is_recorded():
    client = _client(Boom(OSError("connection refused")))
    with pytest.raises(OSError):
        client.probe("https://www.example.com/")
    assert client.records and client.records[-1].error


def test_a_timeout_is_recorded_as_an_error():
    client = _client(Boom(TimeoutError("timed out")))
    with pytest.raises(TimeoutError):
        client.probe("https://www.example.com/")
    assert "TimeoutError" in client.records[-1].error


# -- the scope gate --------------------------------------------------------- #


def test_a_target_outside_scope_never_reaches_the_transport():
    transport = Boom(AssertionError("must not be called"))
    client = _client(transport)
    with pytest.raises(ScopeRefusal):
        client.probe("https://not-mine.example.org/")
    assert transport.calls == 0


def test_a_denied_suffix_is_refused():
    gate = ScopeGate(TargetScope(apex="example.com", deny_suffixes=["payments.example.com"]))
    assert not gate.check("https://payments.example.com/x").allowed


# -- a challenge page ------------------------------------------------------- #


CLOUDFLARE_PAGE = """<html><head><title>Just a moment...</title></head>
<body><div id="cf-challenge-running"></div><script>window._cf_chl_opt={}</script></body></html>"""


def test_a_challenge_page_is_classified_and_not_bypassed():
    record = detect_challenge(
        status_code=403,
        headers={"server": "cloudflare", "cf-ray": "abc123"},
        body=CLOUDFLARE_PAGE,
    )
    assert record is not None
    assert record.provider.value == "cloudflare"
    action, reason = next_action(record, headless_available=False)
    assert action is ChallengeAction.CLIENT_FIX
    assert "allowlist" in reason


def test_the_package_contains_no_captcha_solver_or_proxy_rotation():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1] / "zer0x"
    text = "\n".join(p.read_text(encoding="utf-8") for p in root.glob("*.py")).lower()
    for forbidden in ("2captcha", "anti-captcha", "anticaptcha", "capsolver", "solve_captcha", "captcha_service", "proxy_rotation", "rotating_proxy"):
        assert forbidden not in text


# -- the checkpoint --------------------------------------------------------- #


class OneStage:
    name = PipelineStage.ENUMERATE
    touches_target = True
    outputs = ArtifactKind.HOSTS

    def run(self, ctx):
        return Artifact.of(ArtifactKind.HOSTS, self.name, [])


def test_a_declined_checkpoint_stops_the_pipeline(tmp_path):
    state = _state_with_a_finding()
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    ctx = build_context(state=state, store=store, workdir=tmp_path)
    runner = PipelineRunner(
        store=store,
        ctx=ctx,
        stages=[OneStage()],
        checkpoint=ManualCheckpoint(answers={PipelineStage.ENUMERATE: False}),
    )
    with pytest.raises(AwaitingReview):
        runner.run()


def test_an_expired_authorization_is_informational_not_a_gate(tmp_path):
    # Phase-4 point 17: REJECTED by operator decision - no paperwork
    # gate (--program/--issued/--scope-text were removed for simple
    # -d/-s). A stale expiry in a saved state is noted, run proceeds.
    state = _state_with_a_finding()
    state.authorization.expires_on = date.today() - timedelta(days=1)
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    ctx = build_context(state=state, store=store, workdir=tmp_path)
    runner = PipelineRunner(
        store=store, ctx=ctx, stages=[OneStage()],
        checkpoint=ManualCheckpoint(answers={PipelineStage.ENUMERATE: True}),
    )
    artifacts = runner.run()  # proceeds, no PermissionError
    assert artifacts


# -- an empty result -------------------------------------------------------- #


def test_an_empty_tool_output_parses_to_nothing(tmp_path):
    from zer0x.stages import parse_katana_jsonl

    path = tmp_path / "empty.jsonl"
    path.write_text("", encoding="utf-8")
    assert parse_katana_jsonl(path) == []


def test_garbage_tool_output_is_skipped_not_crashed(tmp_path):
    from zer0x.stages import parse_katana_jsonl

    path = tmp_path / "junk.jsonl"
    path.write_text('{"url": "https://a.example.com/"}\nnot json at all\n', encoding="utf-8")
    rows = parse_katana_jsonl(path)
    assert len(rows) == 1
