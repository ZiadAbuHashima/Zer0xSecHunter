"""Every cap, proven to stop the thing it caps.

A cap that exists in the config and is never read is worse than no cap: the
report prints it as if the run obeyed it. `test_every_cap_is_read_somewhere`
catches that class of bug; the tests above it prove the behaviour of each cap
that a run can actually hit.
"""

import threading
import time

import pytest

from zer0x.actions import AiAction, DecisionKind
from zer0x.crawl import MODE_HEADLESS, MODE_SKIP, plan_run
from zer0x.executor import Executor
from zer0x.interfaces import (
    AwaitingReview,
    Artifact,
    ArtifactKind,
    Budget,
    BudgetExhausted,
    ConcurrencyGate,
    HostRateLimiter,
    ManualCheckpoint,
    PipelineRunner,
    ScopeGate,
    ToolResult,
)
from zer0x.state import (
    AssetState,
    Authorization,
    Budgets,
    ChallengeProvider,
    ChallengeRecord,
    ChallengeResolution,
    CrawlPhase,
    Host,
    PipelineStage,
    RunState,
    ScanProfile,
    TargetScope,
)
from zer0x.http import GovernedClient, Response, UrllibTransport
from zer0x.apidetect import probe_plan
from zer0x.state import DiscoveryMethod, Endpoint, Confidence


# -- the budget caps -------------------------------------------------------- #


def test_host_cap_stops_the_run():
    budget = Budget(Budgets(max_hosts_crawl=2))
    budget.take_host()
    budget.take_host()
    with pytest.raises(BudgetExhausted):
        budget.take_host()


def test_page_caps_are_per_host_and_per_pass():
    budget = Budget(Budgets(shallow_pages_per_host=2, deep_pages_per_host=1))
    budget.take_page("a.example.com", CrawlPhase.SHALLOW)
    budget.take_page("a.example.com", CrawlPhase.SHALLOW)
    with pytest.raises(BudgetExhausted):
        budget.take_page("a.example.com", CrawlPhase.SHALLOW)
    budget.take_page("b.example.com", CrawlPhase.SHALLOW)  # another host: its own allowance
    budget.take_page("a.example.com", CrawlPhase.DEEP)
    with pytest.raises(BudgetExhausted):
        budget.take_page("a.example.com", CrawlPhase.DEEP)


def test_wayback_cap_stops_per_host():
    budget = Budget(Budgets(max_wayback_urls_per_host=1))
    budget.take_wayback("a.example.com")
    with pytest.raises(BudgetExhausted):
        budget.take_wayback("a.example.com")
    budget.take_wayback("b.example.com")


def test_api_probe_cap_stops_the_probing():
    budget = Budget(Budgets(max_api_probes=2))
    budget.take_api_probe()
    budget.take_api_probe()
    with pytest.raises(BudgetExhausted):
        budget.take_api_probe()


def test_kiterunner_is_off_at_zero_and_stops_at_its_cap():
    with pytest.raises(BudgetExhausted):
        Budget(Budgets(max_kiterunner_requests=0)).take_kiterunner()
    budget = Budget(Budgets(max_kiterunner_requests=2))
    budget.take_kiterunner()
    budget.take_kiterunner()
    with pytest.raises(BudgetExhausted):
        budget.take_kiterunner()


def test_wall_clock_is_advisory_and_never_stops_the_run():
    # v1.17 operator boundary: the wall clock warns and the run
    # continues; it must not truncate nmap/crawl or skip targets.
    class Clock:
        t = 0.0

        def __call__(self):
            return self.t

    clock = Clock()
    budget = Budget(Budgets(max_wall_clock_s=10), clock=clock)
    clock.t = 5
    assert budget.check() == ""
    clock.t = 11
    warning = budget.check()
    assert "advisory" in warning and "continuing" in warning


def test_ai_caps_stop_at_the_call_and_the_token_count():
    calls = Budget(Budgets(max_ai_calls=1))
    calls.take_ai(10)
    with pytest.raises(BudgetExhausted) as exc:
        calls.take_ai(10)
    assert "call cap" in str(exc.value)

    tokens = Budget(Budgets(max_ai_tokens=100))
    tokens.take_ai(90)
    with pytest.raises(BudgetExhausted) as exc:
        tokens.take_ai(20)
    assert "token cap" in str(exc.value)
    assert tokens.ai_calls == 1  # the refused call was not counted


# -- concurrency ------------------------------------------------------------ #


def test_global_concurrency_binds_under_load():
    gate = ConcurrencyGate(2)
    inside = []
    peak = []

    def work():
        with gate.slot():
            inside.append(1)
            peak.append(len(inside))
            time.sleep(0.01)
            inside.pop()

    threads = [threading.Thread(target=work) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert gate.peak <= 2
    assert max(peak) <= 2
    assert gate.waited >= 1


# -- retries and remedies --------------------------------------------------- #


class FailingTools:
    def __init__(self, stderr="some unknown explosion"):
        self.stderr = stderr
        self.calls = 0

    def run(self, argv, *, host=None, timeout_s=0.0, group=None):
        self.calls += 1
        return ToolResult(argv=list(argv), exit_code=1, stderr_tail=self.stderr)


class AlwaysRetry:
    def __init__(self):
        self.calls = 0

    def remedy(self, packet):
        self.calls += 1
        return "retry_same"

    def price_remedy(self, packet):
        return 10


def test_max_retries_per_tool_stops_the_retries():
    # a TLS handshake failure is the known error that earns a clean retry
    tools = FailingTools(stderr="tls handshake failed")
    executor = Executor(tools=tools, max_retries=2)
    executor.run(["nmap", "-sV"], host="a.example.com")
    assert tools.calls == 3  # the first attempt plus two retries, and no more


def test_the_remedy_quota_stops_the_model_calls():
    ai = AlwaysRetry()
    budget = Budget(Budgets(max_ai_calls=100))
    executor = Executor(tools=FailingTools(), ai=ai, budget=budget, max_retries=50, max_remedy_calls=3)
    result = executor.run(["nmap", "-sV"], host="a.example.com")
    assert ai.calls == 3
    assert budget.ai_calls == 3
    assert "quota" in result.note


def test_a_remedy_that_would_break_the_ai_cap_is_not_made():
    ai = AlwaysRetry()
    budget = Budget(Budgets(max_ai_calls=0))
    executor = Executor(tools=FailingTools(), ai=ai, budget=budget, max_retries=5)
    result = executor.run(["nmap"], host="a.example.com")
    assert ai.calls == 0
    assert "budget exhausted" in result.note


def test_the_known_error_table_answers_before_the_model_does():
    ai = AlwaysRetry()
    executor = Executor(tools=FailingTools(stderr="Host seems down."), ai=ai, max_retries=1)
    executor.run(["nmap", "-sV"], host="a.example.com")
    assert ai.calls == 0
    assert executor.attempts[0].remedy == AiAction.RETRY_PN.value
    assert any("-Pn" in attempt.argv for attempt in executor.attempts)


# -- the limiter's own cap -------------------------------------------------- #


def test_block_after_consecutive_stops_the_host():
    limiter = HostRateLimiter(rps_per_host=1000, global_rps=1000, block_after_consecutive=2)
    limiter.note_response("a.example.com", 429)
    assert not limiter.is_blocked("a.example.com")
    limiter.note_response("a.example.com", 429)
    assert limiter.is_blocked("a.example.com")
    with pytest.raises(Exception):
        limiter.acquire("a.example.com")


# -- crawl caps ------------------------------------------------------------- #


def _challenged(host: str) -> Host:
    item = Host(host=host, state=AssetState.CHALLENGED, state_reason="cf-chl interstitial")
    item.challenge = ChallengeRecord(
        provider=ChallengeProvider.CLOUDFLARE,
        marker="cf-chl",
        page_type="js_challenge",
        resolution=ChallengeResolution.NONE,
    )
    return item


def test_max_headless_attempts_caps_the_whole_run():
    # Plans are normal-first (headless never preventive); the cap is
    # enforced by the crawl stage at retry time - see
    # test_headless_katana run-cap test.
    profile = ScanProfile(max_headless_attempts=1)
    plans = plan_run([_challenged("a.example.com"), _challenged("b.example.com")], profile)
    assert [p.mode for p in plans].count(MODE_HEADLESS) == 0
    assert all(p.headless_fallback for p in plans)


def test_headless_attempts_per_host_zero_refuses_the_browser():
    profile = ScanProfile(headless_attempts_per_host=0)
    plans = plan_run([_challenged("a.example.com")], profile)
    assert plans[0].mode != MODE_HEADLESS
    assert plans[0].headless_fallback is False


# -- api probe methods ------------------------------------------------------ #


def _endpoint(method="GET") -> Endpoint:
    return Endpoint(
        key="/api/v1/users",
        host="a.example.com",
        method=method,
        discovery=DiscoveryMethod.JS_LITERAL,
        confidence=Confidence.INFERRED,
        raw_urls=["https://a.example.com/api/v1/users"],
    )


def test_api_probe_methods_only_allow_read_methods():
    assert probe_plan(_endpoint("GET"), methods=["GET", "HEAD"]) is not None
    assert probe_plan(_endpoint("GET"), methods=["HEAD"]) is None
    assert probe_plan(_endpoint("POST"), methods=["GET", "HEAD"]) is None
    assert probe_plan(_endpoint("GET"), methods=["POST", "PUT"]) is None  # nothing readable left


# -- retry-after and user agents -------------------------------------------- #


class ScriptedTransport:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = 0

    def get(self, url, *, timeout_s=0, max_bytes=0):
        self.calls += 1
        return self.responses.pop(0)


def _client(transport, **kwargs):
    gate = ScopeGate(TargetScope(apex="example.com", allowed_domains=["example.com"]))
    return GovernedClient(transport, gate=gate, **kwargs)


def test_retry_after_is_honoured_once_and_capped():
    transport = ScriptedTransport(
        [
            Response(url="https://a.example.com/", status=429, headers={"retry-after": "999"}, content_type="", body=""),
            Response(url="https://a.example.com/", status=200, headers={}, content_type="text/html", body="ok"),
        ]
    )
    slept = []
    client = _client(transport, retry_after_cap_s=5, sleep=slept.append)
    status, *_ = client.probe("https://a.example.com/")
    assert status == 200
    assert slept == [5.0]
    assert transport.calls == 2


def test_retry_after_can_be_switched_off():
    transport = ScriptedTransport(
        [Response(url="https://a.example.com/", status=429, headers={"retry-after": "30"}, content_type="", body="")]
    )
    slept = []
    client = _client(transport, respect_retry_after=False, sleep=slept.append)
    status, *_ = client.probe("https://a.example.com/")
    assert status == 429
    assert slept == []


def test_the_user_agent_rotation_is_used_and_named():
    transport = UrllibTransport(["ua-one", "ua-two"])
    assert [transport._user_agent() for _ in range(3)] == ["ua-one", "ua-two", "ua-one"]
    assert UrllibTransport()._user_agent() == "zer0x/1.3"


# -- nothing declared and left dead ----------------------------------------- #


def _sources():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1] / "zer0x"
    return "\n".join(
        p.read_text(encoding="utf-8") for p in root.glob("*.py") if p.name != "state.py"
    )


@pytest.mark.parametrize("field", sorted(Budgets().model_dump()))
def test_every_budget_cap_is_read_somewhere(field):
    text = _sources()
    assert f"budgets.{field}" in text or f"limits.{field}" in text, (
        f"{field} is declared in Budgets and never read: a cap the report prints and the run ignores"
    )


@pytest.mark.parametrize("field", sorted(ScanProfile().model_dump()))
def test_every_profile_setting_is_read_somewhere(field):
    assert f"profile.{field}" in _sources(), (
        f"{field} is declared in ScanProfile and never read"
    )
