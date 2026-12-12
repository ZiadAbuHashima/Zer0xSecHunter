from datetime import date

import pytest

from zer0x import ai
from zer0x.actions import ALLOWED, AiAction, DecisionKind, HostKind, actions_for, is_allowed
from zer0x.ai import (
    QUOTAS,
    AiRequest,
    apply_answer,
    correlation_clusters,
    execute,
    plan,
    worst_case_calls,
)
from zer0x.crawl import plan_run
from zer0x.executor import Executor, KNOWN_ERRORS, match_known_error
from zer0x.interfaces import Budget, BudgetExhausted, HostRateLimiter, ToolResult
from zer0x.state import (
    AssetState,
    Authorization,
    Budgets,
    Confidence,
    Endpoint,
    Finding,
    Host,
    HttpFingerprint,
    PortFinding,
    RunState,
    ScanProfile,
    Secret,
    SecretKind,
    TargetScope,
)


def state(**kw):
    s = RunState(
        authorization=Authorization(program="x", scope_text="*.example.com", issued_on=date(2026, 12, 1)),
        scope=TargetScope(apex="example.com"),
    )
    for k, v in kw.items():
        setattr(s, k, v)
    return s


def host(name, *, tech=("nginx",), title="Dashboard", ports=(), state_=AssetState.ALIVE, **kw):
    return Host(
        host=name, state=state_, state_reason="answered",
        http=HttpFingerprint(url=f"https://{name}", status_code=200, tech=list(tech), title=title,
                             content_type="text/html"),
        ports=list(ports), **kw,
    )


# -- the closed set --------------------------------------------------------- #


def test_every_decision_has_a_non_empty_action_set():
    # Active decisions have a closed action set; the three retired kinds
    # (correlate, version inference, advisory lead) have an empty set by
    # design: nothing may be asked or applied under them any more.
    retired = {
        DecisionKind.CORRELATE,
        DecisionKind.VERSION_INFERENCE,
        DecisionKind.ADVISORY_LEAD,
    }
    for kind in DecisionKind:
        if kind in retired:
            assert actions_for(kind) == frozenset()
        else:
            assert actions_for(kind)


def test_no_action_can_be_produced_outside_its_decision():
    assert not is_allowed(DecisionKind.EXPLAIN, AiAction.SKIP_HOST)
    assert not is_allowed(DecisionKind.RESULT_REALITY, AiAction.CRAWL_DEEP)
    assert is_allowed(DecisionKind.TOOL_REMEDY, AiAction.RETRY_PN)


def test_every_quota_fits_under_the_ai_cap():
    assert worst_case_calls() == 48
    assert worst_case_calls() <= Budgets().max_ai_calls
    assert worst_case_calls() == sum(q.max_calls for q in QUOTAS.values())


# -- planning --------------------------------------------------------------- #


def test_host_kind_is_batched_by_ten():
    hosts = [host(f"h{i}.example.com") for i in range(25)]
    requests = [r for r in plan(state(hosts={h.host: h for h in hosts})) if r.kind is DecisionKind.HOST_KIND]
    assert [r.count for r in requests] == [10, 10, 5]


def test_the_plan_never_exceeds_the_global_cap():
    hosts = [host(f"h{i}.example.com") for i in range(200)]
    requests = plan(state(hosts={h.host: h for h in hosts}), max_calls=7)
    assert len(requests) <= 7


def test_a_clean_state_plans_nothing():
    decided = host("a.example.com", kind="application", deep_crawl=True)
    assert plan(state(hosts={decided.host: decided})) == []


def test_a_service_port_decides_deep_without_asking():
    h = host("a.example.com", ports=[PortFinding(port=8080)])
    kinds = {r.kind for r in plan(state(hosts={h.host: h}))}
    assert DecisionKind.DEEP_CRAWL not in kinds


def test_the_ambiguous_host_is_asked_about():
    h = host("a.example.com")
    requests = plan(state(hosts={h.host: h}))
    kinds = {r.kind for r in requests}
    assert DecisionKind.DEEP_CRAWL in kinds
    assert DecisionKind.HOST_KIND in kinds


def test_provider_format_secrets_are_not_asked_about():
    structured = Secret(host="a.example.com", file="a.js", kind=SecretKind.CLOUD_KEY,
                        pattern="aws_access_key", value="AK" + "IAQ7Z2XN4PLM8TKV3R",  # fake, split for secret scanning
                        confidence=Confidence.CONFIRMED, validated_by=["content"])
    generic = Secret(host="a.example.com", file="a.js", kind=SecretKind.API_KEY,
                     pattern="generic_assignment", value="9f2bK7xQ1mZ8pR4tL6vN3wY5",
                     confidence=Confidence.INFERRED, validated_by=["content"])
    requests = plan(state(secrets=[structured, generic]))
    reality = [r for r in requests if r.kind is DecisionKind.RESULT_REALITY]
    assert sum(r.count for r in reality) == 1


def test_correlation_clusters_need_two_hosts():
    def with_favicon(name, mmh3):
        return Host(host=name, state=AssetState.ALIVE, state_reason="answered",
                    http=HttpFingerprint(url=f"https://{name}", status_code=200, favicon_mmh3=mmh3))

    a = with_favicon("a.example.com", "42")
    b = with_favicon("b.example.com", "42")
    c = with_favicon("c.example.com", "7")
    clusters = correlation_clusters(state(hosts={h.host: h for h in (a, b, c)}))
    assert list(clusters.values()) == [["a.example.com", "b.example.com"]]


# -- applying --------------------------------------------------------------- #


def test_a_host_kind_answer_tags_the_host():
    h = host("a.example.com")
    s = state(hosts={h.host: h})
    action = apply_answer(s, DecisionKind.HOST_KIND, "a.example.com",
                          {"action": "tag_host", "kind": "admin_panel"})
    assert action == "tag_host"
    assert s.hosts["a.example.com"].kind == "admin_panel"


def test_an_unknown_kind_value_is_ignored():
    h = host("a.example.com")
    s = state(hosts={h.host: h})
    assert apply_answer(s, DecisionKind.HOST_KIND, "a.example.com",
                        {"action": "tag_host", "kind": "rootkit"}) == ""
    assert s.hosts["a.example.com"].kind == ""


def test_an_action_outside_the_set_is_refused():
    h = host("a.example.com")
    s = state(hosts={h.host: h})
    assert apply_answer(s, DecisionKind.HOST_KIND, "a.example.com",
                        {"action": "skip_host"}) == ""


def test_dropping_a_secret_demotes_it_and_keeps_the_value():
    secret = Secret(host="a.example.com", file="a.js", kind=SecretKind.API_KEY,
                    pattern="generic_assignment", value="not-a-real-key-1234",
                    confidence=Confidence.INFERRED)
    s = state(secrets=[secret])
    apply_answer(s, DecisionKind.RESULT_REALITY, secret.id, {"action": "drop_result"})
    assert s.secrets[0].confidence is Confidence.UNKNOWN
    assert s.secrets[0].value == "not-a-real-key-1234"
    assert "ai:placeholder" in s.secrets[0].validated_by


def test_an_ai_answer_can_never_promote_to_confirmed():
    secret = Secret(host="a.example.com", file="a.js", kind=SecretKind.API_KEY,
                    pattern="generic_assignment", value="9f2bK7xQ1mZ8pR4tL6vN3wY5",
                    confidence=Confidence.INFERRED)
    s = state(secrets=[secret])
    apply_answer(s, DecisionKind.RESULT_REALITY, secret.id, {"action": "keep_result"})
    assert s.secrets[0].confidence is Confidence.INFERRED


def test_the_deep_crawl_answer_changes_the_plan():
    h = host("a.example.com")
    s = state(hosts={h.host: h})
    apply_answer(s, DecisionKind.DEEP_CRAWL, "a.example.com", {"action": "crawl_deep"})
    plans = plan_run([s.hosts["a.example.com"]], ScanProfile(), Budgets())
    assert plans[0].page_cap == Budgets().deep_pages_per_host


def test_explanation_is_prose_and_marked_as_such():
    finding = Finding(host="a.example.com", category="exposed_key", confidence=Confidence.INFERRED)
    s = state(findings=[finding])
    apply_answer(s, DecisionKind.EXPLAIN, finding.id,
                 {"action": "explain", "text": "<script>x</script>An AWS key sits in app.js."})
    assert finding.explanation_source == "ai"
    assert "<script>" not in finding.explanation
    assert "AWS key" in finding.explanation


# -- execution against the cap --------------------------------------------- #


class FakeClient:
    def __init__(self, answers=None):
        self.calls = 0
        self.remedy_calls = 0
        self.answers = answers or {}

    def decide(self, request: AiRequest):
        self.calls += 1
        return [
            {**self.answers.get(request.kind_of(i), {}),
             "item_id": request.item_id(i), "index": i}
            for i in range(len(request.items))
        ]

    def remedy(self, packet):
        self.remedy_calls += 1
        return self.answers.get("remedy")


def test_execute_charges_the_budget_and_stops_at_the_cap():
    hosts = [host(f"h{i}.example.com") for i in range(40)]
    s = state(hosts={h.host: h for h in hosts})
    requests = plan(s)
    client = FakeClient({DecisionKind.HOST_KIND: {"action": "tag_host", "kind": "application"}})
    budget = Budget(Budgets(max_ai_calls=2))
    execute(requests[:2], client=client, state=s, budget=budget)
    with pytest.raises(BudgetExhausted):
        execute(requests[2:3], client=client, state=s, budget=budget)


def test_execute_applies_the_answers():
    h = host("a.example.com")
    s = state(hosts={h.host: h})
    client = FakeClient({DecisionKind.HOST_KIND: {"action": "tag_host", "kind": "api_docs"}})
    applied = execute(plan(s), client=client, state=s, budget=Budget(Budgets()))
    assert "host_kind:a.example.com:tag_host" in applied
    assert s.hosts["a.example.com"].kind == "api_docs"


# -- executor --------------------------------------------------------------- #


class FakeTools:
    def __init__(self, results):
        self.results = list(results)
        self.calls = []

    def run(self, argv, *, host=None, timeout_s=120.0, group=None):
        self.calls.append(list(argv))
        return self.results.pop(0)


def result(exit_code=1, stderr=""):
    return ToolResult(argv=[], exit_code=exit_code, stderr_tail=stderr)


def test_a_known_error_uses_the_table_and_never_asks_the_ai():
    tools = FakeTools([result(stderr="Host seems down."), result(exit_code=0)])
    client = FakeClient()
    executor = Executor(tools=tools, ai=client)
    out = executor.run(["nmap", "-sV"], host="a.example.com")
    assert out.exit_code == 0
    assert client.calls == 0
    assert tools.calls[1][-1] == "-Pn"


def test_an_unknown_error_asks_the_ai_and_applies_its_remedy():
    tools = FakeTools([result(stderr="weird failure"), result(exit_code=0)])
    client = FakeClient({"remedy": "retry_same"})
    Executor(tools=tools, ai=client).run(["httpx"], host="a.example.com")
    assert client.remedy_calls == 1
    assert len(tools.calls) == 2


def test_an_answer_outside_the_set_falls_back_to_stop():
    tools = FakeTools([result(stderr="weird failure")])
    client = FakeClient({"remedy": "crawl_deep"})
    out = Executor(tools=tools, ai=client).run(["httpx"], host="a.example.com")
    assert "stop_tool" in out.note
    assert len(tools.calls) == 1


def test_without_ai_an_unknown_error_stops():
    tools = FakeTools([result(stderr="weird failure")])
    out = Executor(tools=tools).run(["httpx"], host="a.example.com")
    assert "stop_tool" in out.note


def test_retries_are_capped_at_two():
    tools = FakeTools([result(stderr="tls handshake") for _ in range(5)])
    Executor(tools=tools, max_retries=2).run(["httpx"], host="a.example.com")
    assert len(tools.calls) == 3


def test_every_attempt_goes_through_the_limiter():
    class CountingLimiter(HostRateLimiter):
        def __init__(self):
            super().__init__(rps_per_host=1000, global_rps=10000)
            self.count = 0

        def acquire(self, host, *, group=None):
            self.count += 1
            return 0.0

    limiter = CountingLimiter()
    tools = FakeTools([result(stderr="tls handshake"), result(exit_code=0)])
    Executor(tools=tools, limiter=limiter).run(["httpx"], host="a.example.com")
    assert limiter.count == 2


def test_the_known_table_is_not_empty_and_compiles():
    assert len(KNOWN_ERRORS) >= 5
    assert all(k.pattern.search("") is None for k in KNOWN_ERRORS)
    assert match_known_error("HTTP 429 Too Many Requests").remedy is AiAction.REDUCE_RATE


# -- JS candidates and versions --------------------------------------------- #


def candidate(host_name="a.example.com", *, hint="connection_string", confirmed=""):
    from zer0x.state import JsCandidate

    return JsCandidate(
        host=host_name, file="app.js", line=3, kind_hint=hint,
        value="postgres://admin:hunter2@db.internal:5432/app",
        entropy=4.4, confirmed_pattern=confirmed, window='db: "<redacted>"',
    )


def test_a_candidate_is_planned_for_triage():
    s = state(js_candidates=[candidate()])
    requests = plan(s)
    assert [r.kind for r in requests] == [DecisionKind.SECRET_TRIAGE]


def test_keeping_a_candidate_creates_a_plaintext_secret():
    c = candidate()
    s = state(js_candidates=[c])
    apply_answer(s, DecisionKind.SECRET_TRIAGE, c.id, {"action": "keep_result"})
    assert len(s.secrets) == 1
    assert s.secrets[0].value == c.value
    assert s.secrets[0].kind.value == "connection_string"
    assert s.js_candidates == []


def test_dropping_a_candidate_demotes_it_to_an_unknown_secret():
    # No-drop rule: a drop demotes the candidate to an UNKNOWN-confidence
    # Secret (marked ai:demoted) instead of deleting it, so the string stays
    # in state.secrets and build_findings can list it for a human to check.
    c = candidate()
    s = state(js_candidates=[c])
    apply_answer(s, DecisionKind.SECRET_TRIAGE, c.id, {"action": "drop_result"})
    assert s.js_candidates == []
    assert len(s.secrets) == 1
    assert s.secrets[0].value == c.value
    assert s.secrets[0].confidence is Confidence.UNKNOWN
    assert "ai:demoted" in s.secrets[0].validated_by


def test_triage_cannot_ask_for_a_crawl():
    c = candidate()
    s = state(js_candidates=[c])
    assert apply_answer(s, DecisionKind.SECRET_TRIAGE, c.id, {"action": "crawl_deep"}) == ""


def test_a_version_inference_is_refused_and_the_version_stays_unknown():
    # The model no longer infers versions: an answer for the retired
    # kind is refused, the candidate stays in state.version_candidates
    # as unknown, and no AI-inferred version is ever recorded.
    from zer0x.state import VersionCandidate

    v = VersionCandidate(host="a.example.com", file="app.js", component="axios", window='"/lib/axios.js"')
    h = host("a.example.com")
    s = state(hosts={h.host: h}, version_candidates=[v])
    assert apply_answer(s, DecisionKind.VERSION_INFERENCE, v.id, {"action": "record_version", "version": "1.6.7"}) == ""
    assert s.hosts["a.example.com"].versions == []
    assert s.version_candidates == [v]
    assert apply_answer(s, DecisionKind.ADVISORY_LEAD, "a.example.com::axios::1.6.7",
                        {"action": "propose_advisory", "advisories": [{"id": "CVE-2020-11022"}]}) == ""
    assert s.hosts["a.example.com"].cves == []
    assert s.hosts["a.example.com"].advisory_leads == []


def test_a_version_answer_without_a_version_is_ignored():
    from zer0x.state import VersionCandidate

    v = VersionCandidate(host="a.example.com", file="app.js", component="axios")
    h = host("a.example.com")
    s = state(hosts={h.host: h}, version_candidates=[v])
    assert apply_answer(s, DecisionKind.VERSION_INFERENCE, v.id, {"action": "record_version"}) == ""
    assert s.hosts["a.example.com"].versions == []


def test_the_js_decisions_are_inside_the_quota_arithmetic():
    assert QUOTAS[DecisionKind.SECRET_TRIAGE].max_calls == 15
    # Version inference has no quota any more: versions are extracted
    # deterministically and never asked of the model.
    assert DecisionKind.VERSION_INFERENCE not in QUOTAS
    assert worst_case_calls() == 48
