"""v1.12 deeper AI roles: bounded, deterministic-first, VERIFY-only.

The cost contract is part of the feature: the four new kinds plan at
most one call each, API + parameter merge into one sent call, and a
default run gains at most three sent calls. Proposals never become
findings; deterministic evidence confirms or demotes them.
"""

from __future__ import annotations

from datetime import date

from zer0x.actions import DecisionKind
from zer0x.ai import (
    BOUNDED_KINDS,
    QUOTAS,
    apply_answer,
    merged_calls,
    plan,
    validate_answers,
    worst_case_calls,
)
from zer0x.decide import run_decisions
from zer0x.estimate import estimate_calls
from zer0x.inventory import classify_parameter, collect_parameters
from zer0x.jsintel import find_js_review_candidates
from zer0x.runner import OfflineAiClient
from zer0x.state import (
    AssetState,
    Authorization,
    Confidence,
    DiscoveryMethod,
    Endpoint,
    Finding,
    Host,
    HttpFingerprint,
    Indicator,
    IndicatorClass,
    JsReviewCandidate,
    Parameter,
    RunState,
    ScanProfile,
    SecurityCheck,
    TargetScope,
)
from tests.test_token_efficiency import _ctx


def make_state(**kw) -> RunState:
    state = RunState(
        authorization=Authorization(
            program="test", authorized_by="operator",
            scope_text="example.com only", issued_on=date.today()),
        scope=TargetScope(apex="example.com"),
    )
    for key, value in kw.items():
        setattr(state, key, value)
    return state


def endpoint(path="/api/wallet/balance", *, host="app.example.com",
             params=(), auth_evidence="", auth="", dynamic=False):
    key = f"GET https://{host}:443{path}"
    return Endpoint(
        key=key, host=host, method="GET",
        raw_urls=[f"https://{host}{path}"],
        discovery=DiscoveryMethod.JS_LITERAL, confidence=Confidence.INFERRED,
        indicators=[Indicator(klass=IndicatorClass.CONTENT,
                              name="js", value=path)],
        params=list(params), auth=auth, auth_evidence=auth_evidence,
        probe_status="probed" if auth_evidence else "not_probed",
        dynamic_candidate=dynamic,
    )


# -- deterministic parameter risk ------------------------------------------- #


def test_parameter_risk_deterministic_labels():
    cases = {
        "user_id": "object_id",
        "redirect_url": "redirect_url",
        "file_path": "file_path",
        "role": "role_privilege",
        "amount": "amount_price",
        "access_token": "token_secret",
        "q": "injection_surface",
    }
    for name, label in cases.items():
        result = classify_parameter(name, endpoint_key="GET /api/orders")
        assert label in result["labels"], name
        assert not result["ambiguous"], name
    assert classify_parameter("user_id")["level"] == "medium"
    assert classify_parameter("access_token")["level"] == "high"
    assert classify_parameter("page")["level"] == "info"


def test_ambiguous_parameter_only_on_sensitive_surface():
    sensitive = classify_parameter(
        "ref", endpoint_key="GET https://app.example.com:443/api/orders")
    assert sensitive["ambiguous"] is True
    ordinary = classify_parameter(
        "ref", endpoint_key="GET https://app.example.com:443/blog/post")
    assert ordinary["ambiguous"] is False
    # Context settles some ambiguous names without a model call.
    otp = classify_parameter(
        "code", endpoint_key="POST https://app.example.com:443/api/auth/otp/verify")
    assert "token_secret" in otp["labels"] and not otp["ambiguous"]


def test_collect_parameters_carries_risk_fields():
    params = collect_parameters(endpoints=[
        endpoint("/api/orders", params=["user_id", "ref", "page"])])
    by_name = {p.name: p for p in params}
    assert "idor_candidate" in by_name["user_id"].risk_labels
    assert by_name["user_id"].risk_source == "deterministic"
    assert by_name["page"].risk_level == "info"


# -- JS snippet selection + redaction --------------------------------------- #


def test_js_review_candidates_are_bounded_and_redacted():
    secret = "AK" + "IAQ7Z2XN4PLM8TKV3R"  # fake, split for secret scanning
    bundle = (
        f'var apiKey = "{secret}";\n'
        'var isAdmin = localStorage.getItem("role") === "admin";\n'
        'if (isAdmin) { fetch(`/api/admin/users/${encodeURIComponent(id)}`,'
        ' {headers: {Authorization: "Bearer abcdefghijklmnopqrstuvwxyz"}}); }\n'
        'if (otpCode.length < 4) { submit.disabled = true; }\n'
    )
    candidates = find_js_review_candidates(
        bundle, host="app.example.com", file="https://app.example.com/app.js")
    assert candidates
    assert len(candidates) <= 3
    assert {c.signal for c in candidates} <= {
        "auth_logic", "dynamic_request", "client_validation",
        "token_handling"}
    for candidate in candidates:
        assert len(candidate.snippet) <= 600
        assert secret not in candidate.snippet
        assert "abcdefghijklmnopqrstuvwxyz" not in candidate.snippet


def test_js_review_candidates_empty_bundle():
    assert find_js_review_candidates("", host="a.example.com", file="x.js") == []


# -- quotas / cost bounds ---------------------------------------------------- #


def test_new_kinds_are_hard_bounded_to_one_call_each():
    for kind in BOUNDED_KINDS:
        assert QUOTAS[kind].max_calls == 1, kind
    assert QUOTAS[DecisionKind.JS_LOGIC_REVIEW].batch == 8
    assert QUOTAS[DecisionKind.API_SURFACE_REVIEW].batch == 10
    assert QUOTAS[DecisionKind.PARAMETER_RISK].batch == 10
    assert QUOTAS[DecisionKind.SCENARIO_CORRELATION].batch == 1
    assert worst_case_calls() == 48
    assert worst_case_calls() <= 60
    # Sent calls: API + parameter merge into one.
    assert merged_calls({
        DecisionKind.JS_LOGIC_REVIEW: 1,
        DecisionKind.API_SURFACE_REVIEW: 1,
        DecisionKind.PARAMETER_RISK: 1,
        DecisionKind.SCENARIO_CORRELATION: 1,
    }) == 3


def test_estimate_shows_bounded_new_kinds_and_frugal_skip():
    estimate = estimate_calls(3, js_assets=10)
    rows = {row["kind"]: row for row in estimate["rows"]}
    for kind in ("js_logic_review", "api_surface_review",
                 "parameter_risk", "scenario_correlation"):
        assert rows[kind]["high"] == 1, kind
    frugal = estimate_calls(3, js_assets=10, frugal=True)
    frows = {row["kind"]: row for row in frugal["rows"]}
    assert frows["scenario_correlation"]["high"] == 0
    assert frows["js_logic_review"]["batch"] == 8  # never inflated


def test_plan_caps_each_new_kind_at_one_request():
    candidates = [
        JsReviewCandidate(host="app.example.com", file="app.js", line=i,
                          signal="auth_logic", snippet=f"isAdmin {i}")
        for i in range(20)
    ]
    endpoints = {}
    for i in range(20):
        ep = endpoint(f"/api/wallet/account{i}")
        endpoints[ep.key] = ep
    params = [
        Parameter(name="ref", host="app.example.com", origin="api",
                  source="query",
                  endpoint_key=f"GET https://app.example.com:443/api/orders/{i}")
        for i in range(20)
    ]
    state = make_state(js_review_candidates=candidates,
                       endpoints=endpoints, parameters=params)
    requests = plan(state, kinds=[
        DecisionKind.JS_LOGIC_REVIEW,
        DecisionKind.API_SURFACE_REVIEW,
        DecisionKind.PARAMETER_RISK,
    ])
    by_kind = {r.kind: r for r in requests}
    assert len(requests) == 3
    assert by_kind[DecisionKind.JS_LOGIC_REVIEW].count == 8
    assert by_kind[DecisionKind.API_SURFACE_REVIEW].count == 10
    assert by_kind[DecisionKind.PARAMETER_RISK].count == 10


def test_deterministic_settled_items_are_not_asked():
    # Clear parameter name + proven-auth ordinary endpoint: no AI.
    state = make_state(
        endpoints={endpoint("/api/health",
                            auth_evidence="unauthenticated_success").key:
                   endpoint("/api/health",
                            auth_evidence="unauthenticated_success")},
        parameters=[Parameter(
            name="user_id", host="app.example.com", origin="api",
            source="query",
            endpoint_key="GET https://app.example.com:443/api/orders",
            risk_labels=["object_id", "idor_candidate"],
            risk_level="medium", risk_source="deterministic")],
    )
    requests = plan(state, kinds=[
        DecisionKind.API_SURFACE_REVIEW, DecisionKind.PARAMETER_RISK])
    assert requests == []


def test_frugal_plan_skips_scenario_and_never_inflates_batches():
    state = make_state(
        profile=ScanProfile(frugal=True),
        js_review_candidates=[
            JsReviewCandidate(host="app.example.com", file="app.js",
                              line=i, signal="auth_logic",
                              snippet=f"isAdmin {i}")
            for i in range(20)],
    )
    requests = plan(state, kinds=[
        DecisionKind.JS_LOGIC_REVIEW,
        DecisionKind.SCENARIO_CORRELATION])
    assert [r.kind for r in requests] == [DecisionKind.JS_LOGIC_REVIEW]
    assert requests[0].count == 8


# -- validation -------------------------------------------------------------- #


def _one_request(state, kind):
    requests = plan(state, kinds=[kind])
    assert len(requests) == 1
    return requests[0]


def test_validation_rejects_labels_outside_closed_set():
    candidate = JsReviewCandidate(
        host="app.example.com", file="app.js", line=1,
        signal="auth_logic", snippet="if (isAdmin) {}")
    state = make_state(js_review_candidates=[candidate])
    request = _one_request(state, DecisionKind.JS_LOGIC_REVIEW)
    validation = validate_answers(request, [{
        "item_id": request.item_id(0), "index": 0,
        "action": "record_js_observation",
        "labels": ["confirmed_rce"], "note": "invented",
        "evidence_ids": ["summary"],
    }])
    assert not validation.ok
    assert validation.valid == {}


def test_validation_rejects_scenario_refs_not_sent():
    state = _scenario_state()
    request = _one_request(state, DecisionKind.SCENARIO_CORRELATION)
    validation = validate_answers(request, [{
        "item_id": request.item_id(0), "index": 0,
        "action": "record_scenario", "title": "x", "priority": "high",
        "steps": ["do a thing"], "evidence_refs": ["fnd_invented"],
        "evidence_ids": ["summary"],
    }])
    assert not validation.ok


# -- apply: confirm / demote, never a finding -------------------------------- #


def test_js_observation_is_verify_or_supported_never_finding():
    candidate = JsReviewCandidate(
        host="app.example.com", file="app.js", line=1,
        signal="auth_logic", snippet="if (isAdmin) {}")
    state = make_state(js_review_candidates=[candidate])
    applied = apply_answer(state, DecisionKind.JS_LOGIC_REVIEW,
                           candidate.id, {
                               "action": "record_js_observation",
                               "labels": ["auth_logic",
                                          "client_side_check_bypass_surface"],
                               "note": "VERIFY server check",
                               "evidence_ids": ["summary"],
                           })
    assert applied == "record_js_observation"
    assert candidate.reviewed is True
    assert len(state.ai_observations) == 1
    assert state.ai_observations[0].status == "verify"
    assert state.findings == []


def test_api_proposal_demoted_by_probe_evidence():
    ep = endpoint("/api/wallet/balance",
                  auth_evidence="unauthenticated_success", auth="none")
    state = make_state(endpoints={ep.key: ep})
    apply_answer(state, DecisionKind.API_SURFACE_REVIEW, ep.key, {
        "action": "record_api_observation",
        "labels": ["likely_auth_required"],
        "auth_expectation": "required", "note": "probably auth",
        "evidence_ids": ["summary"],
    })
    assert ep.ai_review_status == "demoted"
    assert state.ai_observations[0].status == "demoted"
    assert state.findings == []


def test_api_proposal_supported_by_deterministic_labels():
    ep = endpoint("/api/admin/users",
                  auth_evidence="authentication_required", auth="required")
    state = make_state(endpoints={ep.key: ep})
    apply_answer(state, DecisionKind.API_SURFACE_REVIEW, ep.key, {
        "action": "record_api_observation",
        "labels": ["admin_surface", "likely_auth_required"],
        "auth_expectation": "required", "note": "",
        "evidence_ids": ["summary"],
    })
    assert ep.ai_review_status == "supported"
    assert "admin_surface" in ep.surface_labels
    assert state.findings == []


def test_parameter_ai_classification_is_recorded():
    param = Parameter(
        name="ref", host="app.example.com", origin="api", source="query",
        endpoint_key="GET https://app.example.com:443/api/orders",
        risk_level="medium", risk_source="deterministic",
        risk_reason="ambiguous")
    state = make_state(parameters=[param])
    from zer0x.inventory import parameter_key

    apply_answer(state, DecisionKind.PARAMETER_RISK, parameter_key(param), {
        "action": "classify_parameter",
        "labels": ["object_id", "idor_candidate"], "level": "medium",
        "note": "looks like an order reference",
        "evidence_ids": ["summary"],
    })
    assert param.ai_reviewed is True
    assert param.risk_source == "deterministic+ai"
    assert "idor_candidate" in param.risk_labels


def _scenario_state() -> RunState:
    host = Host(host="app.example.com", state=AssetState.ALIVE,
                state_reason="200 ok",
                http=HttpFingerprint(url="https://app.example.com/",
                                     status_code=200, title="App"))
    finding = Finding(
        host="app.example.com", category="admin_dictionary_disclosure",
        confidence=Confidence.INFERRED,
        indicator_classes=[IndicatorClass.CONTENT],
        evidence=["dictionary"], status="confirmed", severity="low")
    check = SecurityCheck(
        host="app.example.com", kind="otp_policy", status="verify",
        severity="medium", title="OTP policy signals",
        target="POST https://app.example.com:443/api/auth/otp/verify")
    return make_state(hosts={host.host: host}, findings=[finding],
                      security_checks=[check])


def test_scenario_is_hypothesis_with_live_refs_only():
    state = _scenario_state()
    request = _one_request(state, DecisionKind.SCENARIO_CORRELATION)
    refs = request.packets[0]["trusted_metadata"]["allowed_refs"]
    assert len(refs) >= 2
    applied = apply_answer(state, DecisionKind.SCENARIO_CORRELATION,
                           "app.example.com", {
                               "action": "record_scenario",
                               "title": "Admin to account data",
                               "priority": "high",
                               "steps": ["Verify manually with authorised "
                                         "accounts."],
                               "evidence_refs": refs[:2],
                               "evidence_ids": ["summary"],
                           })
    assert applied == "record_scenario"
    assert len(state.attack_scenarios) == 1
    assert state.attack_scenarios[0].hypothesis is True
    # Invented ref on replay: refused.
    assert apply_answer(state, DecisionKind.SCENARIO_CORRELATION,
                        "app.example.com", {
                            "action": "record_scenario", "title": "x",
                            "priority": "low", "steps": ["y"],
                            "evidence_refs": ["fnd_invented"],
                            "evidence_ids": ["summary"],
                        }) == ""


def test_scenario_needs_two_state_items():
    state = make_state(hosts={
        "app.example.com": Host(
            host="app.example.com", state=AssetState.ALIVE,
            state_reason="200 ok")})
    assert plan(state, kinds=[DecisionKind.SCENARIO_CORRELATION]) == []


# -- offline: pending, deterministic work intact ------------------------------ #


def test_offline_new_kinds_are_pending_not_faked(tmp_path):
    candidate = JsReviewCandidate(
        host="app.example.com", file="app.js", line=1,
        signal="auth_logic", snippet="if (isAdmin) {}")
    state = make_state(js_review_candidates=[candidate])
    ctx = _ctx(tmp_path, state, OfflineAiClient())
    outcome = run_decisions(
        ctx, [DecisionKind.JS_LOGIC_REVIEW], state=state,
        stage="js_analysis")
    assert outcome.applied == []
    assert state.ai_observations == []
    assert len(state.skipped_decisions) == 1
    assert state.skipped_decisions[0].kind == "js_logic_review"
    assert "reask" in state.skipped_decisions[0].reason
