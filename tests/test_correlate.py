import json
from datetime import date

import pytest

from zer0x.correlate import CANDIDATE_CATEGORIES, CorrelateStage, build_findings
from zer0x.interfaces import Budget, HostRateLimiter, ScopeGate, StageContext, ToolResult
from zer0x.state import (
    AssetState,
    Authorization,
    ComponentVersion,
    Confidence,
    DiscoveryMethod,
    Endpoint,
    Host,
    HttpFingerprint,
    PipelineStage,
    RunState,
    Secret,
    SecretKind,
    StateStore,
    TargetScope,
    VersionSource,
)


class NoTools:
    def run(self, argv, *, host=None, timeout_s=120.0, group=None):
        raise AssertionError("correlation never runs a tool")


def build(tmp_path, state):
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    for host in state.hosts.values():
        store.upsert_host(host)
    ctx = StageContext(
        state=state,
        store=store,
        gate=ScopeGate(state.scope),
        limiter=HostRateLimiter(rps_per_host=100),
        budget=Budget(state.budgets),
        tools=NoTools(),
        env=__import__("zer0x.interfaces", fromlist=["Environment"]).Environment(),
        workdir=tmp_path,
        fetcher=None,
        ai=None,
    )
    return ctx


def make_state() -> RunState:
    state = RunState(
        authorization=Authorization(program="p", scope_text="s", issued_on=date(2026, 12, 1)),
        scope=TargetScope(apex="example.com"),
    )
    state.hosts["a.example.com"] = Host(
        host="a.example.com",
        state=AssetState.ALIVE,
        state_reason="HTTP 200",
        http=HttpFingerprint(url="https://a.example.com", status_code=200, title="x"),
        ports=[],
        versions=[
            ComponentVersion(
                name="jquery", version="3.4.1", source=VersionSource.FILENAME, evidence_ref="jquery-3.4.1.min.js"
            )
        ],
    )
    state.hosts["b.example.com"] = Host(
        host="b.example.com",
        state=AssetState.ALIVE,
        state_reason="HTTP 200",
        http=HttpFingerprint(url="https://b.example.com", status_code=200, favicon_mmh3="123"),
    )
    state.hosts["c.example.com"] = Host(
        host="c.example.com",
        state=AssetState.ALIVE,
        state_reason="HTTP 200",
        http=HttpFingerprint(url="https://c.example.com", status_code=200, favicon_mmh3="123"),
    )
    state.secrets.append(
        Secret(
            host="a.example.com",
            file="app.js",
            line=2,
            kind=SecretKind.CONNECTION_STRING,
            pattern="js_candidate:connection_string",
            value="postgres://u:p@db.invalid/x",
            confidence=Confidence.INFERRED,
        )
    )
    state.secrets.append(
        Secret(
            host="a.example.com",
            file="app.js",
            line=9,
            kind=SecretKind.OTHER,
            pattern="js_candidate:unknown",
            value="whatever",
            confidence=Confidence.UNKNOWN,
        )
    )
    state.endpoints["GET /api/v1/users"] = Endpoint(
        key="GET /api/v1/users",
        host="a.example.com",
        discovery=DiscoveryMethod.OPENAPI,
        auth="none", auth_context="unauthenticated",
        auth_evidence="unauthenticated_success", probe_status="probed",
        response_shape={"status": "200"},
    )
    return state


def test_a_secret_becomes_one_inferred_finding():
    findings = build_findings(make_state())
    secrets = [f for f in findings if f.category.startswith("secret_")]
    assert len(secrets) == 1  # the UNKNOWN one is not a finding
    assert secrets[0].confidence is Confidence.INFERRED
    assert secrets[0].evidence[0] == "app.js:2"


def test_advisories_become_one_finding_per_host_not_one_per_cve(tmp_path):
    state = make_state()
    CorrelateStage().run(build(tmp_path, state))  # the stage fills host.cves
    findings = [f for f in state.findings if f.category == "cve_candidate"]
    assert len(findings) == 1
    assert findings[0].confidence is Confidence.INFERRED
    assert "advisory match" in findings[0].evidence[0]


def test_two_agreeing_classes_still_do_not_confirm_a_candidate(tmp_path):
    state = make_state()
    CorrelateStage().run(build(tmp_path, state))
    finding = next(f for f in state.findings if f.category == "cve_candidate")
    assert len({c.value for c in finding.indicator_classes}) == 2
    assert finding.confidence is Confidence.INFERRED


def test_an_open_endpoint_is_a_finding_and_a_protected_one_is_not():
    state = make_state()
    findings = build_findings(state)
    assert any(f.category == "unauthenticated_endpoint" for f in findings)
    state.endpoints["GET /api/v1/orders"] = Endpoint(
        key="GET /api/v1/orders",
        host="a.example.com",
        discovery=DiscoveryMethod.OPENAPI,
        auth="required", auth_context="unauthenticated",
        auth_evidence="authentication_required", probe_status="probed",
        response_shape={"status": "401"},
    )
    categories = [f.category for f in build_findings(state)]
    assert categories.count("unauthenticated_endpoint") == 1


def test_the_stage_fills_advisories_risk_and_findings(tmp_path):
    state = make_state()
    ctx = build(tmp_path, state)
    artifact = CorrelateStage().run(ctx)
    assert artifact.kind.value == "findings"
    assert state.hosts["a.example.com"].cves, "the version must be matched against the table"
    assert state.hosts["a.example.com"].risk is not None
    assert state.hosts["a.example.com"].risk.total > 0
    assert state.findings
    assert "osv" in state.advisory_source


def test_fingerprints_cluster_hosts_without_asking_anything(tmp_path):
    state = make_state()
    CorrelateStage().run(build(tmp_path, state))
    assert state.hosts["b.example.com"].infra_group == state.hosts["c.example.com"].infra_group
    assert state.hosts["a.example.com"].infra_group is None


def test_running_twice_does_not_duplicate_findings(tmp_path):
    state = make_state()
    ctx = build(tmp_path, state)
    CorrelateStage().run(ctx)
    first = len(state.findings)
    CorrelateStage().run(ctx)
    assert len(state.findings) == first


def test_no_model_means_no_ai_notes_and_no_crash(tmp_path):
    state = make_state()
    artifact = CorrelateStage().run(build(tmp_path, state))
    assert any("no model configured" in note for note in artifact.notes)
