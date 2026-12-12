from datetime import date

import pytest

from zer0x.risk import band_for, score_host, score_state
from zer0x.state import (
    AssetState,
    Authorization,
    Confidence,
    CveMatch,
    Host,
    HttpFingerprint,
    PortFinding,
    RiskBand,
    RunState,
    Secret,
    SecretKind,
    TargetScope,
    VersionSource,
    Endpoint,
    DiscoveryMethod,
)


def make_host(**kwargs) -> Host:
    payload = {"host": "a.example.com", "state": AssetState.ALIVE, "state_reason": "HTTP 200"}
    payload.update(kwargs)
    return Host(**payload)


def secret(host="a.example.com", confidence=Confidence.CONFIRMED, pattern="aws_access_key"):
    return Secret(
        host=host,
        file="app.js",
        line=3,
        kind=SecretKind.CLOUD_KEY,
        pattern=pattern,
        value="AK" + "IAIOSFODNN7EXAMPLE",  # fake, split for secret scanning
        confidence=confidence,
    )


def cve(severity="high", n=1):
    return [
        CveMatch(
            cve_id=f"CVE-2020-{i:04d}",
            component="jquery",
            version="3.4.1",
            version_source=VersionSource.MANIFEST,
            severity=severity,
        )
        for i in range(n)
    ]


def test_the_same_state_always_scores_the_same():
    host = make_host(ports=[PortFinding(port=8443)], cves=cve("high", 2))
    first = score_host(host, secrets=[secret()])
    second = score_host(host, secrets=[secret()])
    assert first.total == second.total
    assert [f.model_dump() for f in first.factors] == [f.model_dump() for f in second.factors]


def test_every_point_has_a_reason_and_the_reasons_add_up():
    host = make_host(ports=[PortFinding(port=8443)], kind="admin_panel", cves=cve("critical", 1))
    score = score_host(host, secrets=[secret()])
    assert score.total == sum(f.points for f in score.factors)
    assert all(f.reason for f in score.factors)


def test_a_clean_host_scores_zero_and_says_nothing():
    score = score_host(make_host())
    assert score.total == 0
    assert score.factors == []
    assert score.band is RiskBand.INFO


def test_a_port_that_is_not_80_or_443_is_the_whole_signal():
    assert score_host(make_host(ports=[PortFinding(port=443)])).total == 0
    assert score_host(make_host(ports=[PortFinding(port=8443)])).total > 0


def test_an_admin_panel_outweighs_a_login_page():
    admin = score_host(make_host(kind="admin_panel")).total
    login = score_host(make_host(kind="login_page")).total
    assert admin > login > 0


def test_a_placeholder_the_ai_dropped_adds_nothing():
    kept = score_host(make_host(), secrets=[secret()]).total
    dropped = score_host(make_host(), secrets=[secret(confidence=Confidence.UNKNOWN)]).total
    assert kept > dropped == 0


def test_several_advisories_are_capped_not_summed_forever():
    one = score_host(make_host(cves=cve("critical", 1))).total
    many = score_host(make_host(cves=cve("critical", 40))).total
    assert many > one
    assert many <= 100


def test_an_open_endpoint_raises_the_score_and_a_protected_one_less_so():
    state = RunState(
        authorization=Authorization(program="p", scope_text="s", issued_on=date(2026, 1, 1)),
        scope=TargetScope(apex="example.com"),
    )
    open_endpoint = Endpoint(
        key="GET /api/v1/users",
        host="a.example.com",
        discovery=DiscoveryMethod.OBSERVED,
        auth="none", auth_context="unauthenticated",
        auth_evidence="unauthenticated_success", probe_status="probed",
        response_shape={"status": "200"},
    )
    protected = Endpoint(
        key="GET /api/v1/orders",
        host="a.example.com",
        discovery=DiscoveryMethod.OBSERVED,
        auth="required", auth_context="unauthenticated",
        auth_evidence="authentication_required", probe_status="probed",
        response_shape={"status": "401"},
    )
    state.endpoints = {open_endpoint.key: open_endpoint}
    state.hosts["a.example.com"] = make_host()
    opened = score_state(state)["a.example.com"].total
    state.endpoints = {protected.key: protected}
    state.hosts["a.example.com"] = make_host()
    closed = score_state(state)["a.example.com"].total
    assert opened > closed > 0


def test_silent_hosts_are_not_scored():
    state = RunState(
        authorization=Authorization(program="p", scope_text="s", issued_on=date(2026, 1, 1)),
        scope=TargetScope(apex="example.com"),
    )
    state.hosts["dead.example.com"] = Host(
        host="dead.example.com", state=AssetState.FILTERED, state_reason="no answer"
    )
    assert score_state(state) == {}


def test_the_bands_are_in_order():
    assert band_for(0) is RiskBand.INFO
    assert band_for(10) is RiskBand.LOW
    assert band_for(25) is RiskBand.MEDIUM
    assert band_for(50) is RiskBand.HIGH
    assert band_for(75) is RiskBand.CRITICAL
    assert band_for(100) is RiskBand.CRITICAL
