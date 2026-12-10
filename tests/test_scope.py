import pytest

from zer0x.interfaces import ScopeGate
from zer0x.state import TargetScope


@pytest.fixture
def gate():
    return ScopeGate(
        TargetScope(
            apex="example.com",
            deny_suffixes=["stripe.com", "amazonaws.com"],
            allowed_ips=["93.184.216.34"],
        )
    )


@pytest.mark.parametrize(
    "value,reason",
    [
        ("https://example.com", "apex"),
        ("api.example.com", "subdomain"),
        ("https://deep.api.example.com:8443/v1/x?y=1", "subdomain"),
        ("HTTPS://API.Example.com./x", "subdomain"),
    ],
)
def test_in_scope(gate, value, reason):
    decision = gate.check(value)
    assert decision.allowed, decision.reason
    assert decision.reason == reason


@pytest.mark.parametrize(
    "value,reason",
    [
        ("https://evil.com", "outside_scope"),
        ("https://api.stripe.com/v1/charges", "denied_suffix"),
        ("https://example.com.evil.com", "outside_scope"),
        ("http://169.254.169.254/latest/meta-data/", "cloud_metadata"),
        ("http://127.0.0.1:8080", "private_address"),
        ("http://10.0.0.5", "private_address"),
        ("http://localhost/admin", "local_name"),
        ("https://user:pass@api.example.com/", "credentials_in_url"),
        ("http://93.184.216.99", "raw_ip_not_allowed"),
        ("", "empty"),
    ],
)
def test_refused(gate, value, reason):
    decision = gate.check(value)
    assert not decision.allowed
    assert decision.reason == reason


def test_explicit_ip_allowlist():
    gate = ScopeGate(TargetScope(apex="example.com", allow_raw_ips=True, allowed_ips=["93.184.216.34"]))
    assert gate.check("http://93.184.216.34").reason == "allowed_ip"
    assert not gate.check("http://203.0.113.11").allowed
