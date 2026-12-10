import pytest

from zer0x.http import GovernedClient, Response, ScopeRefusal, UrllibTransport
from zer0x.interfaces import Budget, BudgetExhausted, HostRateLimiter, ScopeGate
from zer0x.state import Budgets, TargetScope


class FakeTransport:
    def __init__(self, status=200, body="<html></html>", ctype="text/html"):
        self.status = status
        self.body = body
        self.ctype = ctype
        self.calls = []

    def get(self, url, *, timeout_s=20.0, max_bytes=2_000_000):
        self.calls.append(url)
        body = self.body[:max_bytes]
        return Response(url=url, status=self.status, headers={"content-type": self.ctype},
                        content_type=self.ctype, body=body, bytes=len(body))


def client(tmp_path, *, transport=None, budgets=None, apex="example.com"):
    scope = TargetScope(apex=apex)
    return GovernedClient(
        transport or FakeTransport(),
        gate=ScopeGate(scope),
        limiter=HostRateLimiter(rps_per_host=1000, global_rps=10000),
        budget=Budget(budgets or Budgets()),
    )


def test_an_out_of_scope_url_never_reaches_the_transport():
    transport = FakeTransport()
    c = client(None, transport=transport)
    with pytest.raises(ScopeRefusal):
        c.page("https://evil.test/x")
    assert transport.calls == []


def test_a_cloud_metadata_address_is_refused():
    c = client(None)
    with pytest.raises(ScopeRefusal) as exc:
        c.page("http://169.254.169.254/latest/meta-data/")
    assert "metadata" in str(exc.value)


def test_a_raw_ip_is_refused_without_an_allowlist():
    with pytest.raises(ScopeRefusal):
        client(None).page("https://93.184.216.34/")


def test_a_page_costs_one_page_from_the_budget():
    c = client(None, budgets=Budgets(shallow_pages_per_host=2))
    c.page("https://a.example.com/1")
    c.page("https://a.example.com/2")
    with pytest.raises(BudgetExhausted):
        c.page("https://a.example.com/3")


def test_a_script_does_not_spend_a_page():
    c = client(None, budgets=Budgets(shallow_pages_per_host=1))
    c.page("https://a.example.com/")
    c.script("https://a.example.com/app.js")
    c.script("https://a.example.com/vendor.js")


def test_an_api_call_costs_a_probe():
    c = client(None, budgets=Budgets(max_api_probes=1))
    c.api("https://a.example.com/api/v1/users")
    with pytest.raises(BudgetExhausted):
        c.api("https://a.example.com/api/v1/other")


def test_every_request_is_recorded():
    c = client(None)
    c.page("https://a.example.com/")
    c.script("https://a.example.com/app.js")
    summary = c.summary()
    assert summary["requests"] == 2
    assert summary["by_purpose"] == {"page": 1, "script": 1}


def test_a_transport_error_is_recorded_and_reraised():
    class Broken:
        def get(self, url, *, timeout_s=20.0, max_bytes=0):
            raise OSError("reset")

    c = client(None, transport=Broken())
    with pytest.raises(OSError):
        c.page("https://a.example.com/")
    assert c.summary()["errors"] == 1


def test_a_422_still_returns_a_body_and_a_status():
    c = client(None, transport=FakeTransport(status=401, body='{"error":"no"}', ctype="application/json"))
    status, _headers, ctype, body = c.api("https://a.example.com/api/v1/users")
    assert status == 401
    assert "json" in ctype
    assert "error" in body


def test_the_urllib_transport_speaks_the_same_protocol():
    assert hasattr(UrllibTransport(), "get")
