"""Working site lost as http_error: probe-refusal recheck.

Live report (v1.12.1, -d mode): site works in a browser, liveness said
http_error from the single httpz probe, crawl excluded the host, JS/API
zero. An error-status fingerprint was final - the builtin probe only ran
for hosts httpx did not answer for at all, and it returned the first
scheme's answer even when that was a 403 to the honest probe UA.
"""

import json
from datetime import date

from zer0x.http import GovernedClient, Response
from zer0x.interfaces import (
    Budget, Environment, HostRateLimiter, ScopeGate, StageContext, ToolResult,
)
from zer0x.stages_recon import LivenessStage, PortScanStage
from zer0x.state import (
    AssetState, Authorization, Budgets, Host, RunState, ScanProfile,
    StateStore, TargetScope,
)


def make_ctx(tmp_path, *, hosts=(), tools=None, fetcher=None, binaries=None,
             scope_only=False):
    state = RunState(
        authorization=Authorization(program="test", scope_text="example.com", issued_on=date(2026, 12, 1)),
        scope=TargetScope(apex="example.com", scope_only=scope_only),
        profile=ScanProfile(), budgets=Budgets(),
    )
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    for host in hosts:
        state.hosts[host.host] = host
        store.upsert_host(host)
    return StageContext(
        state=state, store=store, gate=ScopeGate(state.scope),
        limiter=HostRateLimiter(rps_per_host=1000, global_rps=10000),
        budget=Budget(state.budgets), tools=tools or MissingTools(),
        env=Environment(), workdir=tmp_path, fetcher=fetcher,
        tool_binaries=binaries or {},
    )


class MissingTools:
    def run(self, argv, *, host=None, timeout_s=120.0, group=None):
        return ToolResult(argv=list(argv), exit_code=127,
                          stderr_tail="command not found")


def resolved(name="example.com"):
    return Host(host=name, state=AssetState.RESOLVED,
                state_reason="1 address", ips=["203.0.113.10"])


class BrowserOnlyFetcher:
    """403 to the probe UA, 200 when browser headers arrive."""

    def probe(self, url, *, max_bytes=2_000_000, timeout_s=None,
              extra_headers=None):
        ua = (extra_headers or {}).get("User-Agent", "")
        if "Mozilla" in ua:
            return (200, {"server": "nginx"}, "text/html",
                    "<title>Real Site</title>welcome")
        return (403, {"server": "nginx"}, "text/html",
                "<title>403 Forbidden</title>blocked")

    get = probe


def test_httpx_403_rechecked_with_browser_headers_alive(tmp_path):
    class HttpxTools:
        def run(self, argv, *, host=None, timeout_s=120.0, group=None):
            out = tmp_path / "httpx.out"
            out.write_text(json.dumps({
                "input": "example.com", "host": "example.com",
                "url": "https://example.com", "status_code": 403,
                "webserver": "nginx",
            }) + "\n", encoding="utf-8")
            return ToolResult(argv=list(argv), exit_code=0,
                              stdout_path=str(out))

    ctx = make_ctx(tmp_path, hosts=[resolved()], tools=HttpxTools(),
                   fetcher=BrowserOnlyFetcher(),
                   binaries={"httpx": "httpz", "subzy": ""},
                   scope_only=True)
    artifact = LivenessStage().run(ctx)
    host = ctx.state.hosts["example.com"]
    assert host.state is AssetState.ALIVE
    assert host.http.status_code == 200
    assert artifact.summary.startswith("1 alive")
    assert any("probe refusal" in n for n in artifact.notes)


def test_builtin_403_then_browser_200_alive(tmp_path):
    ctx = make_ctx(tmp_path, hosts=[resolved()],
                   fetcher=BrowserOnlyFetcher(),
                   binaries={"httpx": "", "subzy": ""}, scope_only=True)
    artifact = LivenessStage().run(ctx)
    assert ctx.state.hosts["example.com"].state is AssetState.ALIVE
    assert any("browser headers" in n for n in artifact.notes)


def test_https_404_http_200_is_alive(tmp_path):
    class Fetcher:
        def probe(self, url, *, max_bytes=2_000_000, timeout_s=None,
                  extra_headers=None):
            if url.startswith("https://"):
                return (404, {"server": "nginx"}, "text/html",
                        "<title>404</title>nope")
            return (200, {"server": "Apache"}, "text/html",
                    "<title>Real</title>hi")

        get = probe

    ctx = make_ctx(tmp_path, hosts=[resolved()], fetcher=Fetcher(),
                   binaries={"httpx": "", "subzy": ""}, scope_only=True)
    LivenessStage().run(ctx)
    host = ctx.state.hosts["example.com"]
    assert host.state is AssetState.ALIVE
    assert host.http.url.startswith("http://")


def test_still_refusing_403_is_http_error_with_status_in_summary(tmp_path):
    class Fetcher:
        def probe(self, url, *, max_bytes=2_000_000, timeout_s=None,
                  extra_headers=None):
            return (403, {"server": "nginx"}, "text/html",
                    "<title>403</title>distinct refusal page")

        get = probe

    ctx = make_ctx(tmp_path, hosts=[resolved()], fetcher=Fetcher(),
                   binaries={"httpx": "", "subzy": ""}, scope_only=True)
    artifact = LivenessStage().run(ctx)
    assert ctx.state.hosts["example.com"].state is AssetState.HTTP_ERROR
    assert "example.com HTTP 403" in artifact.summary


def test_governed_probe_extra_headers_and_auth_off():
    seen = []

    class Transport:
        def get(self, url, *, timeout_s, max_bytes, headers=None):
            seen.append((url, dict(headers or {})))
            if url.endswith("/old"):
                return Response(url=url, status=302,
                                headers={"location": "https://example.com/new"},
                                content_type="text/html", body="")
            return Response(url=url, status=200, headers={},
                            content_type="text/html", body="ok")

    scope = TargetScope(apex="example.com")
    client = GovernedClient(Transport(), gate=ScopeGate(scope),
                            auth_headers={"Authorization": "Bearer secret"})
    status, _h, _c, _b = client.probe(
        "https://example.com/old", auth=False,
        extra_headers={"User-Agent": "Mozilla/5.0 test"})
    assert status == 200
    assert seen[0][1].get("User-Agent") == "Mozilla/5.0 test"
    assert all("Authorization" not in h for _u, h in seen)


def test_naabu_failure_reason_is_surfaced(tmp_path):
    class NaabuTools:
        def run(self, argv, *, host=None, timeout_s=120.0, group=None):
            return ToolResult(argv=list(argv), exit_code=1,
                              stderr_tail="could not create runner: pcap missing")

    host = Host(host="example.com", state=AssetState.HTTP_ERROR,
                state_reason="HTTP 403", ips=["203.0.113.10"])
    ctx = make_ctx(tmp_path, hosts=[host], tools=NaabuTools(),
                   binaries={"naabu": "naabu", "nmap": ""})
    ctx.state.profile.port_scanner = "naabu"  # opt-in path under test
    artifact = PortScanStage().run(ctx)
    assert any("naabu exited 1" in n and "pcap" in n
               for n in artifact.notes)


def test_akamai_block_is_challenged_not_http_error(tmp_path):
    """Live root cause: Akamai blocked the tool; liveness said plain
    http_error. httpx kept only cdn_name + Access Denied title; the
    builtin recheck saw the full Akamai block page. Merged evidence
    must classify challenged / blocked by Akamai/WAF, summary and
    report must say so, ALIVE/crawl gate unchanged."""
    class HttpxTools:
        def run(self, argv, *, host=None, timeout_s=120.0, group=None):
            out = tmp_path / "httpx.out"
            out.write_text(json.dumps({
                "input": "example.com", "host": "example.com",
                "url": "https://example.com", "status_code": 403,
                "title": "Access Denied", "webserver": "AkamaiGHost",
                "cdn": True, "cdn_name": "akamai",
                "content_type": "text/html",
            }) + "\n", encoding="utf-8")
            return ToolResult(argv=list(argv), exit_code=0,
                              stdout_path=str(out))

    class AkamaiFetcher:
        def probe(self, url, *, max_bytes=2_000_000, timeout_s=None,
                  extra_headers=None):
            return (403, {"server": "AkamaiGHost",
                          "x-akamai-transformed": "9 - 0 0",
                          "set-cookie": "ak_bmsc=fixture; Path=/"},
                    "text/html",
                    "<title>Access Denied</title>You don't have "
                    "permission to access. Reference #18.fixture "
                    "errors.edgesuite.net")

        get = probe

    ctx = make_ctx(tmp_path, hosts=[resolved()], tools=HttpxTools(),
                   fetcher=AkamaiFetcher(),
                   binaries={"httpx": "httpz", "subzy": ""},
                   scope_only=True)
    artifact = LivenessStage().run(ctx)
    host = ctx.state.hosts["example.com"]
    assert host.state is AssetState.CHALLENGED
    assert host.challenge.provider.value == "akamai"
    assert host.challenge.classification == "confirmed"
    assert "blocked by Akamai/WAF" in host.state_reason
    assert "1 challenged" in artifact.summary
    assert "blocked by Akamai/WAF" in artifact.summary
    assert "http_error" not in artifact.summary
    # Crawl gate: challenged is not alive. Normal katana runs first
    # (bounded); headless only as retry if normal cannot crawl.
    from zer0x.crawl import MODE_HTTP, plan_host
    from zer0x.state import Budgets as _Budgets, ScanProfile as _Profile
    plan = plan_host(host, _Profile(), _Budgets())
    assert plan.mode == MODE_HTTP and plan.headless_fallback is True
    assert "-hl" not in plan.args
    # Report names the block plainly.
    from zer0x.report import render_markdown
    md = render_markdown(ctx.state)
    assert "blocked by Akamai/WAF" in md
