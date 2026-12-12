"""Liveness false positives + crawl-on-dead-host crash + stage boundaries.

Live evidence: enumerate found 9 subdomains, liveness called all 9
working (only 2 really were), crawl froze Kali on the first dead
host after the two live ones. Each test pins one link in that chain.
"""

import json
import urllib.error
from datetime import date

import zer0x.stages_recon as stages_recon
from zer0x.crawl import MODE_HTTP, MODE_SKIP, plan_host
from zer0x.interfaces import (
    Budget, Environment, HostRateLimiter, ScopeGate, StageContext, ToolResult,
)
from zer0x.recon import parse_httpx_jsonl
from zer0x.stages import CrawlStage
from zer0x.stages_recon import LivenessStage, WildcardStage
from zer0x.state import (
    AssetState, Authorization, Budgets, Host, HttpFingerprint, RunState,
    ScanProfile, StateStore, TargetScope,
)


def make_ctx(tmp_path, *, hosts=(), tools=None, fetcher=None, binaries=None):
    state = RunState(
        authorization=Authorization(program="example", scope_text="*.example.com",
                                    issued_on=date(2026, 12, 1)),
        scope=TargetScope(apex="example.com"),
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


def resolved(name, ips=("203.0.113.10",)):
    return Host(host=name, state=AssetState.RESOLVED,
                state_reason="1 address", ips=list(ips))


# -- httpx parsing ------------------------------------------------------ #

def test_httpx_failed_error_and_status0_rows_are_not_fingerprints(tmp_path):
    rows = [
        {"input": "dead.example.com", "host": "dead.example.com",
         "url": "https://dead.example.com", "status_code": 0, "failed": True},
        {"input": "err.example.com", "host": "err.example.com",
         "url": "https://err.example.com", "status_code": 0,
         "error": "no address found"},
        {"input": "ok.example.com", "host": "ok.example.com",
         "url": "https://ok.example.com", "status_code": 200,
         "cdn": True, "webserver": "cloudflare"},
    ]
    path = tmp_path / "httpx.out"
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    out = parse_httpx_jsonl(path)
    assert "dead.example.com" not in out
    assert "err.example.com" not in out
    assert out["ok.example.com"].cdn == "cdn"  # bare boolean still counts


# -- the 9-host live scenario ------------------------------------------- #

GENERIC = (404, {"server": "nginx"}, "text/html",
           "<title>404 Not Found</title>default vhost")


class NineHostFetcher:
    """2 real sites; 7 dead names + the random label get one generic page."""

    def probe(self, url, *, max_bytes=2_000_000, timeout_s=None):
        host = url.split("//")[1].split("/")[0]
        if host in ("www.example.com", "shop.example.com"):
            return (200, {"server": "Apache/2.4.58"}, "text/html",
                    f"<title>{host} real site</title>content")
        return GENERIC

    get = probe


def test_nine_hosts_only_two_alive(tmp_path):
    names = ["www.example.com", "shop.example.com"] + \
            [f"dead{i}.example.com" for i in range(7)]
    ctx = make_ctx(tmp_path, hosts=[resolved(n) for n in names],
                   fetcher=NineHostFetcher(),
                   binaries={"httpx": "", "subzy": ""})
    artifact = LivenessStage().run(ctx)
    states = {h.host: h.state for h in ctx.state.hosts.values()}
    assert states["www.example.com"] is AssetState.ALIVE
    assert states["shop.example.com"] is AssetState.ALIVE
    for i in range(7):
        assert states[f"dead{i}.example.com"] is AssetState.WILDCARD_SUSPECT
    assert artifact.summary.startswith("2 alive")
    assert "7 wildcard_suspect" in artifact.summary
    assert "of 9 hosts (9 HTTP-checked" in artifact.summary


def test_distinct_404_is_http_error_and_silent_host_filtered(tmp_path):
    class Fetcher:
        def probe(self, url, *, max_bytes=2_000_000, timeout_s=None):
            host = url.split("//")[1].split("/")[0]
            if host.startswith("zer0x-"):
                raise urllib.error.URLError(ConnectionRefusedError(111, "refused"))
            if host == "gone.example.com":
                return (404, {"server": "Apache/2.4.58"}, "text/html",
                        "<title>gone for good</title>")
            raise urllib.error.URLError(ConnectionRefusedError(111, "refused"))

        get = probe

    hosts = [resolved("gone.example.com"), resolved("silent.example.com")]
    ctx = make_ctx(tmp_path, hosts=hosts, fetcher=Fetcher(),
                   binaries={"httpx": "", "subzy": ""})
    LivenessStage().run(ctx)
    assert ctx.state.hosts["gone.example.com"].state is AssetState.HTTP_ERROR
    assert ctx.state.hosts["silent.example.com"].state is AssetState.FILTERED


def test_cdn_403_is_challenged_not_alive(tmp_path):
    class HttpxTools:
        def run(self, argv, *, host=None, timeout_s=120.0, group=None):
            path = tmp_path / "httpx.out"
            path.write_text(json.dumps({
                "input": "cdn.example.com", "host": "cdn.example.com",
                "url": "https://cdn.example.com", "status_code": 403,
                "cdn": True, "cdn_name": "cloudflare",
                "webserver": "cloudflare", "title": "Attention Required",
            }) + "\n", encoding="utf-8")
            return ToolResult(argv=list(argv), exit_code=0,
                              stdout_path=str(path), parsed_ok=True)

    ctx = make_ctx(tmp_path, hosts=[resolved("cdn.example.com")],
                   tools=HttpxTools(), fetcher=None,
                   binaries={"httpx": "httpz", "subzy": ""})
    LivenessStage().run(ctx)
    assert ctx.state.hosts["cdn.example.com"].state is AssetState.CHALLENGED


# -- wildcard stage with dnsx ------------------------------------------- #

def test_dnsx_without_wildcard_field_still_filters_wildcard(tmp_path, monkeypatch):
    """Real dnsx JSON carries no wildcard flag; the baseline must run."""
    class DnsxTools:
        def run(self, argv, *, host=None, timeout_s=120.0, group=None):
            path = tmp_path / "dnsx.out"
            rows = [
                {"host": "example.com", "a": ["203.0.113.10"]},
                {"host": "real.example.com", "a": ["203.0.113.20"]},
                {"host": "ghost.example.com", "a": ["203.0.113.99"]},
                # absent.example.com omitted: wildcard-filtered by dnsx
            ]
            path.write_text("\n".join(json.dumps(r) for r in rows) + "\n",
                            encoding="utf-8")
            return ToolResult(argv=list(argv), exit_code=0,
                              stdout_path=str(path), parsed_ok=True)

    monkeypatch.setattr(stages_recon, "wildcard_baseline",
                        lambda *a, **k: {"203.0.113.99"})
    monkeypatch.setattr(
        stages_recon, "resolve_status",
        lambda name: (["203.0.113.99"], [], "resolved"))
    hosts = [Host(host=n, state=AssetState.DISCOVERED) for n in (
        "example.com", "real.example.com", "ghost.example.com",
        "absent.example.com")]
    ctx = make_ctx(tmp_path, hosts=hosts, tools=DnsxTools(),
                   binaries={"dnsx": "dnsx"})
    WildcardStage().run(ctx)
    assert ctx.state.hosts["real.example.com"].state is AssetState.RESOLVED
    assert ctx.state.hosts["ghost.example.com"].state is AssetState.WILDCARD_SUSPECT
    assert ctx.state.hosts["absent.example.com"].state is AssetState.WILDCARD_SUSPECT


# -- crawl boundary ------------------------------------------------------ #

def _host(name, state):
    return Host(host=name, state=state, state_reason="test",
                http=HttpFingerprint(url=f"https://{name}", status_code=200))


def test_crawl_plan_only_proven_alive_and_rdn():
    for state in (AssetState.HTTP_ERROR, AssetState.FILTERED,
                  AssetState.WILDCARD_SUSPECT, AssetState.NXDOMAIN,
                  AssetState.RESOLVED):
        plan = plan_host(_host("x.example.com", state), ScanProfile(), Budgets())
        assert plan.mode == MODE_SKIP, state
    plan = plan_host(_host("x.example.com", AssetState.ALIVE),
                     ScanProfile(), Budgets())
    assert plan.mode == MODE_HTTP
    assert plan.args[plan.args.index("-fs") + 1] == "rdn"  # katana default, like manual
    assert "-timeout" in plan.args


class KatanaTools:
    """Succeeds for good hosts, fails (dead host) for bad.example.com."""

    def __init__(self, tmp_path):
        self.tmp_path = tmp_path
        self.calls = []

    def run(self, argv, *, host=None, timeout_s=120.0, group=None,
            max_output_bytes=None):
        self.calls.append((host, list(argv)))
        if host == "bad.example.com":
            return ToolResult(argv=list(argv), exit_code=1,
                              stderr_tail="could not resolve host")
        path = self.tmp_path / f"katana-{len(self.calls)}.jsonl"
        path.write_text(json.dumps({
            "request": {"method": "GET", "endpoint": f"https://{host}/"},
            "response": {"status_code": 200,
                         "headers": {"content_type": "text/html"}},
        }) + "\n", encoding="utf-8")
        return ToolResult(argv=list(argv), exit_code=0,
                          stdout_path=str(path), parsed_ok=True)


def test_crawl_skips_dead_host_and_moves_on(tmp_path):
    """Live sequence: two live sites crawl fine, dead host must not freeze."""
    fetched = []

    class Fetcher:
        def get(self, url, *, max_bytes=2_000_000):
            fetched.append(url)
            return 404, {}, "text/html", ""

    hosts = [
        _host("www.example.com", AssetState.ALIVE),
        _host("bad.example.com", AssetState.ALIVE),   # katana fails on it
        _host("shop.example.com", AssetState.ALIVE),
        _host("dead.example.com", AssetState.WILDCARD_SUSPECT),
        _host("gone.example.com", AssetState.HTTP_ERROR),
    ]
    tools = KatanaTools(tmp_path)
    ctx = make_ctx(tmp_path, hosts=hosts, tools=tools, fetcher=Fetcher(),
                   binaries={"katana": "katana"})
    artifact = CrawlStage().run(ctx)
    called = [host for host, _argv in tools.calls]
    assert "dead.example.com" not in called
    assert "gone.example.com" not in called
    assert "shop.example.com" in called  # moved on after the failure
    # Seeded known pages + bounded builtin fallback may touch the
    # proven-alive host (bounded wordlist) - but never dead hosts.
    assert not any("dead.example.com" in u or "gone.example.com" in u
                   for u in fetched), fetched
    bad_fetches = [u for u in fetched if "bad.example.com" in u]
    assert len(bad_fetches) < 80, bad_fetches  # bounded, no retry storm
    assert any("bad.example.com" in n and "fallback" in n
               for n in artifact.notes)
    assert "excluded" in artifact.summary
