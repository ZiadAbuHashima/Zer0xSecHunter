"""v1.17 resource-review regressions, under the operator boundaries:

nmap default stays top-1000/no -Pn, katana -jc always, no clock
truncation, coverage over speed, exact dedup only, declared source
maps always probed, AI cache untouched.
"""

import json
import warnings
from datetime import date

import pytest

import zer0x.stages_recon as stages_recon
from zer0x.config import ToolConfig
from zer0x.crawl import katana_rate_for_workers, plan_run
from zer0x.htmlcache import HtmlCache, extract_features
from zer0x.http import GovernedClient, Response
from zer0x.interfaces import (
    Budget, BudgetExhausted, Environment, HostRateLimiter, ScopeGate,
    StageContext, ToolResult,
)
from zer0x.stages import ApiDiscoveryStage, JsAnalysisStage
from zer0x.stages_recon import PortScanStage
from zer0x.state import (
    AssetState, Authorization, Budgets, CrawlPage, Host,
    HttpFingerprint, JsAsset, RunState, ScanProfile, StateStore,
    TargetScope,
)
from zer0x.toolargs import katana_args, resolve_nmap_args


class FakeFetcher:
    def __init__(self, pages=None):
        self.pages = pages or {}
        self.requests = []

    def get(self, url, *, max_bytes=2_000_000):
        self.requests.append(url)
        body, ctype, status, headers = self.pages.get(
            url, ("", "text/html", 404, {}))
        return status, headers, ctype, body[:max_bytes]


class FakeTools:
    def __init__(self, tmp_path):
        self.tmp_path = tmp_path
        self.calls = []

    def run(self, argv, *, host=None, timeout_s=120.0, group=None,
            max_output_bytes=None):
        self.calls.append(list(argv))
        path = self.tmp_path / f"tool-{len(self.calls)}.out"
        path.write_text("", encoding="utf-8")
        return ToolResult(argv=list(argv), exit_code=0,
                          stdout_path=str(path), parsed_ok=True)


def make_ctx(tmp_path, *, hosts, fetcher=None, profile=None,
             budgets=None, tools=None):
    state = RunState(
        authorization=Authorization(
            program="example", scope_text="*.example.com",
            issued_on=date(2026, 12, 1)),
        scope=TargetScope(apex="example.com"),
        profile=profile or ScanProfile(),
        budgets=budgets or Budgets(),
    )
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    for host in hosts:
        state.hosts[host.host] = host
        store.upsert_host(host)
    return StageContext(
        state=state, store=store, gate=ScopeGate(state.scope),
        limiter=HostRateLimiter(rps_per_host=1000, global_rps=10000),
        budget=Budget(state.budgets),
        tools=tools or FakeTools(tmp_path), env=Environment(),
        workdir=tmp_path, fetcher=fetcher,
        tool_binaries={"katana": "katana", "nmap": "nmap", "naabu": ""},
    )


def alive(name="app.example.com", body_hash=""):
    return Host(
        host=name, state=AssetState.ALIVE, state_reason="answered 200",
        http=HttpFingerprint(url=f"https://{name}", status_code=200,
                             body_sha256=body_hash))


# -- default commands unchanged -------------------------------------- #

def test_default_nmap_and_katana_commands_unchanged():
    plan = plan_run([alive("example.com")], ScanProfile(), Budgets())[0]
    assert plan.args == (
        "-silent", "-jsonl", "-d", "3", "-fs", "rdn", "-rl", "20",
        "-c", "10", "-timeout", "10", "-ob", "-or", "-jc")
    discovery = resolve_nmap_args(None, state_profile=ScanProfile()).args
    assert discovery == [
        "--open", "-sV", "--version-light", "-T3", "--max-retries", "2",
        "--host-timeout", "300s", "--max-parallelism", "10",
        "--top-ports", "1000"]
    assert "-Pn" not in discovery
    # Fast profile is opt-in config only, never the default.
    fast = resolve_nmap_args(
        None, state_profile=ScanProfile(nmap_top_ports=100)).args
    assert fast[fast.index("--top-ports") + 1] == "100"


# -- spec budget separation ------------------------------------------ #

def test_spec_budget_is_separate_from_endpoint_budget():
    budget = Budget(Budgets(max_api_probes=2, max_spec_probes=1))
    budget.take_spec_probe()
    with pytest.raises(BudgetExhausted):
        budget.take_spec_probe()
    # Endpoint budget untouched by spec exhaustion.
    budget.take_api_probe()
    budget.take_api_probe()
    assert budget.spec_probes_used == 1
    assert budget.api_probes_used == 2


def test_governed_spec_fetch_charges_spec_not_api():
    class Transport:
        def get(self, url, *, timeout_s=20.0, max_bytes=2_000_000):
            return Response(url=url, status=404, headers={},
                            content_type="text/html", body="", bytes=0)

    budgets = Budgets(max_api_probes=1, max_spec_probes=1)
    budget = Budget(budgets)
    client = GovernedClient(
        Transport(), gate=ScopeGate(TargetScope(apex="example.com")),
        limiter=HostRateLimiter(rps_per_host=1000, global_rps=10000),
        budget=budget)
    client.fetch_response("https://app.example.com/openapi.json",
                          kind="spec")
    assert budget.spec_probes_used == 1
    assert budget.api_probes_used == 0
    client.api("https://app.example.com/api/v1/users")
    assert budget.api_probes_used == 1


def test_spec_misses_do_not_starve_discovered_endpoint_probe(tmp_path):
    from zer0x.apidetect import from_js
    hosts = [alive(f"h{i}.example.com") for i in range(10)]
    hosts.append(alive("app.example.com"))
    fetcher = FakeFetcher({
        "https://app.example.com/api/v1/users": (
            '{"items": []}', "application/json", 200, {}),
    })
    ctx = make_ctx(tmp_path, hosts=hosts, fetcher=fetcher,
                   budgets=Budgets(max_api_probes=5, max_spec_probes=200))
    for endpoint in from_js('fetch("/api/v1/users");',
                            host="app.example.com", file="app.js"):
        ctx.state.endpoints[endpoint.key] = endpoint
    artifact = ApiDiscoveryStage().run(ctx)
    endpoint = ctx.state.endpoints[
        "GET https://app.example.com:443/api/v1/users"]
    assert endpoint.probe_status == "probed"
    spec_requests = [u for u in fetcher.requests
                     if "openapi" in u or "swagger" in u]
    # 11 hosts x 3 common paths; no signal, so no non-common paths.
    assert len(spec_requests) == 33
    assert not any("api-docs" in u or "/api/docs" in u
                   for u in fetcher.requests)
    assert any("separate spec budget" in n for n in artifact.notes)


def test_signal_host_gets_non_common_spec_paths(tmp_path):
    spec = {"openapi": "3.0.0", "paths": {
        "/api/v1/things": {"get": {"responses": {"200": {}}}}}}
    page = ('<html><a href="/swagger">docs</a>'
            '<form action="/login"><input name="user"></form></html>')
    fetcher = FakeFetcher({
        "https://app.example.com/login": (page, "text/html", 200, {}),
        "https://app.example.com/api-docs": (
            json.dumps(spec), "application/json", 200, {}),
    })
    ctx = make_ctx(tmp_path, hosts=[alive()], fetcher=fetcher)
    ctx.state.pages["https://app.example.com/login"] = CrawlPage(
        url="https://app.example.com/login", host="app.example.com",
        status_code=200, content_type="text/html", source="seeded")
    ApiDiscoveryStage().run(ctx)
    surface = ctx.state.api_surfaces["app.example.com"]
    assert surface.spec_url.endswith("/api-docs")
    assert "GET https://app.example.com:443/api/v1/things" \
        in ctx.state.endpoints


def test_spec_cap_defers_by_name_and_keeps_endpoints(tmp_path):
    from zer0x.apidetect import from_js
    hosts = [alive(f"h{i}.example.com") for i in range(3)]
    fetcher = FakeFetcher({
        "https://h0.example.com/api/v1/users": (
            "{}", "application/json", 200, {}),
    })
    ctx = make_ctx(tmp_path, hosts=hosts, fetcher=fetcher,
                   budgets=Budgets(max_api_probes=5, max_spec_probes=2))
    for endpoint in from_js('fetch("/api/v1/users");',
                            host="h0.example.com", file="app.js"):
        ctx.state.endpoints[endpoint.key] = endpoint
    artifact = ApiDiscoveryStage().run(ctx)
    assert ctx.state.endpoints[
        "GET https://h0.example.com:443/api/v1/users"].probe_status \
        == "probed"
    assert any("deferred by spec budget" in n for n in artifact.notes)


# -- HTML cache ------------------------------------------------------- #

def test_html_cache_exact_url_and_truncation_rules():
    cache = HtmlCache(max_entries=2)
    cache.put(extract_features(
        "https://a.example.com/p?x=1", status=200, headers={},
        content_type="text/html", body="<p>hi</p>", max_bytes=500_000))
    assert cache.get("https://a.example.com/p?x=1") is not None
    # Similar is not identical: never merged.
    assert cache.get("https://a.example.com/p?x=2") is None
    truncated = extract_features(
        "https://a.example.com/big", status=200, headers={},
        content_type="text/html", body="x" * 100, max_bytes=100,
        truncated=True)
    cache.put(truncated)
    assert cache.get("https://a.example.com/big", max_bytes=50) is not None
    # A truncated 100-byte read cannot satisfy a 500k request.
    assert cache.get("https://a.example.com/big",
                     max_bytes=500_000) is None


def test_js_and_api_stages_reuse_one_html_fetch(tmp_path):
    page_url = "https://app.example.com/login"
    page = ('<html><script src="/app.js"></script>'
            '<form action="/api/login" method="post">'
            '<input name="user"><input name="pass"></form></html>')
    fetcher = FakeFetcher({
        page_url: (page, "text/html", 200, {}),
        "https://app.example.com/": (page, "text/html", 200, {}),
        "https://app.example.com/app.js": (
            'fetch("/api/v1/users");', "application/javascript", 200, {}),
    })
    ctx = make_ctx(tmp_path, hosts=[alive()], fetcher=fetcher)
    ctx.state.pages[page_url] = CrawlPage(
        url=page_url, host="app.example.com", status_code=200,
        content_type="text/html", source="seeded")
    JsAnalysisStage().run(ctx)
    ApiDiscoveryStage().run(ctx)
    # The seeded page was downloaded once across both stages.
    assert fetcher.requests.count(page_url) == 1
    # Coverage preserved: bundle, form endpoint, form parameters.
    assert "https://app.example.com/app.js" in ctx.state.js_assets
    assert "POST https://app.example.com:443/api/login" \
        in ctx.state.endpoints
    assert {"user", "pass"} <= {p.name for p in ctx.state.parameters}


# -- katana aggregate rate -------------------------------------------- #

def test_katana_aggregate_rate_divided_among_workers():
    assert [katana_rate_for_workers(Budgets(), w) for w in (1, 2, 3, 4)] \
        == [20, 20, 16, 12]
    hosts = [alive(f"h{i}.example.com") for i in range(4)]
    plans = plan_run(hosts, ScanProfile(), Budgets())
    rates = [int(p.args[p.args.index("-rl") + 1]) for p in plans]
    assert rates == [12, 12, 12, 12]
    assert sum(rates) <= 50
    assert all("-jc" in p.args for p in plans)


# -- source maps ------------------------------------------------------- #

def _js_ctx(tmp_path, bundles):
    fetcher = FakeFetcher(bundles)
    hosts = [alive("a.example.com"), alive("b.example.com")]
    ctx = make_ctx(tmp_path, hosts=hosts, fetcher=fetcher)
    for url in bundles:
        if url.endswith(".js"):
            host = url.split("/")[2]
            ctx.state.js_assets[url] = JsAsset(url=url, host=host)
    return ctx, fetcher


def test_conventional_map_deduped_per_identical_bundle(tmp_path):
    body = 'fetch("/api/v1/users");'
    ctx, fetcher = _js_ctx(tmp_path, {
        "https://a.example.com/app.js": (body, "application/javascript", 200, {}),
        "https://b.example.com/app.js": (body, "application/javascript", 200, {}),
    })
    artifact = JsAnalysisStage().run(ctx)
    map_requests = [u for u in fetcher.requests if u.endswith(".map")]
    assert len(map_requests) == 1
    kinds = {(c.kind, c.status) for c in ctx.state.security_checks}
    assert ("source_map_not_checked", "not_checked") in kinds
    assert any("deduplicated" in n for n in artifact.notes)


def test_declared_maps_always_probed_even_identical_bundle(tmp_path):
    body = 'fetch("/api/v1/users");\n//# sourceMappingURL=app.js.map'
    ctx, fetcher = _js_ctx(tmp_path, {
        "https://a.example.com/app.js": (body, "application/javascript", 200, {}),
        "https://b.example.com/app.js": (body, "application/javascript", 200, {}),
    })
    JsAnalysisStage().run(ctx)
    map_requests = sorted(u for u in fetcher.requests if u.endswith(".map"))
    assert map_requests == [
        "https://a.example.com/app.js.map",
        "https://b.example.com/app.js.map",
    ]


def test_distinct_bundle_content_gets_own_conventional_map(tmp_path):
    ctx, fetcher = _js_ctx(tmp_path, {
        "https://a.example.com/app.js": (
            'fetch("/api/a");', "application/javascript", 200, {}),
        "https://b.example.com/app.js": (
            'fetch("/api/b");', "application/javascript", 200, {}),
    })
    JsAnalysisStage().run(ctx)
    assert len([u for u in fetcher.requests if u.endswith(".map")]) == 2


# -- deprecated config -------------------------------------------------- #

def test_deprecated_profile_fields_warn_and_are_not_dumped():
    with pytest.warns(DeprecationWarning, match="max_js_per_host"):
        profile = ScanProfile(max_js_per_host=1, js_crawl=False)
    dumped = profile.model_dump()
    assert "max_js_per_host" not in dumped
    assert "js_crawl" not in dumped
    # Old saved state still loads (backward compatible).
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        loaded = ScanProfile.model_validate(
            {"max_js_per_host": 5, "js_crawl": False})
    assert loaded.max_js_per_host == 5


def test_deprecated_config_keys_warn_and_load(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps(
        {"max_js_per_host": 1, "js_crawl": False}), encoding="utf-8")
    with pytest.warns(DeprecationWarning, match="deprecated config"):
        config = ToolConfig.load(path)
    assert config is not None
    assert "max_js_per_host" not in json.dumps(config.template())
    assert "js_crawl" not in json.dumps(config.template())


def test_js_crawl_false_warns_and_jc_stays():
    with pytest.warns(DeprecationWarning, match="js_crawl"):
        args = katana_args(js_crawl=False)
    assert "-jc" in args


# -- wall clock advisory ------------------------------------------------- #

def test_wall_clock_is_advisory_never_raises():
    class Clock:
        t = 0.0

        def __call__(self):
            return self.t

    clock = Clock()
    budget = Budget(Budgets(max_wall_clock_s=10), clock=clock)
    clock.t = 11
    warning = budget.check()
    assert "advisory" in warning and "continuing" in warning
    assert budget.check() == ""  # once per context
    # Hard caps still work after the advisory threshold.
    budget.take_page("a.example.com")
    budget.take_api_probe()


def test_nmap_continues_all_targets_after_wall_advisory(
        tmp_path, monkeypatch):
    monkeypatch.setattr(stages_recon, "tcp_scan", lambda *a, **k: [])

    class FakeNmap:
        def __init__(self):
            self.calls = []

        def run(self, argv, *, host=None, timeout_s=120.0, group=None,
                max_output_bytes=None):
            argv = [str(a) for a in argv]
            self.calls.append(argv)
            out = argv[argv.index("-oX") + 1]
            with open(out, "w", encoding="utf-8") as handle:
                handle.write(
                    '<?xml version="1.0"?><nmaprun><host>'
                    '<address addr="203.0.113.10" addrtype="ipv4"/>'
                    '<ports><port protocol="tcp" portid="443">'
                    '<state state="open"/><service name="https"/>'
                    '</port></ports></host></nmaprun>')
            stdout = tmp_path / f"out-{len(self.calls)}.txt"
            stdout.write_text("ok", encoding="utf-8")
            return ToolResult(argv=argv, exit_code=0,
                              stdout_path=str(stdout), parsed_ok=True)

    tools = FakeNmap()
    hosts = [alive("a.example.com"), alive("b.example.com"),
             alive("c.example.com")]
    ctx = make_ctx(tmp_path, hosts=hosts, tools=tools,
                   budgets=Budgets(max_wall_clock_s=1))
    # Already past the advisory threshold before portscan starts.
    ctx.budget._started -= 3600
    artifact = PortScanStage().run(ctx)
    # Every target scanned, full default port set, no -Pn, no
    # shortened host-timeout, advisory recorded explicitly.
    assert len(tools.calls) == 3
    for call in tools.calls:
        assert call[call.index("--top-ports") + 1] == "1000"
        assert "-Pn" not in call
        assert call[call.index("--host-timeout") + 1] == "300s"
    assert any("wall-clock advisory" in n for n in artifact.notes)
    assert all(h.ports for h in ctx.state.hosts.values())
