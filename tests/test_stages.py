import json
from datetime import date

import pytest

from zer0x.interfaces import (
    Budget,
    Environment,
    HostRateLimiter,
    ScopeGate,
    StageContext,
    ToolResult,
)
from zer0x.state import (
    AssetState,
    Authorization,
    Budgets,
    ChallengeProvider,
    ChallengeRecord,
    Host,
    PipelineStage,
    RunState,
    ScanProfile,
    StateStore,
    TargetScope,
)
from zer0x.stages import ApiDiscoveryStage, CrawlStage, JsAnalysisStage, parse_katana_jsonl


class FakeTools:
    """Writes a katana JSONL file the way the real binary does."""

    def __init__(self, urls, tmp_path):
        self.urls = urls
        self.tmp_path = tmp_path
        self.calls = []

    def run(self, argv, *, host=None, timeout_s=120.0, group=None):
        self.calls.append(list(argv))
        path = self.tmp_path / f"katana-{len(self.calls)}.jsonl"
        with path.open("w", encoding="utf-8") as handle:
            for url in self.urls:
                handle.write(json.dumps({
                    "request": {"method": "GET", "endpoint": url},
                    "response": {"status_code": 200, "headers": {"content_type": "text/html"}},
                }) + "\n")
        return ToolResult(argv=list(argv), exit_code=0, stdout_path=str(path), parsed_ok=True)


class FakeFetcher:
    def __init__(self, pages):
        self.pages = pages
        self.requests = []

    def get(self, url, *, max_bytes=2_000_000):
        self.requests.append(url)
        body, ctype, status, headers = self.pages.get(url, ("", "text/html", 404, {}))
        return status, headers, ctype, body[:max_bytes]


def make_ctx(tmp_path, *, hosts, tools=None, fetcher=None, profile=None, budgets=None):
    state = RunState(
        authorization=Authorization(
            program="example", scope_text="*.example.com", issued_on=date(2026, 12, 1)
        ),
        scope=TargetScope(apex="example.com"),
        profile=profile or ScanProfile(),
        budgets=budgets or Budgets(),
    )
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    for host in hosts:
        state.hosts[host.host] = host
        store.upsert_host(host)
    ctx = StageContext(
        state=state,
        store=store,
        gate=ScopeGate(state.scope),
        limiter=HostRateLimiter(rps_per_host=50, global_rps=100),
        budget=Budget(state.budgets),
        tools=tools or FakeTools([], tmp_path),
        env=Environment(),
        workdir=tmp_path,
        fetcher=fetcher,
    )
    return ctx


def alive(name="app.example.com"):
    return Host(host=name, state=AssetState.ALIVE, state_reason="answered 200")


def test_katana_parser_ignores_noise(tmp_path):
    path = tmp_path / "k.jsonl"
    path.write_text(
        'not json\n{"request": {"endpoint": "https://a/x"}}\n{bad}\n',
        encoding="utf-8",
    )
    records = parse_katana_jsonl(path)
    assert len(records) == 1


def test_crawl_stage_buckets_and_stores(tmp_path):
    urls = [
        "https://app.example.com/",
        "https://app.example.com/app.js",
        "https://app.example.com/api/v1/users",
        "https://api.example.com/v1/x",
        "https://evil.test/y",
    ]
    ctx = make_ctx(tmp_path, hosts=[alive()], tools=FakeTools(urls, tmp_path))
    artifact = CrawlStage().run(ctx)
    assert artifact.count == 3
    assert "https://app.example.com/app.js" in ctx.state.js_assets
    assert "https://app.example.com/api/v1/users" in ctx.state.pages
    assert any("evil.test" in note or "scope gate" in note for note in artifact.notes)


def test_crawl_stage_skips_dead_hosts_without_calling_a_tool(tmp_path):
    dead = Host(host="dead.example.com", state=AssetState.NXDOMAIN, state_reason="no record")
    tools = FakeTools([], tmp_path)
    ctx = make_ctx(tmp_path, hosts=[dead], tools=tools)
    artifact = CrawlStage().run(ctx)
    assert artifact.count == 0
    assert tools.calls == []
    assert any("not crawled" in note for note in artifact.notes)


def test_crawl_stage_respects_the_page_budget(tmp_path):
    urls = [f"https://app.example.com/p{i}" for i in range(10)]
    ctx = make_ctx(
        tmp_path, hosts=[alive()], tools=FakeTools(urls, tmp_path),
        budgets=Budgets(shallow_pages_per_host=3),
    )
    artifact = CrawlStage().run(ctx)
    assert len(ctx.state.pages) == 3
    assert any("cap" in note or "budget" in note for note in artifact.notes)


def test_js_stage_finds_secrets_and_endpoints(tmp_path):
    bundle = 'const k="' + "AK" + "IAQ7Z2XN4PLM8TKV3R" + '"; fetch("/api/v1/users?page=1");'
    fetcher = FakeFetcher({"https://app.example.com/app.js": (bundle, "application/javascript", 200, {})})
    ctx = make_ctx(tmp_path, hosts=[alive()], fetcher=fetcher)
    ctx.state.js_assets["https://app.example.com/app.js"] = __import__(
        "zer0x.state", fromlist=["JsAsset"]
    ).JsAsset(url="https://app.example.com/app.js", host="app.example.com")
    artifact = JsAnalysisStage().run(ctx)
    assert artifact.count == 1
    assert ctx.state.secrets[0].value == "AK" + "IAQ7Z2XN4PLM8TKV3R"
    assert "GET https://app.example.com:443/api/v1/users?page={v}" in ctx.state.endpoints


def test_js_stage_without_a_fetcher_says_so(tmp_path):
    ctx = make_ctx(tmp_path, hosts=[alive()])
    artifact = JsAnalysisStage().run(ctx)
    assert artifact.count == 0
    assert any("fetcher" in note for note in artifact.notes)


def test_js_stage_records_a_failed_fetch(tmp_path):
    class Broken:
        def get(self, url, *, max_bytes=0):
            raise OSError("connection reset")

    from zer0x.state import JsAsset
    ctx = make_ctx(tmp_path, hosts=[alive()], fetcher=Broken())
    ctx.state.js_assets["https://app.example.com/x.js"] = JsAsset(url="https://app.example.com/x.js", host="app.example.com")
    artifact = JsAnalysisStage().run(ctx)
    assert ctx.state.js_assets["https://app.example.com/x.js"].error
    assert artifact.count == 0


def test_api_stage_builds_a_surface_from_a_spec(tmp_path):
    spec = {"openapi": "3.0.0", "paths": {"/api/v1/users": {"get": {"responses": {"200": {"content": {"application/json": {}}}}}}}}
    fetcher = FakeFetcher({
        "https://app.example.com/openapi.json": (json.dumps(spec), "application/json", 200, {}),
    })
    ctx = make_ctx(tmp_path, hosts=[alive()], fetcher=fetcher)
    artifact = ApiDiscoveryStage().run(ctx)
    assert artifact.count == 1
    surface = ctx.state.api_surfaces["app.example.com"]
    assert surface.spec_url.endswith("/openapi.json")
    assert surface.endpoint_keys == ["GET https://app.example.com:443/api/v1/users"]


def test_api_stage_probes_a_get_endpoint_when_enabled(tmp_path):
    fetcher = FakeFetcher({
        "https://app.example.com/api/v1/users": ('{"items": []}', "application/json", 401, {"WWW-Authenticate": "Bearer"}),
        "https://app.example.com/openapi.json": ("", "text/html", 404, {}),
        "https://app.example.com/swagger.json": ("", "text/html", 404, {}),
        "https://app.example.com/v3/api-docs": ("", "text/html", 404, {}),
    })
    from zer0x.apidetect import from_js
    ctx = make_ctx(tmp_path, hosts=[alive()], fetcher=fetcher, profile=ScanProfile(api_active=True))
    for endpoint in from_js('fetch("/api/v1/users");', host="app.example.com", file="app.js"):
        ctx.state.endpoints[endpoint.key] = endpoint
    ApiDiscoveryStage().run(ctx)
    endpoint = ctx.state.endpoints["GET https://app.example.com:443/api/v1/users"]
    assert endpoint.auth == "required"
    assert endpoint.response_shape["status"] == "401"
    assert endpoint.confidence.value == "confirmed"


def test_api_stage_does_not_probe_when_disabled(tmp_path):
    fetcher = FakeFetcher({})
    from zer0x.apidetect import from_js
    ctx = make_ctx(tmp_path, hosts=[alive()], fetcher=fetcher, profile=ScanProfile(api_active=False))
    for endpoint in from_js('fetch("/api/v1/users");', host="app.example.com", file="app.js"):
        ctx.state.endpoints[endpoint.key] = endpoint
    ApiDiscoveryStage().run(ctx)
    assert "https://app.example.com/api/v1/users" not in fetcher.requests


def test_api_stage_marks_an_off_apex_api_as_external(tmp_path):
    # Phase-1 audit point 4: an external API host is documented from what
    # was already collected, never actively probed for its spec.
    from zer0x.apidetect import from_js

    fetcher = FakeFetcher({})
    ctx = make_ctx(tmp_path, hosts=[alive()], fetcher=fetcher)
    for endpoint in from_js('fetch("https://api.other.test/v1/things");',
                            host="app.example.com", file="a.js"):
        ctx.state.endpoints[endpoint.key] = endpoint
    ApiDiscoveryStage().run(ctx)
    endpoint = ctx.state.endpoints["GET https://api.other.test:443/v1/things"]
    assert endpoint.origin == "external"
    assert not any("api.other.test" in url for url in fetcher.requests)


# --- regression tests for the v0.8 review ----------------------------------


def test_stage_runs_survive_a_reload(tmp_path):
    """v0.8 lost the stage history on load, so the export showed no stages."""
    from zer0x.state import StageRun, StageStatus

    ctx = make_ctx(tmp_path, hosts=[alive()])
    ctx.store.record_stage(StageRun(stage=PipelineStage.CRAWL, status=StageStatus.DONE, count=4))
    reloaded = StateStore(tmp_path / "run.db").load()
    assert [r.stage for r in reloaded.stage_runs] == [PipelineStage.CRAWL]


def test_katana_rows_carry_status_and_content_type(tmp_path):
    """v0.8 stored pages with no content type, so JSON responses were invisible."""
    from zer0x.stages import katana_row

    row = katana_row({
        "request": {"method": "GET", "endpoint": "https://a.example.com/api/v1/users"},
        "response": {"status_code": 200, "headers": {"content_type": "application/json; charset=utf-8"}},
        "depth": 2,
    })
    assert row["status"] == 200
    assert row["content_type"] == "application/json"
    assert row["depth"] == 2


def test_a_json_page_becomes_an_observed_endpoint(tmp_path):
    from zer0x.state import CrawlPage

    ctx = make_ctx(tmp_path, hosts=[alive()], fetcher=FakeFetcher({}),
                   profile=ScanProfile(api_active=False))
    ctx.state.pages["https://app.example.com/api/v1/users"] = CrawlPage(
        url="https://app.example.com/api/v1/users", host="app.example.com",
        status_code=200, content_type="application/json",
    )
    ApiDiscoveryStage().run(ctx)
    endpoint = ctx.state.endpoints["GET https://app.example.com:443/api/v1/users"]
    assert endpoint.response_shape["status"] == "200"


def test_a_headless_plan_has_no_page_cap_truncation(tmp_path):
    urls = [f"https://app.example.com/p{i}" for i in range(40)]
    challenged = Host(
        host="app.example.com", state=AssetState.CHALLENGED, state_reason="cf-ray",
        challenge=ChallengeRecord(provider=ChallengeProvider.CLOUDFLARE, marker="cf-ray"),
    )
    ctx = make_ctx(tmp_path, hosts=[challenged], tools=FakeTools(urls, tmp_path))
    CrawlStage().run(ctx)
    assert ctx.state.profile.headless_page_cap == 0  # 0 = no cap
    assert len(ctx.state.pages) == 40


def test_form_lookups_are_capped_per_host(tmp_path):
    from zer0x.state import CrawlPage

    fetcher = FakeFetcher({})
    ctx = make_ctx(tmp_path, hosts=[alive()], fetcher=fetcher,
                   profile=ScanProfile(max_form_pages_per_host=2, max_spec_probes_per_host=0))
    for i in range(10):
        url = f"https://app.example.com/p{i}"
        ctx.state.pages[url] = CrawlPage(url=url, host="app.example.com", content_type="text/html")
    ApiDiscoveryStage().run(ctx)
    page_requests = [u for u in fetcher.requests if "/p" in u]
    assert len(page_requests) == 2


def test_an_external_api_host_is_documented_not_spec_probed(tmp_path):
    # Phase-1 audit point 4 (was: external spec was fetched).  Now the
    # external surface is documented, spec_url stays empty, and no
    # request reaches the external host in any mode.
    from zer0x.apidetect import from_js

    fetcher = FakeFetcher({})
    ctx = make_ctx(tmp_path, hosts=[alive()], fetcher=fetcher)
    for endpoint in from_js('fetch("https://api.other.test/v1/things");', host="app.example.com", file="a.js"):
        ctx.state.endpoints[endpoint.key] = endpoint
    artifact = ApiDiscoveryStage().run(ctx)
    surface = ctx.state.api_surfaces["api.other.test"]
    assert surface.origin == "external"
    assert surface.spec_url == ""
    assert surface.active_tested is False
    assert not any("api.other.test" in url for url in fetcher.requests)
    assert any("documented only" in note for note in artifact.notes)


def test_static_files_under_an_api_prefix_are_not_endpoints():
    from zer0x.apidetect import from_js

    js = 'fetch("/api/v1/logo.png"); fetch("/v2/styles.css"); fetch("/api/v1/users");'
    keys = {e.key for e in from_js(js, host="a.example.com", file="a.js")}
    assert keys == {"GET https://a.example.com:443/api/v1/users"}


def test_the_js_stage_reads_every_bundle_without_a_cap(tmp_path):
    # Workflow rule: the JS stage reads EVERY bundle. The old per-host cap
    # (and the `break` that stopped the loop) is gone: 3 bundles with a
    # profile cap of 1 are all fetched, and no cap note is written.
    from zer0x.state import JsAsset

    # Deprecated setting: loads with a warning, changes nothing.
    import warnings as _warnings
    with _warnings.catch_warnings(record=True) as caught:
        _warnings.simplefilter("always")
        profile = ScanProfile(max_js_per_host=1)
    assert any("deprecated" in str(w.message) for w in caught)
    ctx = make_ctx(tmp_path, hosts=[alive()], fetcher=FakeFetcher({}),
                   profile=profile)
    for i in range(3):
        url = f"https://app.example.com/{i}.js"
        ctx.state.js_assets[url] = JsAsset(url=url, host="app.example.com")
    artifact = JsAnalysisStage().run(ctx)
    assert all(a.fetched for a in ctx.state.js_assets.values())
    assert not any("cap reached" in note or "remaining bundles unread" in note
                   or "cap retired" in note
                   for note in artifact.notes)


def test_a_bundle_with_candidates_reaches_the_state(tmp_path):
    from zer0x.state import JsAsset

    bundle = (
        'var cfg = "postgres://admin:hunter2@db.internal:5432/app";\n'
        'var jq = "jquery-3.6.0.min.js";\n'
        'var lib = "/js/axios.js";\n'
    )
    fetcher = FakeFetcher({"https://app.example.com/app.js": (bundle, "application/javascript", 200, {})})
    ctx = make_ctx(tmp_path, hosts=[alive()], fetcher=fetcher)
    ctx.state.js_assets["https://app.example.com/app.js"] = JsAsset(
        url="https://app.example.com/app.js", host="app.example.com"
    )
    JsAnalysisStage().run(ctx)
    assert [c.kind_hint for c in ctx.state.js_candidates] == ["connection_string"]
    versions = {v.name: v for v in ctx.state.hosts["app.example.com"].versions}
    assert versions["jquery"].version == "3.6.0"
    assert versions["jquery"].source.value == "filename"
    assert [c.component for c in ctx.state.version_candidates] == ["axios"]
