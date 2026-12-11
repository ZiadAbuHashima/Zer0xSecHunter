"""URL-joining bug: nested static/chunks paths from page-relative joins.

Live pattern: https://haragcom.com/ar/ads/static/chunks/static/chunks/
static/chunks/x.js - a Next.js chunk reference resolved against the
page path (/ar/ads/) instead of the origin root, duplicating
static/chunks/ on every hop.
"""
import json

from zer0x.crawl import js_record, split_urls
from zer0x.discovery import parse_robots
from zer0x.interfaces import (
    Budget, Environment, HostRateLimiter, ScopeGate, StageContext, ToolResult,
)
from zer0x.simplecrawl import crawl as builtin_crawl, extract_links
from zer0x.stages import CrawlStage, JsAnalysisStage
from zer0x.state import (
    AssetState, Authorization, Budgets, Host, HttpFingerprint, RunState,
    ScanProfile, StateStore, TargetScope,
)
from zer0x.urlresolve import is_corrupt_url, repair_url, resolve_url

PAGE = "https://haragcom.com/ar/ads/"
BUNDLE = "https://haragcom.com/_next/static/chunks/0f3utwou550p1.js"


def test_bundle_from_locale_page_resolves_to_origin_root_exactly():
    for ref in ("/_next/static/chunks/0f3utwou550p1.js",
                "static/chunks/0f3utwou550p1.js",
                "./static/chunks/0f3utwou550p1.js",
                "../static/chunks/0f3utwou550p1.js",
                "_next/static/chunks/0f3utwou550p1.js"):
        assert resolve_url(PAGE, ref) == BUNDLE, ref
    html = '<script src="static/chunks/0f3utwou550p1.js"></script>'
    assert extract_links(html, PAGE) == [BUNDLE]


def test_rfc3986_reference_kinds():
    assert resolve_url(PAGE, "//cdn.example.com/a.js") == \
        "https://cdn.example.com/a.js"
    assert resolve_url(PAGE, "https://other.example.com/x.js") == \
        "https://other.example.com/x.js"
    assert resolve_url(PAGE, "/ar/login") == "https://haragcom.com/ar/login"
    # Ordinary page-relative links stay page-relative.
    assert resolve_url(PAGE, "next-page") == \
        "https://haragcom.com/ar/ads/next-page"
    assert resolve_url(PAGE, "../login") == "https://haragcom.com/ar/login"
    assert resolve_url(PAGE, "?page=2") == PAGE + "?page=2"


def test_corrupt_nested_urls_repaired_clean_urls_untouched():
    corrupt = ("https://haragcom.com/ar/ads/static/chunks/static/chunks/"
               "static/chunks/0f3utwou550p1.js")
    assert repair_url(corrupt) == (BUNDLE, True)
    assert is_corrupt_url(corrupt)
    for clean in (BUNDLE,
                  "https://haragcom.com/static/chunks/x.js",
                  "https://haragcom.com/ar/ads/123",
                  "https://haragcom.com/en/en/about"):
        assert repair_url(clean) == (clean, False), clean


def test_nesting_never_generated_across_multiple_hops():
    # Every page references the chunk the broken way and links deeper;
    # following hops must never nest static/chunks again.
    pages = {
        "https://haragcom.com/ar/ads/": (
            '<script src="static/chunks/x.js"></script>'
            '<a href="deeper/">d</a>'),
        "https://haragcom.com/ar/ads/deeper/": (
            '<script src="static/chunks/x.js"></script>'
            '<a href="even-deeper/">d</a>'),
        "https://haragcom.com/ar/ads/deeper/even-deeper/": (
            '<script src="../static/chunks/x.js"></script>'),
    }

    def fetch(url):
        if url in pages:
            return 200, {}, "text/html", pages[url]
        return 200, {}, "application/javascript", "var x=1;"

    rows = builtin_crawl([PAGE], fetch, max_pages=25, max_depth=3,
                         host="haragcom.com")
    urls = [r["url"] for r in rows]
    assert BUNDLE.replace("0f3utwou550p1", "x") in urls
    assert not any("static/chunks/static" in u or "/ar/ads/static" in u
                   for u in urls), urls


def test_split_urls_repairs_and_counts_corrupt():
    split = split_urls([
        "https://haragcom.com/ar/ads/static/chunks/static/chunks/x.js",
        BUNDLE.replace("0f3utwou550p1", "x"),  # same bundle, clean
        "/_next/static/chunks/y.js",
        "https://haragcom.com/ar/ads/1",
    ], host="haragcom.com")
    assert split.corrupt_repaired == 1
    assert split.js == ["https://haragcom.com/_next/static/chunks/x.js",
                        "https://haragcom.com/_next/static/chunks/y.js"]
    assert split.duplicates == 1  # repaired == clean: counted once
    assert split.pages == ["https://haragcom.com/ar/ads/1"]


def test_robots_references_resolve_from_root():
    result = parse_robots(
        "User-agent: *\nDisallow: /admin/\n"
        "Sitemap: /sitemap.xml\n",
        base_url="https://haragcom.com/")
    assert "https://haragcom.com/admin/" in result.urls
    assert "https://haragcom.com/sitemap.xml" in result.urls


def _ctx(tmp_path, tools):
    state = RunState(
        authorization=Authorization(program="test", scope_text="example.com"),
        scope=TargetScope(apex="example.com"),
        profile=ScanProfile(), budgets=Budgets())
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    host = Host(host="example.com", state=AssetState.ALIVE,
                state_reason="HTTP 200",
                http=HttpFingerprint(url="https://example.com",
                                     status_code=200, title="Site",
                                     body_sha256="abc"))
    state.hosts[host.host] = host
    store.upsert_host(host)
    return StageContext(
        state=state, store=store, gate=ScopeGate(state.scope),
        limiter=HostRateLimiter(rps_per_host=1000, global_rps=10000),
        budget=Budget(state.budgets), tools=tools, env=Environment(),
        workdir=tmp_path, fetcher=None, tool_binaries={"katana": "katana"})


def test_katana_corrupt_rows_repaired_counted_not_inventoried(tmp_path):
    class FakeKatana:
        def run(self, argv, *, host=None, timeout_s=None, group=None,
                max_output_bytes=None):
            out = tmp_path / "katana.out"
            rows = [
                "https://example.com/ar/ads/static/chunks/static/chunks/x.js",
                "https://example.com/_next/static/chunks/x.js",
                "https://example.com/ar/ads/1",
            ]
            out.write_text("\n".join(json.dumps({
                "request": {"endpoint": u},
                "response": {"status_code": 404 if "ar/ads/static" in u else 200},
            }) for u in rows), encoding="utf-8")
            return ToolResult(argv=list(argv), exit_code=0,
                              stdout_path=str(out))

    ctx = _ctx(tmp_path, FakeKatana())
    artifact = CrawlStage().run(ctx)
    assert list(ctx.state.js_assets) == \
        ["https://example.com/_next/static/chunks/x.js"]
    assert not any("static/chunks/static" in u or "/ar/ads/static" in u
                   for u in list(ctx.state.pages) + list(ctx.state.files))
    assert any("1 corrupt nested URL(s) repaired" in n
               for n in artifact.notes)
    saved = (tmp_path / "crawl-urls-example.com.txt").read_text()
    assert "static/chunks/static" not in saved


def test_preexisting_corrupt_state_swept_before_js_fetch(tmp_path):
    fetched = []

    class Fetcher:
        def get(self, url, *, max_bytes=2_000_000):
            fetched.append(url)
            return 200, {}, "application/javascript", "var x=1;"

    ctx = _ctx(tmp_path, tools=None)
    corrupt = ("https://example.com/ar/ads/static/chunks/static/chunks/x.js")
    ctx.state.js_assets[corrupt] = js_record(corrupt, host="example.com")
    ctx.store.upsert_js_asset(ctx.state.js_assets[corrupt])
    ctx.fetcher = Fetcher()
    artifact = JsAnalysisStage().run(ctx)
    assert list(ctx.state.js_assets) == \
        ["https://example.com/_next/static/chunks/x.js"]
    assert corrupt not in fetched
    assert any("corrupt URL repair: 1 nested URL(s)" in n
               for n in artifact.notes)
