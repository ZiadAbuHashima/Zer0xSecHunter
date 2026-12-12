"""Coverage audit v1.9 lean katana: lean must not mean blind."""
from zer0x.apidetect import extract_js_routes, from_js
from zer0x.crawl import plan_run
from zer0x.discovery import parse_robots, parse_sitemap
from zer0x.state import ScanProfile
from zer0x.toolargs import katana_args


def test_js_only_routes_and_endpoints_still_discovered():
    bundle = """
      router.push("/admin/users"); const x = {href: "/wallet/history"};
      fetch("/api/wallet/balance"); axios.post(`/api/auth/otp/verify`);
      const logo = "/static/logo.png"; const chunk = "/_next/static/chunks/a.js";
    """
    routes = extract_js_routes(bundle)
    assert "/admin/users" in routes and "/wallet/history" in routes
    assert not any("static" in r or "_next" in r for r in routes)
    keys = {e.key for e in from_js(bundle, host="example.com", file="b.js")}
    assert any("wallet/balance" in k for k in keys)
    assert any("auth/otp/verify" in k for k in keys)


def test_large_bundle_tail_not_lost():
    # Endpoint/secret at the very end of a >2MB bundle (old cap).
    from zer0x.state import ScanProfile as SP
    assert SP().js_max_bytes >= 8_000_000
    bundle = "var a=1;" * 400_000 + 'fetch("/api/admin/auth/login")'
    assert len(bundle) > 2_000_000
    keys = {e.key for e in from_js(bundle, host="example.com", file="big.js")}
    assert any("admin/auth/login" in k for k in keys)


def test_robots_sitemap_ingested_without_kf():
    robots = parse_robots(
        "User-agent: *\nDisallow: /admin/private\nSitemap: https://example.com/sitemap.xml\n",
        base_url="https://example.com/")
    assert any("admin/private" in u for u in robots.urls)
    assert robots.sitemaps
    urls = parse_sitemap("<urlset><loc>https://example.com/ar/services</loc>"
                         "<loc>/en/wallet</loc></urlset>")
    assert len(urls) == 2


def test_normal_crawl_still_depth3_no_jsl_no_kf():
    args = katana_args(depth=3, rate=2, field_scope="fqdn",
                       known_files=False, concurrency=1)
    assert args[args.index("-d") + 1] == "3"
    assert "-jsl" not in args and "-kf" not in args
    assert "-jc" in args  # JS endpoint parsing stays
    assert "-mrs" not in args  # katana default is 4194304 (docs); excess flags removed v1.14


def test_no_crawl_time_limit():
    from zer0x.stages import CRAWL_TIMEOUT_S
    assert CRAWL_TIMEOUT_S is None  # -c 1 slower, never clock-truncated
