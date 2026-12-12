"""Senior-review changes (v1.4): the five weaknesses fixed, the five features added.

Each test names the change it pins, so a regression reads as the change
it broke:

  1. EXPLAIN is opt-in only (--explain), off by default.
  2. No AI in CVE lookup: local table / --feed / searchsploit only, and a
     CVE is recorded only when the table or the searchsploit output
     literally contains it.
  3. No version guessing: an unknown version stays unknown.
  4. Correlation is deterministic grouping only, no model.
  5. katana always runs JS-aware; one headless attempt per host, run-wide cap.
  6. Wayback / historical URLs enter the inventory as discovery=wayback.
  7. robots.txt + sitemap.xml are fetched before the crawl.
  8. Security headers are checked deterministically, zero AI.
  9. Risk-prioritised deep crawl: highest-risk hosts first.
 10. Authenticated crawling from config only, masked everywhere it is printed.
"""

from __future__ import annotations

import json
from datetime import date

import pytest

from tests.test_stages import FakeFetcher, FakeTools, alive, make_ctx
from tests.test_token_efficiency import _answering_host
from zer0x import cve as cve_mod
from zer0x.actions import DecisionKind
from zer0x.ai import plan
from zer0x.config import AuthSettings, ToolConfig
from zer0x.correlate import CorrelateStage, build_findings, deterministic_groups
from zer0x.crawl import plan_host, plan_run
from zer0x.discovery import (
    check_security_headers,
    mask_auth_headers,
    match_searchsploit_hits,
    parse_cdx,
    parse_robots,
    parse_searchsploit_output,
    parse_sitemap,
    parse_tool_url_list,
    wayback_cdx_url,
)
from zer0x.interfaces import ToolResult
from zer0x.risk import risk_order
from zer0x.stages import CrawlStage
from zer0x.state import (
    AssetState,
    Authorization,
    Budgets,
    ComponentVersion,
    Confidence,
    Finding,
    Host,
    HttpFingerprint,
    PortFinding,
    RunState,
    ScanProfile,
    TargetScope,
    VersionSource,
)
from zer0x.toolargs import katana_args, katana_headless_args

SEARCHSLOIT_JSON = json.dumps({
    "RESULTS_EXPLOIT": [
        {"Title": "jQuery 3.4.1 - Cross-Site Scripting (CVE-2020-11022)",
         "EDB-ID": "12345", "Path": "/usr/share/exploitdb/exploits/js/webapps/12345.txt",
         "Type": "webapps"},
        {"Title": "jQuery 3.4.1 - Prototype Pollution",
         "EDB-ID": "67890", "Path": "/usr/share/exploitdb/exploits/js/webapps/67890.txt",
         "Type": "webapps"},
        {"Title": "Apache 2.4.49 - Path Traversal (CVE-2021-41773)",
         "EDB-ID": "11111", "Path": "/usr/share/exploitdb/exploits/linux/remote/11111.txt",
         "Type": "remote"},
        {"Title": "WordPress 5.8 - Stored Cross-Site Scripting (CVE-2021-29447)",
         "EDB-ID": "22222", "Path": "/usr/share/exploitdb/exploits/php/webapps/22222.txt",
         "Type": "webapps"},
    ]
})


def _state(*, profile=None, **kwargs):
    return RunState(
        authorization=Authorization(
            program="test", scope_text="*.example.com", issued_on=date(2026, 12, 1)
        ),
        scope=TargetScope(apex="example.com"),
        profile=profile or ScanProfile(),
        **kwargs,
    )


def _finding_without_explanation():
    return Finding(host="a.example.com", category="secret_api_key")


# -- 1. EXPLAIN: opt-in only -------------------------------------------------- #


def test_explain_is_off_by_default_and_plans_nothing():
    state = _state()
    state.findings = [_finding_without_explanation()]
    requests = plan(state)
    assert all(r.kind is not DecisionKind.EXPLAIN for r in requests)
    assert not any(
        r.kind is DecisionKind.EXPLAIN for r in plan(state, kinds=[DecisionKind.EXPLAIN])
    )


def test_explain_is_planned_only_when_opted_in():
    state = _state(profile=ScanProfile(explain_enabled=True))
    state.findings = [_finding_without_explanation()]
    requests = plan(state, kinds=[DecisionKind.EXPLAIN])
    assert len(requests) == 1
    assert requests[0].kind is DecisionKind.EXPLAIN


def test_the_estimate_counts_explain_only_when_opted_in():
    from zer0x.estimate import estimate_calls

    off = estimate_calls(10, js_assets=10)
    on = estimate_calls(10, js_assets=10, explain=True)
    off_row = next(r for r in off["rows"] if r["kind"] == "explain")
    on_row = next(r for r in on["rows"] if r["kind"] == "explain")
    assert off_row["high"] == 0 and "opt-in" in off_row["note"]
    assert on_row["high"] == 1


# -- 2. CVE lookup: deterministic only, never invented ------------------------ #


def test_plan_never_asks_the_model_for_an_advisory_or_a_version():
    state = _state()
    host = Host(host="a.example.com", state=AssetState.ALIVE, state_reason="200 ok")
    host.versions = [ComponentVersion(name="jquery", version="3.4.1",
                                      source=VersionSource.FILENAME, evidence_ref="app.js")]
    state.hosts[host.host] = host
    kinds = {r.kind for r in plan(state)}
    assert DecisionKind.ADVISORY_LEAD not in kinds
    assert DecisionKind.VERSION_INFERENCE not in kinds
    assert DecisionKind.CORRELATE not in kinds


def test_searchsploit_output_is_parsed_and_a_cve_comes_only_from_the_title():
    hits = parse_searchsploit_output(SEARCHSLOIT_JSON)
    assert len(hits) == 4
    assert hits[0].cve_id == "CVE-2020-11022"
    assert hits[0].edb_id == "12345"
    assert hits[1].cve_id == ""  # no CVE in the title: none is invented for it
    assert hits[2].cve_id == "CVE-2021-41773"
    assert hits[3].cve_id == "CVE-2021-29447"


def test_searchsploit_hits_match_only_the_right_component_and_version():
    hits = parse_searchsploit_output(SEARCHSLOIT_JSON)
    matched = match_searchsploit_hits(hits, component="jquery", version="3.4.1")
    assert len(matched) == 2
    assert all("jquery" in h.title.lower() for h in matched)
    assert match_searchsploit_hits(hits, component="jquery", version="3.7.0") == []
    assert match_searchsploit_hits(hits, component="apache", version="2.4.49") == [
        h for h in hits if "Apache" in h.title
    ]


def test_searchsploit_match_becomes_a_cve_only_when_the_title_has_one(tmp_path):
    state = _state()
    host = Host(host="a.example.com", state=AssetState.ALIVE, state_reason="200 ok")
    version = ComponentVersion(name="jquery", version="3.4.1",
                               source=VersionSource.FILENAME, evidence_ref="app.js")
    host.versions = [version]
    state.hosts[host.host] = host
    hits = parse_searchsploit_output(SEARCHSLOIT_JSON)
    added = cve_mod.apply_searchsploit_hits(
        state, host=host, component="jquery", version=version, hits=hits
    )
    assert added == 1
    assert [m.cve_id for m in host.cves] == ["CVE-2020-11022"]
    assert host.cves[0].origin == "searchsploit"
    # The hit without a CVE in its title is kept as an EDB lead, not a CVE.
    assert len(host.advisory_leads) == 1
    assert host.advisory_leads[0].proposed_id == "EDB-67890"
    assert "CVE-" not in host.advisory_leads[0].proposed_id


def test_feed_file_replaces_the_bundled_table(tmp_path):
    feed = {
        "vulns": [{
            "id": "GHSA-test-0001",
            "aliases": ["CVE-2024-12345"],
            "summary": "Test advisory from a feed",
            "affected": [{
                "package": {"name": "jquery"},
                "ranges": [{"type": "SEMVER", "events": [
                    {"introduced": "0"}, {"fixed": "3.5.0"},
                ]}],
            }],
        }]
    }
    path = tmp_path / "feed.json"
    path.write_text(json.dumps(feed), encoding="utf-8")
    advisories, label = cve_mod.load_table(feed=str(path))
    assert len(advisories) == 1
    assert "imported feed" in label
    matches = cve_mod.lookup_advisories("jquery", "3.4.1", advisories, host="a.example.com")
    assert [m.cve_id for m in matches] == ["CVE-2024-12345"]
    assert cve_mod.lookup_advisories("jquery", "3.7.0", advisories) == []


def test_correlate_without_searchsploit_says_the_table_was_the_only_source(tmp_path, monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: None)
    ctx = make_ctx(tmp_path, hosts=[alive()], fetcher=FakeFetcher({}))
    artifact = CorrelateStage().run(ctx)
    assert any("searchsploit not installed" in note for note in artifact.notes)


def test_correlate_with_searchsploit_uses_its_output(tmp_path, monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/searchsploit")

    class SearchsploitTools:
        def __init__(self):
            self.calls = []

        def run(self, argv, *, host=None, timeout_s=120.0, group=None):
            self.calls.append(list(argv))
            path = tmp_path / "searchsploit.json"
            path.write_text(SEARCHSLOIT_JSON, encoding="utf-8")
            return ToolResult(argv=list(argv), exit_code=0, stdout_path=str(path), parsed_ok=True)

    # WordPress 5.8 is not matched by the bundled table, so the
    # searchsploit pass is the only way its CVE is recorded — and only
    # because the exploit title literally contains CVE-2021-29447.
    host = _answering_host("app.example.com")
    host.versions = [ComponentVersion(name="wordpress", version="5.8",
                                      source=VersionSource.BANNER, evidence_ref="meta generator")]
    tools = SearchsploitTools()
    ctx = make_ctx(tmp_path, hosts=[host], fetcher=FakeFetcher({}), tools=tools)
    CorrelateStage().run(ctx)
    assert ["searchsploit", "--json", "wordpress"] in tools.calls
    assert any(m.cve_id == "CVE-2021-29447" and m.origin == "searchsploit"
               for m in ctx.state.hosts["app.example.com"].cves)


# -- 3. No version guessing --------------------------------------------------- #


def test_an_unknown_version_is_recorded_unknown_and_never_guessed(tmp_path):
    from zer0x.state import VersionCandidate

    state = _state()
    host = _answering_host("app.example.com")
    state.hosts[host.host] = host
    state.version_candidates = [
        VersionCandidate(host="app.example.com", file="app.js", component="axios",
                         window='"/lib/axios.js"')
    ]
    ctx = make_ctx(tmp_path, hosts=[host], fetcher=FakeFetcher({}))
    ctx.state = state
    artifact = CorrelateStage().run(ctx)
    assert host.versions == []
    assert state.version_candidates, "the unknown version is still recorded"
    assert not any(v.source is VersionSource.AI_INFERRED for v in host.versions)
    assert any("unknown" in note for note in artifact.notes)


def test_versions_come_only_from_deterministic_extraction():
    from zer0x.jsintel import extract_versions

    versions = extract_versions(
        '/*! jQuery v3.4.1 */\nvar manifest = {"react":"18.2.0"};',
        url="https://a.example.com/static/jquery-3.4.1.min.js",
    )
    assert {(v.name, v.version) for v in versions} == {
        ("jquery", "3.4.1"), ("react", "18.2.0"),
    }
    assert all(v.source is not VersionSource.AI_INFERRED for v in versions)


# -- 4. Correlation: deterministic grouping only ------------------------------ #


def test_deterministic_grouping_needs_a_shared_ip_banner_and_tech():
    state = _state()
    for name in ("a.example.com", "b.example.com"):
        host = Host(host=name, state=AssetState.ALIVE, state_reason="200 ok",
                    ips=["93.184.216.34"],
                    http=HttpFingerprint(url=f"https://{name}/", status_code=200,
                                         server="nginx/1.18", tech=["nginx"]))
        state.hosts[name] = host
    groups = deterministic_groups(state)
    assert len(groups) == 1
    assert sorted(next(iter(groups.values()))) == ["a.example.com", "b.example.com"]


def test_a_single_host_gets_no_group():
    state = _state()
    host = Host(host="a.example.com", state=AssetState.ALIVE, state_reason="200 ok",
                ips=["93.184.216.34"],
                http=HttpFingerprint(url="https://a.example.com/", status_code=200,
                                     server="nginx/1.18", tech=["nginx"]))
    state.hosts[host.host] = host
    assert deterministic_groups(state) == {}


def test_correlate_groups_without_any_model_call(tmp_path):
    ctx = make_ctx(tmp_path, hosts=[], fetcher=FakeFetcher({}))
    for name in ("a.example.com", "b.example.com"):
        host = Host(host=name, state=AssetState.ALIVE, state_reason="200 ok",
                    ips=["93.184.216.34"],
                    http=HttpFingerprint(url=f"https://{name}/", status_code=200,
                                         server="nginx/1.18", tech=["nginx"]))
        ctx.state.hosts[name] = host
    artifact = CorrelateStage().run(ctx)
    assert ctx.state.hosts["a.example.com"].infra_group
    assert ctx.state.hosts["a.example.com"].infra_group == ctx.state.hosts["b.example.com"].infra_group
    assert any("deterministic group" in note for note in artifact.notes)


# -- 5. Headless: always JS-aware, one attempt, run-wide cap ------------------ #


def test_katana_is_js_aware_without_jsluice():
    # -jc stays; -jsl (jsluice, documented memory-intensive) is OFF:
    # it OOM-killed katana on a large Next.js site. Our JS stage reads
    # every bundle itself, so coverage does not depend on jsluice.
    assert "-jsl" not in katana_args()
    assert "-jc" in katana_args()
    assert "-jsl" not in katana_args(js_crawl=False)
    assert "-jc" in katana_args(js_crawl=False)
    assert "-jsl" not in katana_headless_args()
    assert "-jc" in katana_headless_args()


def test_headless_is_one_attempt_per_host_and_five_per_run():
    from zer0x.state import ChallengeProvider, ChallengeRecord

    def challenged(name):
        host = Host(host=name, state=AssetState.CHALLENGED, state_reason="cf challenge")
        host.challenge = ChallengeRecord(provider=ChallengeProvider.CLOUDFLARE,
                                         marker="cf-ray", page_type="interstitial")
        return host

    hosts = [challenged(f"h{i}.example.com") for i in range(6)]
    plans = plan_run(hosts, ScanProfile(), Budgets())
    # Headless is never preventive: plans are normal katana with a
    # fallback flag; the stage spends the run-wide cap only on hosts
    # whose normal crawl actually blocks.
    assert all(p.mode == "http" and "-hl" not in p.args for p in plans)
    assert all(p.headless_fallback for p in plans)
    # A host that already had its browser attempt gets no fallback.
    again = plan_host(hosts[0], ScanProfile(), Budgets(), headless_attempts=1)
    assert again.mode == "http" and again.headless_fallback is False


# -- 6+7. Wayback, robots, sitemap -------------------------------------------- #


def test_cdx_output_parses_to_urls_only():
    text = json.dumps([
        ["20200101000000", "https://app.example.com/api/v1/old"],
        ["20210101000000", "https://app.example.com/api/v1/old"],
        ["20220101000000", "https://app.example.com/"],
    ])
    assert parse_cdx(text) == [
        "https://app.example.com/",
        "https://app.example.com/api/v1/old",
    ]
    assert parse_cdx("") == []


def test_waybackurls_output_parses_line_by_line():
    assert parse_tool_url_list(
        "https://app.example.com/api/v1/old\nhttps://app.example.com/\nnot a url\n"
    ) == ["https://app.example.com/", "https://app.example.com/api/v1/old"]


def test_robots_parses_disallow_and_sitemap():
    parsed = parse_robots(
        "User-agent: *\nDisallow: /admin\nDisallow: /private/\nSitemap: /sitemap.xml\n"
        "User-agent: otherbot\nDisallow: /other\n",
        base_url="https://app.example.com/",
    )
    assert parsed.disallowed == ["/admin", "/private/"]
    assert parsed.sitemaps == ["/sitemap.xml"]
    assert "https://app.example.com/admin" in parsed.urls


def test_sitemap_parses_loc_entries():
    assert parse_sitemap(
        "<urlset><url><loc>https://app.example.com/api/v1/users</loc></url>"
        "<url><loc>https://app.example.com/docs</loc></url></urlset>"
    ) == ["https://app.example.com/api/v1/users", "https://app.example.com/docs"]


def test_crawl_stage_collects_robots_sitemap_and_wayback(tmp_path):
    host = _answering_host("app.example.com")
    seed = "https://app.example.com/"
    pages = {
        seed: ("<html></html>", "text/html", 200, {}),
        "https://app.example.com/robots.txt": (
            "User-agent: *\nDisallow: /admin\nSitemap: /sitemap.xml\n",
            "text/plain", 200, {}),
        "https://app.example.com/sitemap.xml": (
            "<urlset><url><loc>/api/v1/users</loc></url>"
            "<url><loc>/docs</loc></url></urlset>",
            "application/xml", 200, {}),
        wayback_cdx_url("app.example.com", limit=100): (
            json.dumps([["20200101000000", "https://app.example.com/api/v1/old"],
                        ["20210101000000", "https://app.example.com/"]]),
            "application/json", 200, {}),
    }
    ctx = make_ctx(tmp_path, hosts=[host], fetcher=FakeFetcher(pages),
                   tools=FakeTools(["https://app.example.com/"], tmp_path))
    artifact = CrawlStage().run(ctx)
    state = ctx.state
    assert "https://app.example.com/admin" in state.pages
    assert state.pages["https://app.example.com/admin"].source == "robots"
    assert "https://app.example.com/api/v1/users" in state.pages
    assert state.pages["https://app.example.com/api/v1/users"].source == "sitemap"
    assert "https://app.example.com/api/v1/old" in state.pages
    assert state.pages["https://app.example.com/api/v1/old"].source == "wayback"
    assert any("wayback" in note for note in artifact.notes)
    # The wayback API path feeds API detection, like a crawled URL.
    from zer0x.apidetect import api_bases_from_urls

    assert "https://app.example.com/api/v1" in api_bases_from_urls(state.pages)


# -- 8. Security headers ------------------------------------------------------- #


def test_missing_headers_and_cookie_flags_are_reported():
    issue = check_security_headers(
        {"Server": "nginx", "Set-Cookie": "session=abc; Path=/"},
        host="a.example.com", url="https://a.example.com/",
    )
    assert "strict-transport-security" in issue.missing_headers
    assert "content-security-policy" in issue.missing_headers
    assert len(issue.missing_headers) == 6
    assert issue.insecure_cookies == ["session: missing secure,httponly,samesite"]
    assert "abc" not in str(issue.insecure_cookies)  # the value is never copied


def test_a_fully_hardened_response_is_clean():
    issue = check_security_headers(
        {
            "strict-transport-security": "max-age=31536000",
            "content-security-policy": "default-src 'self'",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "referrer-policy": "no-referrer",
            "permissions-policy": "geolocation=()",
            "Set-Cookie": "session=abc; Secure; HttpOnly; SameSite=Lax",
        },
        host="a.example.com", url="https://a.example.com/",
    )
    assert issue.clean


def test_header_findings_land_in_the_report(tmp_path):
    from zer0x.state import SecurityHeaderCheck

    state = _state()
    state.header_checks = [SecurityHeaderCheck(
        host="a.example.com", url="https://a.example.com/",
        missing_headers=["content-security-policy", "x-frame-options"],
        insecure_cookies=["session: missing secure,httponly"],
    )]
    findings = build_findings(state)
    categories = {f.category for f in findings}
    assert "missing_security_header" in categories
    assert "insecure_cookie" in categories
    header_finding = next(f for f in findings if f.category == "missing_security_header")
    assert any("content-security-policy" in e for e in header_finding.evidence)
    assert header_finding.confidence is Confidence.INFERRED


def test_crawl_stage_checks_headers_on_the_seed_response(tmp_path):
    host = _answering_host("app.example.com")
    pages = {
        "https://app.example.com/": ("<html></html>", "text/html", 200, {}),
        "https://app.example.com/robots.txt": ("", "text/plain", 404, {}),
        "https://app.example.com/sitemap.xml": ("", "application/xml", 404, {}),
    }
    ctx = make_ctx(tmp_path, hosts=[host], fetcher=FakeFetcher(pages),
                   tools=FakeTools([], tmp_path))
    artifact = CrawlStage().run(ctx)
    assert len(ctx.state.header_checks) == 1
    assert ctx.state.header_checks[0].missing_headers
    assert any("security headers" in note for note in artifact.notes)


# -- 9. Risk-prioritised crawl ------------------------------------------------- #


def test_risk_order_puts_the_most_exposed_host_first():
    state = _state()
    quiet = _answering_host("quiet.example.com")
    loud = _answering_host("loud.example.com")
    loud.ports = [PortFinding(port=8080, service="http-proxy")]
    loud.cves = [cve_mod.match_versions(
        [ComponentVersion(name="jquery", version="3.4.1", source=VersionSource.FILENAME,
                          evidence_ref="app.js")],
        cve_mod.load()[0], host="loud.example.com",
    )[0]]
    state.hosts[quiet.host] = quiet
    state.hosts[loud.host] = loud
    order = risk_order(state)
    assert order[0] == "loud.example.com"
    assert order[1] == "quiet.example.com"


def test_crawl_plans_follow_the_risk_order():
    hosts = [_answering_host("b.example.com"), _answering_host("a.example.com")]
    plans = plan_run(hosts, ScanProfile(), Budgets(),
                     order=["a.example.com", "b.example.com"])
    assert [p.host for p in plans] == ["a.example.com", "b.example.com"]
    alphabetical = plan_run(hosts, ScanProfile(), Budgets())
    assert [p.host for p in alphabetical] == ["a.example.com", "b.example.com"]


# -- 10. Authenticated crawling ------------------------------------------------ #


def test_auth_headers_are_masked_never_printed_in_full():
    auth = AuthSettings(authorization="Bearer secret-token-1234", cookie="session=abcdef123456")
    headers = auth.headers()
    assert headers == {"Authorization": "Bearer secret-token-1234",
                       "Cookie": "session=abcdef123456"}
    masked = auth.masked()
    assert masked["Authorization"] == "Bearer ****…1234"
    assert masked["Cookie"] == "****…3456"
    assert "secret-token-1234" not in str(masked)
    assert "abcdef123456" not in str(masked)
    assert mask_auth_headers({}) == {}
    assert AuthSettings().is_set is False
    assert auth.is_set is True


def test_katana_receives_the_auth_header_and_the_built_in_crawler_sends_it(tmp_path, monkeypatch):
    import urllib.request

    captured: dict = {}

    class FakeResponse:
        def __init__(self):
            self.status = 200
            self.headers = {}

        def read(self, n=-1):
            return b"ok"

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_urlopen(request, timeout=None):
        captured["headers"] = dict(request.header_items())
        return FakeResponse()

    from zer0x.http import UrllibTransport

    transport = UrllibTransport([], extra_headers={"Authorization": "Bearer secret-token-1234"})
    # Own no-redirect opener is the capture point (audit point 2).
    monkeypatch.setattr(transport._opener, "open", fake_urlopen)
    response = transport.get("https://app.example.com/")
    assert response.status == 200
    assert captured["headers"]["Authorization"] == "Bearer secret-token-1234"

    args = katana_args(extra_headers={"Authorization": "Bearer secret-token-1234"})
    assert "-H" in args
    assert args[args.index("-H") + 1] == "Authorization: Bearer secret-token-1234"


def test_auth_is_never_stored_in_run_db_and_never_in_the_report(tmp_path):
    from zer0x.report import build_payload

    tool_config = ToolConfig(auth=AuthSettings(authorization="Bearer secret-token-1234"))
    ctx = make_ctx(tmp_path, hosts=[_answering_host("app.example.com")],
                   fetcher=FakeFetcher({}), tools=FakeTools(["https://app.example.com/"], tmp_path))
    ctx.tool_config = tool_config
    CrawlStage().run(ctx)
    state = ctx.state
    assert "secret-token-1234" not in state.model_dump_json()
    payload = build_payload(state)
    assert "secret-token-1234" not in json.dumps(payload)
    katana_calls = [c for c in ctx.tools.calls if c and c[0] == "katana"]
    assert katana_calls and "-H" in katana_calls[0]
    assert any("Bearer secret-token-1234" in arg for arg in katana_calls[0])
