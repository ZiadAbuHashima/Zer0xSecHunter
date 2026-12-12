"""Workflow tests: scope-only, katana -> API -> Kiterunner, inventory
separation, parameter extraction, JS analysis of every bundle, and the
no-drop rule (a demoted finding is kept, never deleted)."""

from __future__ import annotations

import json
import pathlib
from datetime import date

import pytest

from zer0x.apidetect import (
    api_bases_from_urls,
    extract_form_params,
    from_html,
    from_openapi,
    parse_kiterunner_output,
)
from zer0x.actions import DecisionKind
from zer0x.ai import apply_answer
from zer0x.config import KiterunnerSettings, ToolConfig, Wordlists
from zer0x.correlate import build_findings
from zer0x.crawl import plan_host, plan_run, split_urls
from zer0x.interfaces import (
    Budget,
    Environment,
    HostRateLimiter,
    ScopeGate,
    StageContext,
    ToolResult,
)
from zer0x.inventory import (
    classify_file,
    collect_parameters,
    inventory_summary,
    separate_urls,
    split_parameters,
)
from zer0x.jsintel import extract_backend_info, extract_versions, find_weaknesses
from zer0x.secrets import scan_bundle
from zer0x.stages import ApiDiscoveryStage, CrawlStage, JsAnalysisStage
from zer0x.stages_recon import EnumerateStage
from zer0x.state import (
    AssetState,
    Authorization,
    Budgets,
    Confidence,
    CrawlPage,
    DiscoveryMethod,
    Endpoint,
    Host,
    JsAsset,
    JsCandidate,
    RunState,
    ScanProfile,
    Secret,
    SecretKind,
    StateStore,
    TargetScope,
)


def _auth():
    return Authorization(program="test", scope_text="test", issued_on=date(2026, 12, 1))


def _state(**kw):
    kw.setdefault("scope", TargetScope(apex="example.com"))
    return RunState(authorization=_auth(), **kw)


def _alive(name="app.example.com"):
    return Host(host=name, state=AssetState.ALIVE, state_reason="answered 200")


class FakeFetcher:
    def __init__(self, pages=None):
        self.pages = pages or {}
        self.requests: list[str] = []

    def get(self, url, *, max_bytes=2_000_000):
        self.requests.append(url)
        body, ctype, status, headers = self.pages.get(url, ("", "text/html", 404, {}))
        return status, headers, ctype, body[:max_bytes]


class FakeTools:
    """katana writes JSONL; `kr` writes the configured kiterunner output."""

    def __init__(self, tmp_path, *, katana_urls=(), kr_text=""):
        self.tmp_path = tmp_path
        self.katana_urls = list(katana_urls)
        self.kr_text = kr_text
        self.calls: list[list[str]] = []

    def run(self, argv, *, host=None, timeout_s=120.0, group=None):
        argv = list(argv)
        self.calls.append(argv)
        path = self.tmp_path / f"tool-{len(self.calls)}.out"
        if argv and argv[0] in ("kr", "subzy"):
            path.write_text(self.kr_text, encoding="utf-8")
        else:
            with path.open("w", encoding="utf-8") as handle:
                for url in self.katana_urls:
                    handle.write(json.dumps({
                        "request": {"method": "GET", "endpoint": url},
                        "response": {"status_code": 200, "headers": {"content_type": "text/html"}},
                    }) + "\n")
        return ToolResult(argv=argv, exit_code=0, stdout_path=str(path), parsed_ok=True)


def _ctx(tmp_path, *, hosts=(), fetcher=None, tools=None, profile=None,
         budgets=None, scope=None, tool_config=None):
    state = _state(scope=scope or TargetScope(apex="example.com"),
                   profile=profile or ScanProfile(), budgets=budgets or Budgets())
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    for host in hosts:
        state.hosts[host.host] = host
        store.upsert_host(host)
    return StageContext(
        state=state, store=store, gate=ScopeGate(state.scope),
        limiter=HostRateLimiter(rps_per_host=50, global_rps=100),
        budget=Budget(state.budgets),
        tools=tools or FakeTools(tmp_path),
        env=Environment(), workdir=tmp_path, fetcher=fetcher,
        tool_config=tool_config,
    )


# --------------------------------------------------------------------------- #
# 1. Scope-only
# --------------------------------------------------------------------------- #


def test_scope_only_gate_allows_only_the_apex():
    scope = TargetScope(apex="example.com", allowed_domains=["example.com", "sub.example.com"],
                        scope_only=True)
    assert scope.allowed_domains == ["example.com"]
    gate = ScopeGate(scope)
    assert gate.check("example.com").allowed
    assert gate.check("https://example.com/page").allowed
    assert not gate.check("sub.example.com").allowed
    assert not gate.check("other.example.com").allowed


def test_scope_only_katana_uses_fqdn():
    plan = plan_host(_alive(), ScanProfile(), Budgets(), scope_only=True)
    assert "-fs" in plan.args
    assert plan.args[plan.args.index("-fs") + 1] == "fqdn"
    plan = plan_host(_alive(), ScanProfile(), Budgets(), scope_only=False)
    # v1.14: -s crawl uses katana's own default -fs rdn (fqdn dropped
    # redirect/sibling URLs a working site serves; ingest scope-checks
    # every URL). Scope-only -d stays fqdn above.
    assert plan.args[plan.args.index("-fs") + 1] == "rdn"


def test_scope_only_enumeration_skips_subfinder_and_crtsh(tmp_path):
    class NoTools:
        def run(self, argv, *, host=None, timeout_s=120.0, group=None):
            raise AssertionError("enumeration must not run a tool in scope-only mode")

    ctx = _ctx(tmp_path, hosts=[], fetcher=FakeFetcher({}), tools=NoTools(),
               scope=TargetScope(apex="example.com", scope_only=True))
    artifact = EnumerateStage().run(ctx)
    assert list(ctx.state.hosts) == ["example.com"]
    assert any("scope-only" in note for note in artifact.notes)


def test_there_is_no_api_input_mode():
    # Correction: the API is NEVER given as input. There is no --api-target
    # flag, no api_target on the scope, and no mode besides (a) one domain
    # and (b) a domain plus its subdomains. The API must be discovered.
    assert "api_target" not in TargetScope.model_fields
    assert "api_target" not in RunState.model_fields
    import subprocess
    import sys

    result = subprocess.run(
        [sys.executable, "-m", "zer0x", "run", "-d", "example.com",
         "--api-target", "https://api.example.com/api/v1"],
        capture_output=True, text=True, cwd=str(pathlib.Path(__file__).resolve().parents[1]),
    )
    assert result.returncode == 2  # argparse: unknown argument
    assert "api-target" in result.stderr


# --------------------------------------------------------------------------- #
# 2. katana -> API path -> Kiterunner
# --------------------------------------------------------------------------- #


def test_api_bases_collapse_many_urls_to_one_scan_target():
    bases = api_bases_from_urls([
        "https://app.example.com/api/v1/users",
        "https://app.example.com/api/v1/orders/123",
        "https://app.example.com/api/v2/things",
        "https://app.example.com/about",
    ])
    assert bases == ["https://app.example.com/api/v1", "https://app.example.com/api/v2"]


def test_kiterunner_parser_accepts_json_lines_pretty_lines_and_arrays():
    text = (
        '{"method": "GET", "url": "https://a.example.com/api/v1/admin", "status": 200}\n'
        "GET 200 [1876, 402, 58] https://a.example.com/api/v1/users/123\n"
        "this line is noise and must be ignored\n"
        '[{"path": "/api/v1/health", "method": "GET", "status_code": 200}]\n'
    )
    found = parse_kiterunner_output(text, host="a.example.com")
    keys = {e.key for e in found}
    assert "GET https://a.example.com:443/api/v1/admin" in keys
    assert "GET https://a.example.com:443/api/v1/users/{int}" in keys
    assert "GET https://a.example.com:443/api/v1/health" in keys
    assert all(e.discovery is DiscoveryMethod.KITERUNNER for e in found)


def test_kiterunner_runs_for_each_api_base_the_crawl_found(tmp_path):
    wordlist = tmp_path / "routes.txt"
    wordlist.write_text("admin\nusers\nhealth\n", encoding="utf-8")
    tool_config = ToolConfig(
        wordlists=Wordlists(kiterunner=str(wordlist)),
        kiterunner=KiterunnerSettings(enabled=True, max_requests=1000, rate=50, methods=["GET"]),
    )
    kr_text = (
        '{"method": "GET", "url": "https://app.example.com/api/v1/admin", "status": 200}\n'
        "GET 200 [10, 20, 30] https://app.example.com/api/v1/secret\n"
    )
    ctx = _ctx(
        tmp_path, hosts=[_alive()], fetcher=FakeFetcher({}),
        tools=FakeTools(tmp_path, kr_text=kr_text),
        budgets=Budgets(max_kiterunner_requests=1000),
        tool_config=tool_config,
    )
    ctx.state.pages["https://app.example.com/api/v1/users"] = CrawlPage(
        url="https://app.example.com/api/v1/users", host="app.example.com",
        status_code=200, content_type="application/json")
    artifact = ApiDiscoveryStage().run(ctx)
    kr_calls = [c for c in ctx.tools.calls if c and c[0] == "kr"]
    assert len(kr_calls) == 1, ctx.tools.calls
    assert kr_calls[0][2] == "https://app.example.com/api/v1"  # the base, not one endpoint
    assert "-w" in kr_calls[0] and str(wordlist) in kr_calls[0]
    assert "GET https://app.example.com:443/api/v1/admin" in ctx.state.endpoints
    assert "GET https://app.example.com:443/api/v1/secret" in ctx.state.endpoints
    assert ctx.budget.kiterunner_used == 3  # 3 wordlist lines x 1 method
    assert any("kiterunner found 2" in note for note in artifact.notes)


def test_kiterunner_refuses_a_scan_over_the_request_cap(tmp_path):
    wordlist = tmp_path / "routes.txt"
    wordlist.write_text("\n".join(f"p{i}" for i in range(50)) + "\n", encoding="utf-8")
    tool_config = ToolConfig(
        wordlists=Wordlists(kiterunner=str(wordlist)),
        kiterunner=KiterunnerSettings(enabled=True, max_requests=10, rate=50, methods=["GET"]),
    )
    ctx = _ctx(
        tmp_path, hosts=[_alive()], fetcher=FakeFetcher({}),
        tools=FakeTools(tmp_path, kr_text='{"url": "https://app.example.com/api/v1/x"}'),
        budgets=Budgets(max_kiterunner_requests=10),
        tool_config=tool_config,
    )
    ctx.state.pages["https://app.example.com/api/v1/users"] = CrawlPage(
        url="https://app.example.com/api/v1/users", host="app.example.com",
        status_code=200, content_type="application/json")
    artifact = ApiDiscoveryStage().run(ctx)
    assert not [c for c in ctx.tools.calls if c and c[0] == "kr"]
    assert "GET https://app.example.com:443/api/v1/x" not in ctx.state.endpoints
    assert any("exceed" in note for note in artifact.notes)


def test_kiterunner_is_off_without_budget_or_wordlist(tmp_path):
    ctx = _ctx(tmp_path, hosts=[_alive()], fetcher=FakeFetcher({}),
               tools=FakeTools(tmp_path, kr_text='{"url": "https://app.example.com/api/v1/x"}'))
    ctx.state.pages["https://app.example.com/api/v1/users"] = CrawlPage(
        url="https://app.example.com/api/v1/users", host="app.example.com",
        status_code=200, content_type="application/json")
    ApiDiscoveryStage().run(ctx)
    assert not [c for c in ctx.tools.calls if c and c[0] == "kr"]


def test_scope_only_api_stage_skips_the_external_spec(tmp_path):
    spec = {"openapi": "3.0.0", "paths": {"/v1/things": {"get": {"responses": {"200": {}}}}}}
    fetcher = FakeFetcher({
        "https://api.other.test/openapi.json": (json.dumps(spec), "application/json", 200, {}),
    })
    ctx = _ctx(tmp_path, hosts=[_alive()], fetcher=fetcher,
               scope=TargetScope(apex="example.com", scope_only=True))
    from zer0x.apidetect import from_js
    for endpoint in from_js('fetch("https://api.other.test/v1/things");',
                            host="app.example.com", file="a.js"):
        ctx.state.endpoints[endpoint.key] = endpoint
    ApiDiscoveryStage().run(ctx)
    assert "https://api.other.test/openapi.json" not in fetcher.requests
    assert ctx.state.api_surfaces.get("api.other.test", None) is None or \
        ctx.state.api_surfaces["api.other.test"].spec_url == ""


# --------------------------------------------------------------------------- #
# 3. File / endpoint / parameter separation
# --------------------------------------------------------------------------- #


def test_split_urls_gains_a_files_bucket():
    split = split_urls([
        "https://app.example.com/",
        "https://app.example.com/data.json",
        "https://app.example.com/app.js",
        "https://app.example.com/api/v1/users",
        "https://app.example.com/report.pdf",
    ], host="app.example.com")
    assert split.files == [
        "https://app.example.com/data.json",
        "https://app.example.com/app.js",
        "https://app.example.com/report.pdf",
    ]
    assert split.api == ["https://app.example.com/api/v1/users"]
    assert split.pages == ["https://app.example.com/"]


def test_crawl_stage_records_files_in_state(tmp_path):
    urls = [
        "https://app.example.com/",
        "https://app.example.com/data.json",
        "https://app.example.com/app.js",
    ]
    ctx = _ctx(tmp_path, hosts=[_alive()], tools=FakeTools(tmp_path, katana_urls=urls))
    CrawlStage().run(ctx)
    assert "https://app.example.com/data.json" in ctx.state.files
    assert ctx.state.files["https://app.example.com/data.json"].kind == "json"
    assert classify_file("https://a.example.com/x.pdf") == "pdf"
    assert classify_file("https://a.example.com/page") == ""


def test_separate_urls_splits_files_endpoints_and_pages():
    out = separate_urls([
        "https://a.example.com/a.json", "https://a.example.com/api/v1/u",
        "https://a.example.com/page", "https://a.example.com/b.js",
    ])
    assert out["files"] == ["https://a.example.com/a.json", "https://a.example.com/b.js"]
    assert out["endpoints"] == ["https://a.example.com/api/v1/u"]
    assert out["pages"] == ["https://a.example.com/page"]
    assert out["js"] == ["https://a.example.com/b.js"]


# --------------------------------------------------------------------------- #
# 4. Parameter extraction, site vs API
# --------------------------------------------------------------------------- #


def test_from_html_extracts_form_input_names():
    html = (
        '<form action="/login" method="post">'
        '<input name="username"><input name="password" type="password">'
        '<select name="role"><option>user</option></select>'
        '<textarea name="bio"></textarea></form>'
    )
    # A normal page form (/login) is a site page, NOT an API endpoint;
    # its inputs still enter the site parameter inventory.
    assert from_html(html, host="a.example.com",
                     page_url="https://a.example.com/login") == []
    api_html = html.replace('action="/login"', 'action="/api/auth/login"')
    endpoints = from_html(api_html, host="a.example.com",
                          page_url="https://a.example.com/login")
    assert len(endpoints) == 1
    assert set(endpoints[0].params) == {"username", "password", "role", "bio"}
    forms = extract_form_params(html)
    assert forms[0]["params"] == ["username", "password", "role", "bio"]


def test_collect_parameters_splits_site_from_api():
    spec = {"openapi": "3.0.0", "paths": {
        "/api/v1/users": {"get": {"parameters": [
            {"name": "page"}, {"name": "limit"}],
            "responses": {"200": {}}}}}}
    html = '<form action="/search" method="get"><input name="q"></form>'
    params = collect_parameters(
        endpoints=from_openapi(spec, host="a.example.com", spec_url="https://a.example.com/openapi.json"),
        html_docs=[(html, "a.example.com", "https://a.example.com/search?q=x")],
        urls=["https://a.example.com/api/v1/users?page=2"],
    )
    split = split_parameters(params)
    assert {p.name for p in split["api"]} == {"page", "limit"}
    assert {p.name for p in split["site"]} == {"q"}
    assert all(p.origin == "api" for p in split["api"])
    assert all(p.origin == "site" for p in split["site"])


def test_api_discovery_builds_the_parameter_inventory(tmp_path):
    html = '<form action="/login" method="post"><input name="username"><input name="password"></form>'
    fetcher = FakeFetcher({
        "https://app.example.com/": (html, "text/html", 200, {}),
        "https://app.example.com/openapi.json": (
            json.dumps({"openapi": "3.0.0", "paths": {
                "/api/v1/users": {"get": {"parameters": [{"name": "page"}],
                                          "responses": {"200": {}}}}}}),
            "application/json", 200, {}),
    })
    ctx = _ctx(tmp_path, hosts=[_alive()], fetcher=fetcher)
    ctx.state.pages["https://app.example.com/"] = CrawlPage(
        url="https://app.example.com/", host="app.example.com",
        status_code=200, content_type="text/html")
    ApiDiscoveryStage().run(ctx)
    split = split_parameters(ctx.state.parameters)
    assert "username" in {p.name for p in split["site"]}
    assert "password" in {p.name for p in split["site"]}
    assert "page" in {p.name for p in split["api"]}
    summary = inventory_summary(ctx.state)
    assert summary["parameters"] == len(ctx.state.parameters)
    assert summary["parameters_api"] == len(split["api"])


# --------------------------------------------------------------------------- #
# 5. JS: secrets, versions, backend info, weaknesses — every bundle
# --------------------------------------------------------------------------- #


BUNDLE = """(function () {
  var API_BASE = "https://api.example.com/api/v1";
  var config = { apiKey: "a8f5f167f44f4964e6c998dee827110c", timeout: 30000 };
  var ws = new WebSocket("wss://api.example.com/ws?token=abc123tokenvalue");
  var manifest = {"react":"18.2.0","axios":"0.21.1"};
  if (localStorage.getItem("role") === "admin") { showAdmin(); }
  var aes_key = "QUJDREVGR0hJSktMTU5PUFFSU1Q=";
  eval(userInput);
  localStorage.setItem("token", sessionToken);
  fetch("/api/v1/debug/status");
  fetch("https://api.example.com/api/v1/users");
})();
"""


def test_js_secret_and_version_search():
    secrets = scan_bundle(BUNDLE, url="app.js", host="a.example.com")
    assert any(s.pattern == "generic_assignment" for s in secrets)
    versions = extract_versions(BUNDLE, url="app.js")
    assert {v.name: v.version for v in versions}["react"] == "18.2.0"


def test_js_backend_info_extraction():
    info = extract_backend_info(BUNDLE)
    assert "https://api.example.com/api/v1" in info["api_bases"]
    assert "api.example.com" in info["backend_hosts"]
    assert any(u.startswith("wss://api.example.com/ws") for u in info["websocket_urls"])


def test_js_weakness_search_finds_replayable_patterns_without_leaking_keys():
    weaknesses = find_weaknesses(BUNDLE, host="a.example.com", file="app.js")
    kinds = {w.kind for w in weaknesses}
    assert kinds == {
        "client_side_auth", "hardcoded_crypto_key", "dangerous_sink",
        "token_in_storage", "debug_endpoint", "websocket_with_token",
    }
    assert all(w.evidence for w in weaknesses)
    assert not any("aesKeyValue1234567890abcdef" in w.evidence for w in weaknesses)
    assert not any("abc123tokenvalue" in w.evidence for w in weaknesses)


def test_js_stage_reads_all_bundles_and_records_weaknesses(tmp_path):
    # 45 bundles: more than the old per-host cap of 40. All must be read.
    pages = {f"https://app.example.com/{i}.js": (BUNDLE, "application/javascript", 200, {})
             for i in range(45)}
    ctx = _ctx(tmp_path, hosts=[_alive()], fetcher=FakeFetcher(pages))
    for url in pages:
        ctx.state.js_assets[url] = JsAsset(url=url, host="app.example.com")
    JsAnalysisStage().run(ctx)
    assert all(a.fetched for a in ctx.state.js_assets.values())
    assert len(ctx.state.js_assets) == 45
    assert len(ctx.state.js_weaknesses) == 45 * 6
    assert all(a.api_bases for a in ctx.state.js_assets.values())


# --------------------------------------------------------------------------- #
# 6. No real result is dropped
# --------------------------------------------------------------------------- #


def test_secret_triage_drop_demotes_instead_of_deleting():
    candidate = JsCandidate(host="a.example.com", file="app.js", line=3,
                            kind_hint="unknown", value="tok_abcdef1234567890",
                            entropy=4.1, window="x")
    state = _state(js_candidates=[candidate])
    apply_answer(state, DecisionKind.SECRET_TRIAGE, candidate.id, {"action": "drop_result"})
    assert state.js_candidates == []
    assert len(state.secrets) == 1
    secret = state.secrets[0]
    assert secret.value == candidate.value
    assert secret.confidence is Confidence.UNKNOWN
    assert "ai:demoted" in secret.validated_by


def test_demoted_secret_becomes_an_unknown_finding_with_evidence():
    state = _state()
    state.secrets.append(Secret(
        host="a.example.com", file="app.js", line=3, kind=SecretKind.OTHER,
        pattern="js_candidate:unknown", value="tok_abcdef1234567890",
        confidence=Confidence.UNKNOWN, validated_by=["content", "ai:demoted"]))
    state.secrets.append(Secret(
        host="a.example.com", file="app.js", line=9, kind=SecretKind.OTHER,
        pattern="js_candidate:unknown", value="whatever",
        confidence=Confidence.UNKNOWN, validated_by=[]))
    findings = build_findings(state)
    demoted = [f for f in findings if f.category == "secret_possible_placeholder"]
    assert len(demoted) == 1  # only the demoted one; the plain UNKNOWN one stays out
    assert demoted[0].confidence is Confidence.UNKNOWN
    assert demoted[0].evidence and "app.js:3" in demoted[0].evidence[0]


def test_result_reality_drop_also_demotes_and_stays_listed():
    state = _state()
    secret = Secret(host="a.example.com", file="app.js", line=1, kind=SecretKind.API_KEY,
                    pattern="generic_assignment", value="key1234567890abcdef",
                    confidence=Confidence.INFERRED)
    state.secrets.append(secret)
    apply_answer(state, DecisionKind.RESULT_REALITY, secret.id, {"action": "drop_result"})
    assert secret.confidence is Confidence.UNKNOWN
    assert "ai:placeholder" in secret.validated_by
    assert state.secrets == [secret]  # still there
    findings = build_findings(state)
    assert any(f.category == "secret_possible_placeholder" for f in findings)


def test_js_weaknesses_become_findings_with_evidence():
    from zer0x.state import JsWeakness
    state = _state()
    state.js_weaknesses.append(JsWeakness(
        host="a.example.com", file="app.js", line=5, kind="dangerous_sink",
        severity="medium", evidence="eval(userInput);", detail="sink"))
    findings = build_findings(state)
    weakness = [f for f in findings if f.category == "js_weakness_dangerous_sink"]
    assert len(weakness) == 1
    assert weakness[0].confidence is Confidence.INFERRED
    assert "app.js:5" in weakness[0].evidence[0]


def test_api_discovery_keeps_every_endpoint_and_caps_only_the_surface(tmp_path):
    ctx = _ctx(tmp_path, hosts=[_alive()], fetcher=FakeFetcher({}),
               budgets=Budgets(max_api_endpoints_per_host=2))
    for i in range(5):
        endpoint = Endpoint(key=f"GET /api/v1/item{i}", host="app.example.com",
                            discovery=DiscoveryMethod.OPENAPI)
        ctx.state.endpoints[endpoint.key] = endpoint
    artifact = ApiDiscoveryStage().run(ctx)
    assert len(ctx.state.endpoints) == 5  # none dropped from state
    surface = ctx.state.api_surfaces["app.example.com"]
    assert len(surface.endpoint_keys) == 2  # only the surface list is capped
    assert any("5 endpoints in state" in note for note in artifact.notes)


def test_inventory_survives_a_store_round_trip(tmp_path):
    from zer0x.state import CrawlFile, Parameter
    state = _state()
    state.files["https://a.example.com/x.json"] = CrawlFile(
        url="https://a.example.com/x.json", host="a.example.com", kind="json")
    state.parameters.append(Parameter(name="page", host="a.example.com",
                                      origin="api", source="spec",
                                      endpoint_key="GET /api/v1/users"))
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    store.save(state)
    loaded = store.load()
    assert "https://a.example.com/x.json" in loaded.files
    assert loaded.parameters[0].name == "page"
    assert loaded.parameters[0].origin == "api"


# --------------------------------------------------------------------------- #
# Correction: two input modes only, API discovered, JS CVEs, takeover
# --------------------------------------------------------------------------- #


def test_mode_a_scope_only_vs_mode_b_enumerate(tmp_path):
    # Mode (a): one domain only — enumeration is skipped entirely.
    # Mode (b): the default — subfinder runs and its names are kept.
    class SubfinderTools:
        def __init__(self):
            self.calls: list[list[str]] = []

        def run(self, argv, *, host=None, timeout_s=120.0, group=None):
            self.calls.append(list(argv))
            path = tmp_path / f"sub-{len(self.calls)}.jsonl"
            path.write_text(
                json.dumps({"host": "sub.example.com", "source": "subfinder"}) + "\n",
                encoding="utf-8",
            )
            return ToolResult(argv=list(argv), exit_code=0, stdout_path=str(path), parsed_ok=True)

    tools_b = SubfinderTools()
    ctx_b = _ctx(tmp_path, hosts=[], fetcher=None, tools=tools_b,
                 scope=TargetScope(apex="example.com"))
    EnumerateStage().run(ctx_b)
    assert "sub.example.com" in ctx_b.state.hosts
    assert any(c and c[0] == "subfinder" for c in tools_b.calls)

    ctx_a = _ctx(tmp_path, hosts=[], fetcher=None, tools=SubfinderTools(),
                 scope=TargetScope(apex="example.com", scope_only=True))
    EnumerateStage().run(ctx_a)
    assert list(ctx_a.state.hosts) == ["example.com"]


def test_api_is_discovered_from_katana_output_not_supplied(tmp_path):
    # The whole chain, end to end at stage level: katana output mentions
    # /api/v1/users, the API stage finds that base on its own and Kiterunner
    # scans it. No API was supplied anywhere in the input.
    wordlist = tmp_path / "routes.txt"
    wordlist.write_text("admin\nusers\n", encoding="utf-8")
    tool_config = ToolConfig(
        wordlists=Wordlists(kiterunner=str(wordlist)),
        kiterunner=KiterunnerSettings(enabled=True, max_requests=1000, rate=50, methods=["GET"]),
    )
    kr_text = '{"method": "GET", "url": "https://app.example.com/api/v1/admin", "status": 200}\n'
    ctx = _ctx(
        tmp_path, hosts=[_alive()], fetcher=FakeFetcher({}),
        tools=FakeTools(tmp_path, katana_urls=[
            "https://app.example.com/",
            "https://app.example.com/api/v1/users",
        ], kr_text=kr_text),
        budgets=Budgets(max_kiterunner_requests=1000),
        tool_config=tool_config,
    )
    CrawlStage().run(ctx)
    assert "https://app.example.com/api/v1/users" in ctx.state.pages
    ApiDiscoveryStage().run(ctx)
    kr_calls = [c for c in ctx.tools.calls if c and c[0] == "kr"]
    assert len(kr_calls) == 1
    assert kr_calls[0][2] == "https://app.example.com/api/v1"
    assert "GET https://app.example.com:443/api/v1/admin" in ctx.state.endpoints


def test_js_bundle_with_a_known_vulnerable_library_yields_a_cve_finding(tmp_path):
    # Versions from JS already exist deterministically (banner here); the
    # correlate stage must match them against the held advisory table, so
    # a vulnerable JS library version produces a CVE finding with evidence
    # — and only for CVEs the table actually contains.
    from zer0x.correlate import CorrelateStage

    jquery = (
        "/*! jQuery v3.4.1 | (c) JS Foundation | jquery.org/license */\n"
        "!function(a,b){}(window);"
    )
    fetcher = FakeFetcher({
        "https://app.example.com/static/jquery-3.4.1.min.js":
            (jquery, "application/javascript", 200, {}),
    })
    ctx = _ctx(tmp_path, hosts=[_alive()], fetcher=fetcher)
    ctx.state.js_assets["https://app.example.com/static/jquery-3.4.1.min.js"] = JsAsset(
        url="https://app.example.com/static/jquery-3.4.1.min.js", host="app.example.com")
    JsAnalysisStage().run(ctx)
    versions = {v.name: v for v in ctx.state.hosts["app.example.com"].versions}
    assert versions["jquery"].version == "3.4.1"
    CorrelateStage().run(ctx)
    host = ctx.state.hosts["app.example.com"]
    assert host.cves, "the JS version must be matched against the advisory table"
    assert all(m.origin == "table" for m in host.cves)
    findings = [f for f in ctx.state.findings if f.category == "cve_candidate"]
    assert findings
    assert any("CVE-" in e for f in findings for e in f.evidence)
    assert any(m.advisory_url for m in host.cves)


# --- subdomain takeover ------------------------------------------------------ #

def test_takeover_dangling_cname_to_a_known_service_is_a_suspect():
    from zer0x.takeover import deterministic_check

    suspect = deterministic_check(
        "old.example.com", ["abandoned-app.herokuapp.com"],
        resolve=lambda target: ([], []),
    )
    assert suspect is not None
    assert suspect.host == "old.example.com"
    assert suspect.service == "Heroku"
    assert suspect.method == "dns_dangling"
    assert "abandoned-app.herokuapp.com" in suspect.evidence
    assert suspect.confidence is Confidence.INFERRED


def test_takeover_bare_nxdomain_without_a_cname_is_not_a_suspect():
    from zer0x.takeover import deterministic_check

    assert deterministic_check("gone.example.com", [], resolve=lambda t: ([], [])) is None
    assert deterministic_check("gone.example.com", ["other.example.net"],
                               resolve=lambda t: ([], [])) is None


def test_takeover_cname_whose_target_still_resolves_is_not_a_dns_suspect():
    from zer0x.takeover import deterministic_check

    suspect = deterministic_check(
        "pages.example.com", ["user.github.io"],
        resolve=lambda target: (["185.199.108.153"], []),
    )
    assert suspect is None  # needs a fingerprint check (Subzy), not a DNS verdict


def test_takeover_subzy_output_is_parsed_into_suspects(tmp_path):
    from zer0x.takeover import parse_subzy_output, run_subzy_check

    text = (
        "[ * ] Loaded 3 targets\n"
        "-----------------\n"
        "[ VULNERABLE ]  -  https://assets.example.com  [ AWS/S3 ]\n"
        "[ NOT VULNERABLE ]  -  https://api.example.com\n"
        "[ HTTP ERROR ]  -  https://legacy.example.com\n"
    )
    rows = parse_subzy_output(text)
    assert len(rows) == 1
    assert rows[0]["host"] == "assets.example.com"
    assert rows[0]["service"] == "AWS/S3"

    ctx = _ctx(tmp_path, hosts=[_alive("assets.example.com")],
               tools=FakeTools(tmp_path, kr_text=text))
    # FakeTools writes kr_text for any non-katana argv; subzy reads stdout_path.
    ctx.state.hosts["assets.example.com"].cnames = ["assets.s3.amazonaws.com"]
    suspects = run_subzy_check(ctx, ["assets.example.com"])
    assert len(suspects) == 1
    assert suspects[0].method == "subzy"
    assert suspects[0].service == "AWS/S3"
    assert "assets.s3.amazonaws.com" in suspects[0].evidence


def test_takeover_absent_subzy_falls_back_to_the_dns_check(tmp_path):
    # No subzy binary: exit 127, no suspects from the tool, and the caller
    # keeps the deterministic verdicts instead of failing the run.
    from zer0x.takeover import run_subzy_check

    class MissingTools:
        def run(self, argv, *, host=None, timeout_s=120.0, group=None):
            return ToolResult(argv=list(argv), exit_code=127,
                              stderr_tail="command not found: subzy")

    ctx = _ctx(tmp_path, hosts=[_alive("old.example.com")], tools=MissingTools())
    assert run_subzy_check(ctx, ["old.example.com"]) == []


def test_takeover_resolve_stage_checks_every_discovered_subdomain(tmp_path, monkeypatch):
    from zer0x.stages_recon import ResolveStage
    from zer0x.takeover import check_all
    import zer0x.takeover as takeover_mod

    monkeypatch.setattr(
        takeover_mod, "resolve_status",
        lambda target: ([], [], "nxdomain") if "herokuapp.com" in target
        else (["93.184.216.34"], [], "resolved"),
    )
    dangling = Host(host="old.example.com", state=AssetState.RESOLVED, state_reason="1 address",
                    ips=[], cnames=["abandoned-app.herokuapp.com"])
    live = Host(host="pages.example.com", state=AssetState.RESOLVED, state_reason="1 address",
                ips=["93.184.216.34"], cnames=["user.github.io"])
    bare = Host(host="gone.example.com", state=AssetState.NXDOMAIN, state_reason="no record",
                ips=[], cnames=[])
    ctx = _ctx(tmp_path, hosts=[_alive(), dangling, live, bare])
    artifact = ResolveStage().run(ctx)
    assert [s.host for s in ctx.state.takeover_suspects] == ["old.example.com"]
    assert any("takeover suspect" in note for note in artifact.notes)
    # And the correlate stage turns the suspect into a finding with evidence.
    findings = build_findings(ctx.state)
    takeover = [f for f in findings if f.category == "subdomain_takeover"]
    assert len(takeover) == 1
    assert takeover[0].confidence is Confidence.INFERRED
    assert any("abandoned-app.herokuapp.com" in e for e in takeover[0].evidence)
    assert check_all(ctx.state) == []  # already recorded: no duplicates


def test_takeover_liveness_stage_runs_subzy_when_it_is_installed(tmp_path):
    # Liveness already touches live targets, so Subzy runs there. The fake
    # tool answers httpx-shaped output for httpx and subzy text for subzy.
    from zer0x.stages_recon import LivenessStage

    class DispatchTools:
        def __init__(self):
            self.calls: list[list[str]] = []

        def run(self, argv, *, host=None, timeout_s=120.0, group=None):
            argv = list(argv)
            self.calls.append(argv)
            path = tmp_path / f"out-{len(self.calls)}.txt"
            if argv and argv[0] == "subzy":
                path.write_text(
                    "[ VULNERABLE ]  -  https://old.example.com  [ Heroku ]\n",
                    encoding="utf-8")
            else:
                path.write_text(json.dumps({
                    "host": "old.example.com", "status-code": 200,
                    "url": "https://old.example.com", "title": "x",
                }) + "\n", encoding="utf-8")
            return ToolResult(argv=argv, exit_code=0, stdout_path=str(path), parsed_ok=True)

    host = Host(host="old.example.com", state=AssetState.RESOLVED, state_reason="1 address",
                ips=["93.184.216.34"], cnames=["abandoned-app.herokuapp.com"])
    ctx = _ctx(tmp_path, hosts=[host], fetcher=FakeFetcher({}), tools=DispatchTools())
    LivenessStage().run(ctx)
    assert [c for c in ctx.tools.calls if c and c[0] == "subzy"]
    assert [s.host for s in ctx.state.takeover_suspects] == ["old.example.com"]
    assert ctx.state.takeover_suspects[0].method == "subzy"
