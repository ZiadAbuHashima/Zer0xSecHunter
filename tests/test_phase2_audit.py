"""Phase-2 audit fix (points 8, 9, 14, 15, 19).

Generic fixtures only - no client data. Each point: the claim checked
against the code, the fix, and the behaviour that must not regress
(seeded admin/auth/OTP/wallet discovery, no framework noise, ALIVE
definition, external API hosts never probed).
"""

import json
from datetime import date

from zer0x.apidetect import (
    auth_requirement,
    classify_probe,
    from_js,
    from_openapi,
    is_api_endpoint,
    merge,
    needs_recheck,
    probe_plan,
)
from zer0x.challenge import classify_challenge, detect_challenge
from zer0x.config import AuthSettings, ToolConfig
from zer0x.correlate import build_findings
from zer0x.cve import (
    Advisory,
    VersionRange,
    assess_match,
    import_feed,
    match_versions,
    parse_osv_events,
)
from zer0x.interfaces import (
    Budget,
    Environment,
    HostRateLimiter,
    ScopeGate,
    StageContext,
    ToolResult,
)
from zer0x.report import build_payload, render_markdown
from zer0x.state import (
    AssetState,
    Authorization,
    Budgets,
    ComponentVersion,
    Confidence,
    DiscoveryMethod,
    Endpoint,
    Host,
    HttpFingerprint,
    RunState,
    ScanProfile,
    StateStore,
    TargetScope,
    VersionSource,
)
from zer0x.stages import ApiDiscoveryStage
from zer0x.toolargs import naabu_args, naabu_args_for_target


def make_state(**kwargs):
    return RunState(
        authorization=Authorization(program="example",
                                    scope_text="*.example.com",
                                    issued_on=date(2026, 12, 1)),
        scope=TargetScope(apex="example.com",
                          allowed_domains=["example.com"]),
        **kwargs)


class FakeFetcher:
    def __init__(self, pages):
        self.pages = pages
        self.requests = []

    def get(self, url, *, max_bytes=2_000_000):
        self.requests.append(url)
        body, ctype, status, headers = self.pages.get(
            url, ("", "text/html", 404, {}))
        return status, headers, ctype, body[:max_bytes]


def api_ctx(tmp_path, *, fetcher, profile=None, tool_config=None):
    state = make_state(profile=profile or ScanProfile())
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    host = Host(host="app.example.com", state=AssetState.ALIVE,
                state_reason="answered 200")
    state.hosts[host.host] = host
    store.upsert_host(host)
    ctx = StageContext(
        state=state, store=store, gate=ScopeGate(state.scope),
        limiter=HostRateLimiter(rps_per_host=50, global_rps=100),
        budget=Budget(state.budgets), tools=None, env=Environment(),
        workdir=tmp_path, fetcher=fetcher)
    if tool_config is not None:
        ctx.tool_config = tool_config
    return ctx


def seed_endpoint(ctx, js='fetch("/api/v1/users");'):
    for endpoint in from_js(js, host="app.example.com", file="app.js"):
        ctx.state.endpoints[endpoint.key] = endpoint


# --------------------------------------------------------------------- #
# Point 8: API auth classification
# --------------------------------------------------------------------- #

def test_point8_2xx_with_auth_sent_is_not_public():
    evidence, shape, _ = classify_probe(
        status_code=200, headers={}, content_type="application/json",
        auth_sent=True)
    assert evidence == "authenticated_success"
    assert shape["auth_context"] == "authenticated"
    assert auth_requirement(evidence) == "unknown"
    assert auth_requirement(evidence, declared="required") == "required"


def test_point8_2xx_without_auth_is_unauthenticated_success():
    evidence, shape, _ = classify_probe(
        status_code=200, headers={}, content_type="application/json",
        auth_sent=False)
    assert evidence == "unauthenticated_success"
    assert shape["auth_context"] == "unauthenticated"
    assert auth_requirement(evidence) == "none"


def test_point8_unknown_auth_context_claims_nothing():
    evidence, _, _ = classify_probe(
        status_code=200, headers={}, content_type="application/json")
    assert evidence == "unknown"


def test_point8_auth_wall_signals():
    for status, headers in (
            (401, {}), (403, {}),
            (200, {"WWW-Authenticate": "Bearer"}),
            (302, {"Location": "/login?next=/api/v1/users"})):
        evidence, _, _ = classify_probe(
            status_code=status, headers=headers,
            content_type="application/json", auth_sent=False)
        assert evidence == "authentication_required", (status, headers)


def test_point8_followed_login_redirect_is_auth_required():
    evidence, shape, _ = classify_probe(
        status_code=200, headers={}, content_type="text/html",
        auth_sent=False,
        redirect_chain=({"from": "https://app.example.com/api/v1/users",
                         "to": "https://app.example.com/login",
                         "status": 302, "followed": True},))
    assert evidence == "authentication_required"
    assert "login_redirect" in shape


def test_point8_stage_with_config_auth_never_calls_endpoint_public(tmp_path):
    fetcher = FakeFetcher({
        "https://app.example.com/api/v1/users":
            ('{"items": []}', "application/json", 200, {}),
    })
    ctx = api_ctx(
        tmp_path, fetcher=fetcher,
        tool_config=ToolConfig(auth=AuthSettings(cookie="session=abc123")))
    seed_endpoint(ctx)
    ApiDiscoveryStage().run(ctx)
    endpoint = ctx.state.endpoints[
        "GET https://app.example.com:443/api/v1/users"]
    assert endpoint.probe_status == "probed"
    assert endpoint.auth_context == "authenticated"
    assert endpoint.auth_evidence == "authenticated_success"
    assert endpoint.auth != "none"
    # No unauthenticated finding from an authenticated 2xx.
    cats = [f.category for f in build_findings(ctx.state)]
    assert "unauthenticated_endpoint" not in cats
    surface = ctx.state.api_surfaces["app.example.com"]
    assert surface.active_tested is True
    assert surface.probed_endpoints == 1
    assert surface.total_endpoints >= 1


def test_point8_stage_without_auth_records_unauthenticated_success(tmp_path):
    fetcher = FakeFetcher({
        "https://app.example.com/api/v1/users":
            ('{"items": []}', "application/json", 200, {}),
    })
    ctx = api_ctx(tmp_path, fetcher=fetcher)
    seed_endpoint(ctx)
    ApiDiscoveryStage().run(ctx)
    endpoint = ctx.state.endpoints[
        "GET https://app.example.com:443/api/v1/users"]
    assert endpoint.auth_context == "unauthenticated"
    assert endpoint.auth_evidence == "unauthenticated_success"
    assert endpoint.auth == "none"
    cats = [f.category for f in build_findings(ctx.state)]
    assert cats.count("unauthenticated_endpoint") == 1


def test_point8_active_tested_from_execution_not_config(tmp_path):
    # api_active on, but the only endpoint is a write method: no probe
    # executes, so the surface must not claim active testing.
    fetcher = FakeFetcher({})
    ctx = api_ctx(tmp_path, fetcher=fetcher,
                  profile=ScanProfile(api_active=True, max_spec_probes_per_host=0))
    seed_endpoint(ctx, 'axios.post("/api/v1/login", body);')
    artifact = ApiDiscoveryStage().run(ctx)
    surface = ctx.state.api_surfaces["app.example.com"]
    assert surface.active_tested is False
    assert surface.probed_endpoints == 0
    endpoint = next(iter(ctx.state.endpoints.values()))
    assert endpoint.probe_status == "not_probed_no_concrete_url"
    assert any("0 of" in note and "actually executed" in note
               for note in artifact.notes)
    payload = build_payload(ctx.state)
    assert payload["api"][0]["active_tested"] is False
    assert "Actively probed: no (0 of" in render_markdown(ctx.state)


def test_point8_probe_failure_is_recorded_not_claimed(tmp_path):
    class Broken:
        def get(self, url, *, max_bytes=2_000_000):
            raise OSError("connection reset")

    ctx = api_ctx(tmp_path, fetcher=Broken(),
                  profile=ScanProfile(max_spec_probes_per_host=0))
    seed_endpoint(ctx)
    ApiDiscoveryStage().run(ctx)
    endpoint = ctx.state.endpoints[
        "GET https://app.example.com:443/api/v1/users"]
    assert endpoint.probe_status == "failed"
    assert endpoint.auth_evidence == "unknown"
    assert ctx.state.api_surfaces["app.example.com"].active_tested is False


def test_point8_legacy_auth_none_without_evidence_is_no_finding():
    state = make_state()
    state.endpoints["GET /api/v1/users"] = Endpoint(
        key="GET https://app.example.com:443/api/v1/users",
        host="app.example.com", discovery=DiscoveryMethod.OPENAPI,
        auth="none", response_shape={"status": "200"})
    cats = [f.category for f in build_findings(state)]
    assert "unauthenticated_endpoint" not in cats


# --------------------------------------------------------------------- #
# Point 9: portscan / naabu
# --------------------------------------------------------------------- #

def test_point9_naabu_arg_builder_per_target():
    cdn = naabu_args_for_target(cdn=True)
    assert cdn[cdn.index("-p") + 1] == "80,443"
    assert "-exclude-cdn" in cdn
    assert "-top-ports" not in cdn
    plain = naabu_args_for_target(cdn=False)
    assert plain[plain.index("-top-ports") + 1] == "100"
    assert "-p" not in plain and "-exclude-cdn" not in plain
    # Operator turned CDN exclusion off: full set for everyone.
    off = naabu_args_for_target(cdn=True, exclude_cdn=False)
    assert "-top-ports" in off and "-p" not in off
    # The shared builder never carries the invalid/restrictive flag.
    assert "-ports" not in naabu_args()


def test_point9_cdn_and_non_cdn_groups_in_one_run(tmp_path, monkeypatch):
    from zer0x import stages_recon

    state = make_state()
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    cdn_host = Host(host="cdn.example.com", state=AssetState.ALIVE,
                    state_reason="200", ips=["192.0.2.10"], cdn="cloudflare",
                    http=HttpFingerprint(url="https://cdn.example.com",
                                         status_code=200, cdn="cloudflare"))
    plain_host = Host(host="app.example.com", state=AssetState.ALIVE,
                      state_reason="200",
                      ips=["192.0.2.20", "192.0.2.21"])
    for host in (cdn_host, plain_host):
        state.hosts[host.host] = host
        store.upsert_host(host)

    calls = []

    class FakeNaabu:
        def run(self, argv, *, host=None, timeout_s=120.0, group=None):
            argv = [str(a) for a in argv]
            calls.append(argv)
            targets = open(argv[argv.index("-list") + 1]).read().split()
            out = tmp_path / f"naabu-{len(calls)}.jsonl"
            rows = [{"host": t, "port": 443} for t in targets]
            if "-top-ports" in argv:  # full set finds a non-web port too
                rows += [{"host": t, "port": 8443} for t in targets]
            out.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
            return ToolResult(argv=argv, exit_code=0,
                              stdout_path=str(out), parsed_ok=True)

    ctx = StageContext(state=state, store=store, gate=ScopeGate(state.scope),
                       limiter=HostRateLimiter(rps_per_host=1000,
                                               global_rps=10000),
                       budget=Budget(state.budgets), tools=FakeNaabu(),
                       env=Environment(), workdir=tmp_path,
                       tool_binaries={"naabu": "naabu", "nmap": ""})
    monkeypatch.setattr(stages_recon, "tcp_scan", lambda *a, **k: [])
    state.profile.port_scanner = "naabu"  # opt-in path (point 9 groups)
    artifact = stages_recon.PortScanStage().run(ctx)

    assert len(calls) == 2
    cdn_call = next(c for c in calls if "-p" in c)
    plain_call = next(c for c in calls if "-top-ports" in c)
    assert cdn_call[cdn_call.index("-p") + 1] == "80,443"
    assert "-exclude-cdn" in cdn_call
    assert "-p" not in plain_call and "-exclude-cdn" not in plain_call
    # All IPs targeted (phase-1, verified): both plain addresses scanned.
    plain_targets = open(plain_call[plain_call.index("-list") + 1]).read()
    assert "192.0.2.20" in plain_targets and "192.0.2.21" in plain_targets
    cdn_targets = open(cdn_call[cdn_call.index("-list") + 1]).read()
    assert "192.0.2.10" in cdn_targets and "192.0.2.20" not in cdn_targets
    # Ports attributed per group; CDN host never got the 8443 finding.
    assert {p.port for p in state.hosts["cdn.example.com"].ports} == {443}
    assert {p.port for p in state.hosts["app.example.com"].ports} == {443, 8443}
    # Actual commands/settings recorded in the stage notes (manifest
    # records each invocation too via RecordingToolRunner).
    assert any("naabu cdn group" in n and "-p 80,443" in n
               for n in artifact.notes)
    assert any("naabu non-cdn group" in n and "-top-ports 100" in n
               for n in artifact.notes)


# --------------------------------------------------------------------- #
# Point 14: JS / OpenAPI discovery
# --------------------------------------------------------------------- #

def _by_key(endpoints):
    return {e.key: e for e in endpoints}


def test_point14_xhr_open_method_and_url():
    js = ('var x = new XMLHttpRequest();'
          'x.open("POST", "/api/v1/orders"); x.send(body);'
          'window.open("/about");')
    endpoints = _by_key(from_js(js, host="app.example.com", file="a.js"))
    endpoint = endpoints["POST https://app.example.com:443/api/v1/orders"]
    assert endpoint.source_class == "xhr"
    assert endpoint.method == "POST"


def test_point14_jquery_ajax_get_post():
    js = ('$.ajax({url: "/api/v1/items", method: "PUT", data: d});'
          '$.get("/api/v1/search?q=x");'
          '$.post("/api/v1/submit", data);'
          'jQuery.getJSON("/api/v1/feed");'
          '$.ajax("/api/v1/legacy", {type: "DELETE"});')
    endpoints = _by_key(from_js(js, host="app.example.com", file="a.js"))
    assert endpoints["PUT https://app.example.com:443/api/v1/items"].source_class == "library"
    assert "GET https://app.example.com:443/api/v1/search?q={v}" in endpoints
    assert "POST https://app.example.com:443/api/v1/submit" in endpoints
    assert "GET https://app.example.com:443/api/v1/feed" in endpoints
    assert "DELETE https://app.example.com:443/api/v1/legacy" in endpoints


def test_point14_axios_config_and_fetch_options():
    js = ('axios({url: "/api/v1/config", method: "patch"});'
          'axios.request({url: "/api/v1/req", method: "post"});'
          'fetch("/api/v1/me", {method: "POST", headers: h});')
    endpoints = _by_key(from_js(js, host="app.example.com", file="a.js"))
    assert endpoints["PATCH https://app.example.com:443/api/v1/config"].source_class == "library"
    assert "POST https://app.example.com:443/api/v1/req" in endpoints
    assert endpoints["POST https://app.example.com:443/api/v1/me"].source_class == "fetch"


def test_point14_template_and_concatenation():
    js = ('fetch(`/api/v2/items/${item.id}/detail`);'
          'fetch("/api/v1/users/" + userId + "/posts");'
          'fetch("/api/v1/" + "reports");'
          'const u = "/api/v3/static";')
    endpoints = _by_key(from_js(js, host="app.example.com", file="a.js"))
    templated = endpoints["GET https://app.example.com:443/api/v2/items/{param}/detail"]
    assert templated.source_class == "fetch" and templated.params == ["id"]
    concat = endpoints["GET https://app.example.com:443/api/v1/users/{param}/posts"]
    assert concat.source_class == "fetch" and concat.params == ["userId"]
    assert "GET https://app.example.com:443/api/v1/reports" in endpoints
    assert endpoints["GET https://app.example.com:443/api/v3/static"].source_class == "static_string"


def test_point14_dynamic_candidates_are_recheck_not_endpoints():
    js = ('fetch(baseUrl + "/api/v1/admin/users");'
          'fetch(`/api/v1/user-${id}`);'
          'fetch(dynamicUrl);')
    endpoints = from_js(js, host="app.example.com", file="a.js")
    dynamic = [e for e in endpoints if e.dynamic_candidate]
    assert dynamic, "dynamic skeletons must be recorded"
    for endpoint in dynamic:
        assert endpoint.source_class == "dynamic_candidate"
        assert endpoint.confidence is Confidence.UNKNOWN
        assert needs_recheck(endpoint)
        assert not is_api_endpoint(endpoint)
        assert probe_plan(endpoint) is None
    # A bare variable invents nothing.
    assert all("dynamicUrl" not in e.key for e in endpoints)


def test_point14_seeded_admin_auth_otp_wallet_still_found():
    # Benchmark behaviour (generic): seeded sensitive endpoints in JS.
    js = ('fetch("/api/admin/auth/login", {method: "POST"});'
          'axios.post("/api/auth/otp/verify", d);'
          '$.get("/api/wallet/balance");'
          'var x = new XMLHttpRequest(); x.open("GET", "/api/me/kyc");')
    keys = {e.key for e in from_js(js, host="app.example.com", file="a.js")}
    assert "POST https://app.example.com:443/api/admin/auth/login" in keys
    assert "POST https://app.example.com:443/api/auth/otp/verify" in keys
    assert "GET https://app.example.com:443/api/wallet/balance" in keys
    assert "GET https://app.example.com:443/api/me/kyc" in keys


def test_point14_openapi_servers_variables_and_identity():
    doc = {
        "openapi": "3.0.0",
        "servers": [
            {"url": "https://api.example.com:8443/{version}",
             "variables": {"version": {"default": "v2"}}},
            {"url": "/api/v1"},
        ],
        "paths": {"/users": {"get": {"responses": {"200": {}}}}},
    }
    endpoints = _by_key(from_openapi(
        doc, host="app.example.com",
        spec_url="https://app.example.com/openapi.json"))
    # Scheme/host/port/base-path from the server, in the identity.
    assert "GET https://api.example.com:8443/v2/users" in endpoints
    assert endpoints["GET https://api.example.com:8443/v2/users"].host == "api.example.com"
    assert "GET https://app.example.com:443/api/v1/users" in endpoints


def test_point14_openapi_external_server_documented_not_probed(tmp_path):
    doc = {
        "openapi": "3.0.0",
        "servers": [{"url": "https://api.other.test/api"}],
        "paths": {"/users": {"get": {"responses": {"200": {}}}}},
    }
    endpoints = from_openapi(
        doc, host="app.example.com",
        spec_url="https://app.example.com/openapi.json")
    assert endpoints[0].host == "api.other.test"
    assert endpoints[0].origin == "unknown"  # stage classifies uniformly
    assert any("documented only" in note for note in endpoints[0].notes)
    # Through the stage: external host is never requested.
    fetcher = FakeFetcher({
        "https://app.example.com/openapi.json":
            (json.dumps(doc), "application/json", 200, {}),
    })
    ctx = api_ctx(tmp_path, fetcher=fetcher)
    ApiDiscoveryStage().run(ctx)
    assert not any("api.other.test" in url for url in fetcher.requests)
    surface = ctx.state.api_surfaces["api.other.test"]
    assert surface.origin == "external"
    assert surface.active_tested is False
    assert surface.probed_endpoints == 0


def test_point14_openapi_params_body_and_security():
    doc = {
        "openapi": "3.0.0",
        "components": {
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer"}},
            "parameters": {"Page": {"name": "page", "in": "query"}},
            "schemas": {"Login": {"type": "object", "properties": {
                "username": {}, "password": {}}}}},
        "security": [{"bearerAuth": []}],
        "paths": {},
    }
    doc["paths"]["/users/{id}"] = {
        "parameters": [{"$ref": "#/components/parameters/Page"}],
        "get": {"parameters": [{"name": "id", "in": "path"}],
                "responses": {"200": {"content": {
                    "application/json": {}}}}},
        "post": {"security": [],
                 "requestBody": {"content": {"application/json": {
                     "schema": {"$ref": "#/components/schemas/Login"}}}},
                 "responses": {"201": {}}}
    }
    endpoints = _by_key(from_openapi(
        doc, host="api.example.com",
        spec_url="https://api.example.com/openapi.json"))
    get = endpoints["GET https://api.example.com:443/users/{id}"]
    assert get.auth == "required"
    assert set(get.params) >= {"page", "id"}
    assert get.response_shape["parameters"] == "id:path,page:query"
    assert get.response_shape["security_schemes"] == "bearerAuth=http:bearer"
    post = endpoints["POST https://api.example.com:443/users/{id}"]
    assert post.auth == "none"
    assert set(post.params) >= {"body", "username", "password"}
    assert post.response_shape["request_body"] == "application/json"


def test_point14_openapi_swagger2_host_basepath():
    doc = {"swagger": "2.0", "host": "api.example.com:8443",
           "basePath": "/v1", "schemes": ["https"],
           "paths": {"/users": {"get": {"responses": {"200": {}}}}}}
    endpoints = from_openapi(
        doc, host="app.example.com",
        spec_url="https://app.example.com/swagger.json")
    assert endpoints[0].key == "GET https://api.example.com:8443/v1/users"


def test_point14_merge_concrete_resolves_dynamic():
    dynamic = from_js('fetch(base + "/api/v1/users");',
                      host="app.example.com", file="a.js")
    concrete = from_js('fetch("/api/v1/users");',
                       host="app.example.com", file="b.js")
    # Different skeletons stay different rows; same-key concrete wins.
    merged = merge([*dynamic, *concrete])
    assert any(not e.dynamic_candidate for e in merged)


# --------------------------------------------------------------------- #
# Point 15: OSV / CVE matching
# --------------------------------------------------------------------- #

def _advisory(**kwargs):
    defaults = dict(id="GHSA-test", cve="CVE-2020-0001", component="widget",
                    severity="high", summary="test", url="",
                    ranges=(VersionRange(introduced="1.0.0", fixed="2.0.0"),),
                    ecosystem="npm")
    defaults.update(kwargs)
    return Advisory(**defaults)


def _version(name="widget", value="1.5.0", ecosystem="npm",
             source=VersionSource.MANIFEST):
    return ComponentVersion(name=name, version=value, source=source,
                            ecosystem=ecosystem)


def test_point15_open_ended_range_matches_and_labels():
    rng = VersionRange(introduced="1.2.0")
    assert rng.open_ended
    assert rng.contains("1.2.0") and rng.contains("9.9.9")
    assert not rng.contains("1.1.0")
    assert "open-ended" in rng.label()
    matches = match_versions(
        [_version(value="3.0.0")],
        [_advisory(ranges=(rng,))], host="h")
    assert len(matches) == 1
    assert matches[0].version_in_range is True
    assert "open-ended" in matches[0].matched_range


def test_point15_multiple_ranges_and_event_pairs():
    events = [{"introduced": "1.0.0"}, {"fixed": "1.5.0"},
              {"introduced": "2.0.0"}, {"last_affected": "2.3.0"},
              {"introduced": "3.0.0"}]
    ranges = parse_osv_events(events)
    assert len(ranges) == 3
    assert ranges[2].open_ended
    advisory = _advisory(ranges=tuple(ranges))
    for value, expected in (("1.2.0", True), ("1.7.0", False),
                            ("2.3.0", True), ("2.9.0", False),
                            ("4.0.0", True)):
        assessed = assess_match(_version(value=value), advisory)
        assert assessed["version_in_range"] is expected, value
        assert assessed["affected_candidate"] is expected, value


def test_point15_feed_import_keeps_open_ended_and_ecosystem(tmp_path):
    payload = {"vulns": [{
        "id": "GHSA-feed", "aliases": ["CVE-2021-0001"], "summary": "s",
        "affected": [{
            "package": {"name": "widget", "ecosystem": "npm"},
            "ranges": [{"type": "SEMVER", "events": [
                {"introduced": "1.0.0"}, {"fixed": "1.5.0"},
                {"introduced": "2.0.0"}]}],
        }, {
            "package": {"name": "widget", "ecosystem": "PyPI"},
            "ranges": [{"type": "ECOSYSTEM", "events": [
                {"introduced": "0"}, {"fixed": "9.9.9"}]}],
        }],
    }]}
    path = tmp_path / "feed.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    advisories = import_feed(path)
    assert len(advisories) == 2
    npm = next(a for a in advisories if a.ecosystem == "npm")
    assert len(npm.ranges) == 2 and npm.ranges[1].open_ended
    # npm widget 2.5.0 matches the open-ended npm range only.
    matches = match_versions([_version(value="2.5.0")], advisories, host="h")
    assert len(matches) == 1
    assert matches[0].ecosystem == "npm"
    assert matches[0].ecosystem_match == "matched"
    assert matches[0].package_match is True


def test_point15_name_only_and_ecosystem_mismatch_not_affected():
    advisory = _advisory()
    # Same name, wrong ecosystem: not affected.
    assessed = assess_match(_version(ecosystem="pypi"), advisory)
    assert assessed["package_match"] is True
    assert assessed["ecosystem_match"] == "mismatched"
    assert assessed["affected_candidate"] is False
    assert match_versions([_version(ecosystem="pypi")], [advisory],
                          host="h") == []
    # Name only, unknown version: stays unknown, no match invented.
    unknown = _version(value="")
    assessed = assess_match(unknown, advisory)
    assert assessed["version_in_range"] is None
    assert assessed["affected_candidate"] is False
    assert match_versions([unknown], [advisory], host="h") == []
    # Unparseable version: unknown, not in range.
    weird = _version(value="latest")
    assert assess_match(weird, advisory)["version_in_range"] is None
    assert match_versions([weird], [advisory], host="h") == []


def test_point15_unknown_ecosystem_is_recorded_not_assumed():
    matches = match_versions([_version(ecosystem="")], [_advisory()],
                             host="h")
    assert len(matches) == 1
    assert matches[0].ecosystem_match == "unknown"
    assert "ecosystem unknown" in matches[0].note
    assert matches[0].confidence is not Confidence.CONFIRMED


# --------------------------------------------------------------------- #
# Point 19: challenge detection
# --------------------------------------------------------------------- #

def test_point19_plain_cdn_403_not_confirmed():
    assessment = classify_challenge(
        status_code=403, headers={"server": "cloudflare"},
        body="Forbidden", cdn="cloudflare", content_type="text/html")
    assert assessment.classification == "possible"
    assert assessment.evidence
    assert detect_challenge(
        status_code=403, headers={"server": "cloudflare"},
        body="Forbidden", cdn="cloudflare",
        content_type="text/html") is None


def test_point19_real_challenge_body_and_cookie_confirmed():
    record = detect_challenge(
        status_code=403,
        headers={"cf-ray": "abc", "set-cookie": "__cf_bm=xyz; Path=/"},
        body="<title>Just a moment...</title> checking your browser",
        cdn="cloudflare", content_type="text/html")
    assert record is not None
    assert record.classification == "confirmed"
    assert any("body marker" in e for e in record.evidence)
    assert any("challenge cookie" in e for e in record.evidence)


def test_point19_cf_mitigated_and_redirect_confirmed():
    record = detect_challenge(status_code=403,
                              headers={"cf-mitigated": "challenge"})
    assert record.classification == "confirmed"
    record = detect_challenge(
        status_code=302, headers={"location": "/cdn-cgi/challenge-platform/x"})
    assert record.classification == "confirmed"


def test_point19_json_api_error_behind_cdn_not_interstitial():
    assessment = classify_challenge(
        status_code=403, headers={"cf-ray": "abc"},
        body='{"error": "forbidden"}', cdn="cloudflare",
        content_type="application/json")
    assert assessment.classification == "possible"


def test_point19_captcha_widget_on_200_is_possible_not_challenged():
    assessment = classify_challenge(
        status_code=200, headers={},
        body="<form><div class='g-recaptcha'></div></form>",
        content_type="text/html")
    assert assessment.classification == "possible"
    assert detect_challenge(
        status_code=200, headers={}, body="recaptcha",
        content_type="text/html") is None


def test_point19_none_and_unknown():
    assert classify_challenge(
        status_code=200, headers={"server": "nginx"}, body="hello",
        content_type="text/html").classification == "none"
    assert classify_challenge(
        status_code=503, headers={}, body="",
        content_type="").classification == "unknown"
    assert classify_challenge(
        status_code=0, headers={}).classification == "unknown"


def test_point19_liveness_possible_keeps_alive_and_http_error(tmp_path):
    # ALIVE definition unchanged: a distinct 200 with only a captcha
    # widget is ALIVE (possible record attached); a plain CDN 403 is
    # HTTP_ERROR, not CHALLENGED.
    from zer0x.stages_recon import LivenessStage

    state = make_state()
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    for name in ("ok.example.com", "cdn.example.com"):
        host = Host(host=name, state=AssetState.RESOLVED,
                    state_reason="resolved", ips=["192.0.2.30"])
        state.hosts[name] = host
        store.upsert_host(host)
    fetcher = FakeFetcher({
        "https://ok.example.com":
            ("<form><div class='g-recaptcha'></div>hello</form>",
             "text/html", 200, {"server": "nginx"}),
        "https://cdn.example.com":
            ("Forbidden", "text/html", 403, {"server": "cloudflare"}),
    })
    # cdn flag comes from httpx normally; simulate via fingerprint cdn
    # by giving the 403 a cf-ray-less CDN marker through the title path
    # is not possible here, so assert the plain-403 half directly and
    # the ALIVE half through the stage.
    ctx = StageContext(state=state, store=store, gate=ScopeGate(state.scope),
                       limiter=HostRateLimiter(rps_per_host=50,
                                               global_rps=100),
                       budget=Budget(state.budgets), tools=None,
                       env=Environment(), workdir=tmp_path, fetcher=fetcher,
                       tool_binaries={"httpx": "", "subzy": ""})
    LivenessStage().run(ctx)
    ok = state.hosts["ok.example.com"]
    assert ok.state is AssetState.ALIVE
    assert ok.challenge is not None
    assert ok.challenge.classification == "possible"
    cdn = state.hosts["cdn.example.com"]
    assert cdn.state is AssetState.HTTP_ERROR


def test_point8_probe_preserves_explicit_port_scheme(tmp_path):
    # Regression: rewriting http://host:8080 to https broke the probe;
    # the failure was masked by spec-declared auth before point 8.
    fetcher = FakeFetcher({
        "http://app.example.com:8080/api/v1/users":
            ('{"items": []}', "application/json", 200, {}),
    })
    ctx = api_ctx(tmp_path, fetcher=fetcher,
                  profile=ScanProfile(max_spec_probes_per_host=0))
    seed_endpoint(ctx, 'fetch("http://app.example.com:8080/api/v1/users");')
    ApiDiscoveryStage().run(ctx)
    endpoint = ctx.state.endpoints[
        "GET http://app.example.com:8080/api/v1/users"]
    assert endpoint.probe_status == "probed"
    assert endpoint.auth_evidence == "unauthenticated_success"
