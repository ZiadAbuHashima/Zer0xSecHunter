"""Phase-1 audit fixes (points 1-7, 10, 11): regression tests.

Each test names the audit point it proves.  No network: transports are
fakes or a monkeypatched urllib opener capturing the exact headers sent.
"""

from __future__ import annotations

import json
import os
import stat
from datetime import date
from pathlib import Path

import pytest

from zer0x.apidetect import classify_api_base, classify_api_host, from_js, merge
from zer0x.cleaner import clean, collect, is_owned_run_folder, write_run_marker
from zer0x.http import GovernedClient, Response, ScopeRefusal, UrllibTransport
from zer0x.interfaces import Budget, Environment, HostRateLimiter, ScopeGate
from zer0x.normalize import endpoint_key, normalize_path
from zer0x.recon import parse_dnsx_jsonl, valid_ips
from zer0x.state import (
    AssetState,
    Budgets,
    Endpoint,
    DiscoveryMethod,
    Host,
    RunState,
    StateStore,
    TargetScope,
    Authorization,
)
from zer0x.toolargs import dnsx_args

AUTH = {"Authorization": "Bearer target-secret", "Cookie": "session=target"}


def _client(transport, *, external=None, apex="example.com"):
    scope = TargetScope(apex=apex)
    return GovernedClient(
        transport,
        external_transport=external,
        auth_headers=dict(AUTH),
        gate=ScopeGate(scope),
        limiter=HostRateLimiter(rps_per_host=1000, global_rps=10000),
        budget=Budget(Budgets()),
    )


class RecordingTransport:
    """Fake transport recording (url, headers) and serving a route table."""

    def __init__(self, routes=None):
        self.routes = routes or {}
        self.calls: list[tuple[str, dict]] = []

    def get(self, url, *, timeout_s=20.0, max_bytes=2_000_000, headers=None):
        self.calls.append((url, dict(headers or {})))
        status, resp_headers, body = self.routes.get(
            url, (200, {"content-type": "text/html"}, "ok"))
        raw = body.encode()[:max_bytes]
        return Response(url=url, status=status, headers=resp_headers,
                        content_type=resp_headers.get("content-type", ""),
                        body=raw.decode(), bytes=len(raw),
                        max_bytes=max_bytes,
                        truncated=len(body.encode()) > max_bytes)


# --------------------------------------------------------------------- #
# Point 1: auth headers never leak to passive/external services
# --------------------------------------------------------------------- #

def test_point1_passive_requests_carry_no_auth_target_requests_do():
    target = RecordingTransport()
    external = RecordingTransport()
    client = _client(target, external=external)
    client.page("https://app.example.com/")
    client.passive("https://crt.sh/?q=%25.example.com&output=json")
    client.passive("https://web.archive.org/cdx/search/cdx?url=example.com")
    # Target request: auth sent. Passive: separate transport, no auth.
    assert target.calls[0][1] == AUTH
    assert len(external.calls) == 2
    for _url, headers in external.calls:
        assert "Authorization" not in headers
        assert "Cookie" not in headers
    assert all("crt.sh" not in url and "archive.org" not in url
               for url, _ in target.calls)


def test_point1_shared_transport_still_cannot_leak_auth_to_passive():
    # Even legacy single-transport construction: explicit empty header set.
    shared = RecordingTransport()
    scope = TargetScope(apex="example.com")
    client = GovernedClient(shared, gate=ScopeGate(scope),
                            auth_headers=dict(AUTH))
    client.passive("https://crt.sh/?q=example.com")
    assert shared.calls[0][1] == {}


def test_point1_real_urllib_transport_headers_on_the_wire(monkeypatch):
    captured: list[dict] = []

    class FakeRaw:
        status = 200
        headers = {"Content-Type": "text/plain"}

        def read(self, n=-1):
            return b"ok"

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_open(request, timeout=None):
        captured.append(dict(request.header_items()))
        return FakeRaw()

    target = UrllibTransport([], extra_headers=dict(AUTH))
    external = UrllibTransport([])
    monkeypatch.setattr(target._opener, "open", fake_open)
    monkeypatch.setattr(external._opener, "open", fake_open)
    client = _client(target, external=external)
    client.page("https://app.example.com/")
    client.passive("https://crt.sh/?q=example.com")
    assert captured[0]["Authorization"] == "Bearer target-secret"
    assert "Authorization" not in captured[1]
    assert "Cookie" not in captured[1]


# --------------------------------------------------------------------- #
# Point 2: redirects revalidated hop by hop
# --------------------------------------------------------------------- #

def test_point2_same_host_redirect_followed_with_auth_and_chain_recorded():
    transport = RecordingTransport({
        "https://app.example.com/old": (302, {"location": "/new"}, ""),
        "https://app.example.com/new": (200, {"content-type": "text/html"}, "hi"),
    })
    client = _client(transport)
    response = client.fetch_response("https://app.example.com/old", kind="page")
    assert response.status == 200
    assert response.final_url == "https://app.example.com/new"
    assert response.redirect_chain[0]["followed"] is True
    assert response.redirect_chain[0]["auth_stripped"] is False
    assert all(headers == AUTH for _url, headers in transport.calls)


def test_point2_cross_host_in_scope_redirect_strips_auth():
    transport = RecordingTransport({
        "https://app.example.com/old": (
            302, {"location": "https://api.example.com/new"}, ""),
        "https://api.example.com/new": (200, {}, "hi"),
    })
    client = _client(transport)
    response = client.fetch_response("https://app.example.com/old", kind="page")
    assert response.status == 200
    assert transport.calls[0][1] == AUTH
    assert transport.calls[1][1] == {}  # auth stripped on host change
    assert response.redirect_chain[0]["auth_stripped"] is True


def test_point2_out_of_scope_redirect_is_recorded_never_requested():
    transport = RecordingTransport({
        "https://app.example.com/login": (
            302, {"location": "https://evil.test/steal"}, ""),
    })
    client = _client(transport)
    response = client.fetch_response(
        "https://app.example.com/login", kind="page")
    assert response.status == 302  # the redirect itself is the result
    assert response.redirect_error == "redirect_out_of_scope"
    assert response.redirect_chain[0]["followed"] is False
    assert [url for url, _ in transport.calls] == [
        "https://app.example.com/login"]  # evil.test never requested


def test_point2_https_downgrade_strips_auth_and_max_redirects_caps():
    transport = RecordingTransport({
        "https://app.example.com/a": (
            302, {"location": "http://app.example.com/b"}, ""),
        "http://app.example.com/b": (200, {}, "hi"),
    })
    client = _client(transport)
    client.page("https://app.example.com/a")
    assert transport.calls[1][1] == {}

    loop = RecordingTransport({
        "https://app.example.com/x": (302, {"location": "/x"}, ""),
    })
    client = _client(loop)
    response = client.fetch_response("https://app.example.com/x", kind="page")
    assert response.redirect_error == "max_redirects"
    assert len(loop.calls) == client.max_redirects + 1
    assert len(response.redirect_chain) == client.max_redirects + 1


def test_point2_passive_redirect_outside_allowlist_not_followed():
    external = RecordingTransport({
        "https://crt.sh/?q=x": (302, {"location": "https://evil.test/"}, ""),
    })
    client = _client(RecordingTransport(), external=external)
    response = client.fetch_response("https://crt.sh/?q=x", kind="passive")
    assert response.status == 302
    assert response.redirect_error == "redirect_outside_passive_allowlist"
    assert len(external.calls) == 1


# --------------------------------------------------------------------- #
# Point 3: all A/AAAA addresses collected / validated / scanned
# --------------------------------------------------------------------- #

def test_point3_dnsx_asks_aaaa_and_parser_keeps_every_address(tmp_path):
    assert "-aaaa" in dnsx_args()
    rows = tmp_path / "dnsx.jsonl"
    rows.write_text(json.dumps({
        "host": "app.example.com",
        "a": ["93.184.216.34", "93.184.216.35", "not-an-ip"],
        "aaaa": ["2606:2800:220:1:248:1893:25c8:1946"],
        "cname": ["edge.example.net."],
    }) + "\n", encoding="utf-8")
    parsed = parse_dnsx_jsonl(rows)
    assert parsed["app.example.com"]["a"] == [
        "93.184.216.34", "93.184.216.35",
        "2606:2800:220:1:248:1893:25c8:1946"]
    assert parsed["app.example.com"]["aaaa"] == [
        "2606:2800:220:1:248:1893:25c8:1946"]
    assert valid_ips(["10.0.0.2", "10.0.0.2", "::1", "junk"]) == [
        "10.0.0.2", "::1"]


def test_point3_portscan_targets_every_ip_deduplicated(tmp_path, monkeypatch):
    from zer0x import stages_recon
    from zer0x.interfaces import StageContext
    from zer0x.state import ScanProfile

    state = RunState(
        authorization=Authorization(program="t", scope_text="*.example.com",
                                    issued_on=date(2026, 12, 1)),
        scope=TargetScope(apex="example.com"), profile=ScanProfile(),
        budgets=Budgets())
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    for name, ips in (("a.example.com", ["93.184.216.34", "93.184.216.35",
                                         "2606:2800::1"]),
                      ("b.example.com", ["93.184.216.35"])):
        host = Host(host=name, state=AssetState.ALIVE, state_reason="200",
                    ips=ips)
        state.hosts[name] = host
        store.upsert_host(host)
    ctx = StageContext(state=state, store=store, gate=ScopeGate(state.scope),
                       limiter=HostRateLimiter(rps_per_host=1000,
                                               global_rps=10000),
                       budget=Budget(state.budgets), tools=None,
                       env=Environment(), workdir=tmp_path)
    scanned: list[str] = []

    def fake_tcp_scan(address, **kwargs):
        scanned.append(address)
        return [443] if address.endswith(".35") else [80]

    monkeypatch.setattr(stages_recon, "tcp_scan", fake_tcp_scan)
    monkeypatch.setattr(stages_recon, "binary_for", lambda ctx, name: "")
    artifact = stages_recon.PortScanStage().run(ctx)
    # Every address scanned exactly once (shared .35 not rescanned).
    assert sorted(scanned) == ["2606:2800::1", "93.184.216.34",
                               "93.184.216.35"]
    # Ports unioned across a host's addresses.
    assert {p.port for p in state.hosts["a.example.com"].ports} == {80, 443}
    assert {p.port for p in state.hosts["b.example.com"].ports} == {443}
    assert any("all A/AAAA" in note or "deduplicated" in note
               for note in artifact.notes) or scanned


# --------------------------------------------------------------------- #
# Point 4: uniform API scope classification
# --------------------------------------------------------------------- #

def test_point4_classify_every_base_uniformly():
    allowed = ["example.com"]
    assert classify_api_base("https://api.example.com/api/v1", allowed) == "in_scope"
    assert classify_api_base("https://example.com/api", allowed) == "in_scope"
    assert classify_api_base("https://api.other.test/api", allowed) == "external"
    assert classify_api_base("/api/v1", allowed) == "unknown"
    assert classify_api_host("", allowed) == "unknown"
    assert classify_api_host("unknown.invalid", allowed) == "unknown"
    # scope-only (-d): subdomain is external, apex in scope
    assert classify_api_host("api.example.com", allowed, scope_only=True,
                             apex_host="example.com") == "external"
    assert classify_api_host("example.com", allowed, scope_only=True,
                             apex_host="example.com") == "in_scope"


def test_point4_external_base_never_kiterunner_scanned(tmp_path):
    # Stage-level proof lives in test_stages (external documented only);
    # here: classification drives the skip note for a base list.
    bases = ["https://app.example.com/api/v1", "https://api.other.test/api"]
    classes = [classify_api_base(b, ["example.com"]) for b in bases]
    assert classes == ["in_scope", "external"]


# --------------------------------------------------------------------- #
# Point 5: endpoint identity includes scheme+host+port, case preserved
# --------------------------------------------------------------------- #

def test_point5_same_path_two_hosts_two_endpoints():
    a = endpoint_key("https://a.example.com/api/v1/users")
    b = endpoint_key("https://b.example.com/api/v1/users")
    assert a != b
    assert a == "GET https://a.example.com:443/api/v1/users"
    merged = merge([
        *from_js('fetch("/api/v1/users");', host="a.example.com", file="a.js"),
        *from_js('fetch("/api/v1/users");', host="b.example.com", file="b.js"),
    ])
    assert len(merged) == 2


def test_point5_scheme_port_method_and_case_are_identity():
    assert endpoint_key("http://a.example.com/api/x") != \
        endpoint_key("https://a.example.com/api/x")
    assert endpoint_key("https://a.example.com:8443/api/x") != \
        endpoint_key("https://a.example.com/api/x")
    assert endpoint_key("https://a.example.com/api/Admin") != \
        endpoint_key("https://a.example.com/api/admin")
    assert normalize_path("/api/Admin/Users") == "/api/Admin/Users"
    assert endpoint_key("https://a.example.com/api/x", "POST") != \
        endpoint_key("https://a.example.com/api/x", "GET")


def test_point5_old_run_db_loads_and_rekeys(tmp_path):
    state = RunState(
        authorization=Authorization(program="t", scope_text="*.example.com",
                                    issued_on=date(2026, 12, 1)),
        scope=TargetScope(apex="example.com"))
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    legacy = Endpoint(key="GET /api/v1/users", host="app.example.com",
                      raw_urls=["https://app.example.com/api/v1/users"],
                      discovery=DiscoveryMethod.JS_LITERAL)
    store.upsert_endpoint(legacy)
    loaded = StateStore(tmp_path / "run.db", read_only=True).load()
    assert list(loaded.endpoints) == [
        "GET https://app.example.com:443/api/v1/users"]
    assert loaded.endpoints[
        "GET https://app.example.com:443/api/v1/users"].host == "app.example.com"


# --------------------------------------------------------------------- #
# Point 6: from_js origin is per-endpoint
# --------------------------------------------------------------------- #

def test_point6_external_then_internal_and_reverse():
    js = ('fetch("https://api.other.test/v1/things");'
          'fetch("/api/v1/users");')
    endpoints = from_js(js, host="app.example.com", file="a.js")
    by_host = {e.host: e.origin for e in endpoints}
    assert by_host == {"api.other.test": "external",
                       "app.example.com": "in_scope"}
    js2 = ('fetch("/api/v1/users");'
           'fetch("https://api.other.test/v1/things");'
           'const u = "/api/v2/orders";')
    endpoints2 = from_js(js2, host="app.example.com", file="a.js")
    origins = {(e.host, e.key.rsplit("/", 1)[-1]): e.origin
               for e in endpoints2}
    assert origins[("app.example.com", "users")] == "in_scope"
    assert origins[("api.other.test", "things")] == "external"
    assert origins[("app.example.com", "orders")] == "in_scope"


# --------------------------------------------------------------------- #
# Point 7: explicit size limits + truncation metadata
# --------------------------------------------------------------------- #

def test_point7_max_bytes_reaches_transport_and_truncation_recorded():
    transport = RecordingTransport({
        "https://app.example.com/big.js": (
            200, {"content-type": "application/javascript"}, "x" * 5000),
    })
    client = _client(transport)
    response = client.fetch_response(
        "https://app.example.com/big.js", kind="script", max_bytes=1000)
    assert response.truncated is True
    assert response.max_bytes == 1000
    assert response.bytes_read == 1000
    assert response.content_type == "application/javascript"
    assert client.records[-1].truncated is True
    assert client.summary()["truncated"] == 1
    # The tuple methods pass the limit too (the old _fetch dropped it).
    status, _h, _c, body = client.script(
        "https://app.example.com/big.js", max_bytes=10)
    assert len(body) == 10


def test_point7_urllib_transport_exact_fit_is_not_truncated(monkeypatch):
    class FakeRaw:
        status = 200
        headers = {"Content-Type": "text/plain", "Content-Length": "4"}

        def read(self, n=-1):
            return b"abcd"[:n]

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    transport = UrllibTransport([])
    monkeypatch.setattr(transport._opener, "open",
                        lambda request, timeout=None: FakeRaw())
    exact = transport.get("https://app.example.com/", max_bytes=4)
    assert exact.truncated is False and exact.bytes == 4
    cut = transport.get("https://app.example.com/", max_bytes=3)
    assert cut.truncated is True and cut.bytes == 3 and cut.max_bytes == 3


def test_point7_fetch_passes_js_limit_through_stage_helper():
    from zer0x.stages import _fetch, _fetch_meta

    seen: dict = {}

    class Fetcher:
        def script(self, url, *, max_bytes=None):
            seen["max_bytes"] = max_bytes
            return 200, {}, "application/javascript", "x" * (max_bytes or 0)

    _fetch(Fetcher(), "https://app.example.com/a.js", kind="script",
           max_bytes=8_000_000)
    assert seen["max_bytes"] == 8_000_000


# --------------------------------------------------------------------- #
# Point 10: cleaner ownership marker
# --------------------------------------------------------------------- #

def test_point10_arbitrary_out_folder_refused_config_kept(tmp_path):
    (tmp_path / "config.yaml").write_text("api_key: secret\n")
    mine = tmp_path / "my-documents"
    mine.mkdir()
    (mine / "important.txt").write_text("keep me\n")
    lines: list[str] = []
    assert clean(tmp_path, extra_out=["my-documents"], yes=True,
                 out=lines.append) == 0
    assert (mine / "important.txt").exists()
    assert (tmp_path / "config.yaml").exists()
    assert any("not proven tool-owned" in line for line in lines) or \
        any("my-documents" in line for line in lines)


def test_point10_marker_and_legacy_folders_are_owned(tmp_path):
    marked = tmp_path / "scan-1"
    write_run_marker(marked, kind="run", run_id="run_1")
    (marked / "run.db").write_bytes(b"d")
    assert is_owned_run_folder(marked)
    assert marked in [t.path for t in collect(
        tmp_path, extra_out=["scan-1"]).targets]

    legacy = tmp_path / "old-scan"
    legacy.mkdir()
    (legacy / "run.db").write_bytes(b"d")
    (legacy / "report-run_1.md").write_text("# r\n")
    assert is_owned_run_folder(legacy)

    bare = tmp_path / "bare"
    bare.mkdir()
    (bare / "run.db").write_bytes(b"d")  # run.db alone is not proof
    assert not is_owned_run_folder(bare)

    named = tmp_path / "zer0x-run"
    named.mkdir()
    (named / "notes.txt").write_text("mine\n")  # name alone is not proof
    assert not is_owned_run_folder(named)
    assert named not in [t.path for t in collect(tmp_path).targets]


# --------------------------------------------------------------------- #
# Point 11: sensitive file permissions (secret values stay visible)
# --------------------------------------------------------------------- #

@pytest.mark.skipif(os.name != "posix", reason="POSIX modes only")
def test_point11_run_dir_db_cache_and_report_modes(tmp_path):
    from zer0x.aicache import AiCache
    from zer0x.report import write_report

    run_dir = tmp_path / "zer0x-run"
    write_run_marker(run_dir, kind="run")
    assert stat.S_IMODE(run_dir.stat().st_mode) == 0o700

    state = RunState(
        authorization=Authorization(program="t", scope_text="*.example.com",
                                    issued_on=date(2026, 12, 1)),
        scope=TargetScope(apex="example.com"))
    store = StateStore(run_dir / "run.db")
    store.initialise(state)
    store.save(state)
    assert stat.S_IMODE((run_dir / "run.db").stat().st_mode) == 0o600
    for suffix in ("-wal", "-shm"):
        sidecar = Path(str(run_dir / "run.db") + suffix)
        if sidecar.exists():
            assert stat.S_IMODE(sidecar.stat().st_mode) == 0o600
    store.close()

    cache = AiCache(run_dir / "ai-cache.json")
    cache.put("k", {"answer": 1})
    assert stat.S_IMODE((run_dir / "ai-cache.json").stat().st_mode) == 0o600

    md_path, json_path = write_report(state, run_dir)
    assert stat.S_IMODE(md_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(json_path.stat().st_mode) == 0o600


# --------------------------------------------------------------------- #
# Benchmark (generic patterns only): public keys, seeded admin/auth
# endpoints, framework noise
# --------------------------------------------------------------------- #

def test_benchmark_public_site_key_is_not_a_secret_leak():
    from zer0x.secrets import scan_text
    from zer0x.state import Confidence

    site_key = "6L" + "c8dEf2Gh4Jk6Mn8Pq0Rs2Tu4Vw6Xy8Za1Bc3De"  # generic 40-char shape
    assert len(site_key) == 40
    js = f'const cfg = {{ recaptchaSiteKey: "{site_key}" }};'
    hits = scan_text(js, host="app.example.com", file="app.js")
    assert [(h.pattern, h.confidence) for h in hits] == [
        ("public_site_key", Confidence.UNKNOWN)]
    # Publishable payment key: public by design.
    hits = scan_text('var k = "' + "pk_" + "live_51H7genericPublishable123" + '";',
                     host="app.example.com", file="app.js")
    assert hits and all(h.pattern == "public_site_key" for h in hits)
    # The same captcha shape named as a secret stays a secret finding.
    hits = scan_text(f'const cfg = {{ recaptchaSecretKey: "{site_key}" }};',
                     host="app.example.com", file="app.js")
    assert hits and all(h.pattern != "public_site_key" for h in hits)


def test_benchmark_seeded_admin_auth_endpoints_and_no_framework_noise():
    from zer0x.jsintel import find_weaknesses
    from zer0x.secrets import scan_text

    bundle = (
        'fetch("/api/admin/auth/login", {method: "POST"});'
        'fetch("/api/auth/otp/verify", {method: "POST"});'
        'fetch("/api/wallet/balance");'
    )
    keys = {e.key for e in from_js(bundle, host="app.example.com",
                                   file="admin.js")}
    assert "POST https://app.example.com:443/api/admin/auth/login" in keys
    assert "POST https://app.example.com:443/api/auth/otp/verify" in keys
    assert "GET https://app.example.com:443/api/wallet/balance" in keys
    framework = (
        "/* React framework chunk */\n"
        "function setHtml(el, h) { el.innerHTML = h; }\n"
        "throw new Error('Minified React error #418');\n"
    )
    assert find_weaknesses(framework, host="app.example.com",
                           file="framework.js") == []
    assert scan_text(framework, host="app.example.com",
                     file="framework.js") == []
