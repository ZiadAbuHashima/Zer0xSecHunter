"""Deterministic security-checks phase: admin/auth/OTP/rate-limit/CSP/
source-map/exposed-file checks on discovered surfaces.

Generic fixtures only. The honesty contract under test: confirmed =
evidence observed, VERIFY = signal needing authorised server-side
confirmation (never a claimed vulnerability), positive control =
protection actually observed, not checked = stated as such. No
credential guessing, no account probing, no OTP requests.
"""

from datetime import date

from zer0x.checks import (
    admin_dictionary_signals,
    check_admin_dictionary,
    check_admin_page,
    dictionary_is_disclosure,
    exposed_file_signature,
    finalise_auth_otp_checks,
    finalise_rate_limit_checks,
    record_exposed_file_result,
    record_js_auth_otp_signals,
    record_source_map_result,
    source_map_url,
)
from zer0x.correlate import build_findings
from zer0x.discovery import check_security_headers
from zer0x.report import build_payload, render_markdown
from zer0x.state import (
    AssetState,
    Authorization,
    Confidence,
    DiscoveryMethod,
    Endpoint,
    Host,
    HttpFingerprint,
    RunState,
    Secret,
    SecretKind,
    StateStore,
    TargetScope,
)

HOST = "app.example.com"


def make_state(tmp_path=None):
    state = RunState(
        authorization=Authorization(
            program="example", scope_text="*.example.com",
            issued_on=date(2026, 12, 1)),
        scope=TargetScope(apex="example.com"),
    )
    state.hosts[HOST] = Host(
        host=HOST, state=AssetState.ALIVE, state_reason="answered 200",
        http=HttpFingerprint(url=f"https://{HOST}/", status_code=200))
    store = None
    if tmp_path is not None:
        store = StateStore(tmp_path / "run.db")
        store.initialise(state)
        store.upsert_host(state.hosts[HOST])
    return state, store


def endpoint(path, method="POST"):
    return Endpoint(
        key=f"{method} https://{HOST}:443{path}", host=HOST,
        method=method, discovery=DiscoveryMethod.JS_LITERAL)


def kinds(state):
    return {(c.kind, c.status) for c in state.security_checks}


# -- 5. CSP / security headers ------------------------------------------- #


def test_csp_unsafe_inline_and_wildcard_are_weak_with_evidence():
    issue = check_security_headers(
        {"content-security-policy":
         "default-src 'self'; script-src 'unsafe-inline' 'unsafe-eval' *; "
         "frame-ancestors 'none'",
         "strict-transport-security": "max-age=100",
         "x-content-type-options": "sniff",
         "referrer-policy": "unsafe-url",
         "set-cookie": "session=abc; Path=/"},
        host=HOST, url=f"https://{HOST}/")
    weak = " ".join(issue.weak_headers)
    assert "script-src allows 'unsafe-inline'" in weak
    assert "script-src allows 'unsafe-eval'" in weak
    assert "wildcard" in weak
    assert "max-age=100" in weak
    assert not issue.clean
    # Frame protection via CSP frame-ancestors: XFO is not "missing".
    assert "x-frame-options" not in issue.missing_headers
    assert any("frame-ancestors" in p for p in issue.present_headers)
    assert issue.insecure_cookies == ["session: missing secure,httponly,samesite"]
    assert "abc" not in str(issue.cookie_checks)


def test_strong_headers_are_clean_and_positive():
    issue = check_security_headers(
        {"strict-transport-security": "max-age=31536000; includeSubDomains",
         "content-security-policy":
         "default-src 'self'; script-src 'nonce-abc' 'strict-dynamic'; "
         "frame-ancestors 'none'; object-src 'none'",
         "x-frame-options": "DENY",
         "x-content-type-options": "nosniff",
         "referrer-policy": "no-referrer",
         "permissions-policy": "geolocation=()",
         "set-cookie": "session=abc; Secure; HttpOnly; SameSite=Lax"},
        host=HOST, url=f"https://{HOST}/")
    assert issue.clean
    assert len(issue.present_headers) == 6


# -- 1. Admin surface + dictionary --------------------------------------- #


def test_admin_auth_routes_alone_are_not_a_dictionary_disclosure():
    signals = admin_dictionary_signals(
        'fetch("/api/admin/auth/login");fetch("/api/admin/auth/verify");'
        'fetch("/api/admin/auth/resend")')
    assert not dictionary_is_disclosure(signals)


def test_admin_dictionary_disclosure_is_confirmed(tmp_path):
    state, store = make_state(tmp_path)
    body = ('{"nav":["Audit log","Blacklist","Disputes","Withdrawals",'
            '"KYC","Promo codes"],"routes":["/admin/users","/admin/roles"]}')
    assert check_admin_dictionary(
        state, store, host=HOST, source=f"https://{HOST}/admin/login",
        text=body)
    assert ("admin_dictionary_disclosure", "confirmed") in kinds(state)
    findings = build_findings(state)
    finding = next(f for f in findings
                   if f.category == "admin_dictionary_disclosure")
    assert finding.status == "confirmed"
    assert finding.severity in ("low", "medium")
    assert finding.impact and finding.recommendation


def test_public_admin_login_is_info_not_a_finding(tmp_path):
    state, store = make_state(tmp_path)
    check_admin_page(
        state, store, host=HOST, url=f"https://{HOST}/admin/login",
        status=200,
        body="<title>Admin panel</title><form>"
             "<input type='password'></form>")
    assert ("admin_login_public", "info") in kinds(state)
    check = next(c for c in state.security_checks
                 if c.kind == "admin_login_public")
    assert any("title: Admin panel" in e for e in check.evidence)
    assert any("login form present" in e for e in check.evidence)
    assert not [f for f in build_findings(state)
                if f.category == "admin_login_public"]


def test_admin_auth_required_is_positive_control(tmp_path):
    state, store = make_state(tmp_path)
    check_admin_page(
        state, store, host=HOST, url=f"https://{HOST}/admin",
        status=401, body="<title>Sign in</title>")
    assert ("admin_auth_required", "positive_control") in kinds(state)


# -- 2. Username enumeration surface ------------------------------------- #


def test_distinct_auth_errors_are_verify_never_confirmed(tmp_path):
    state, store = make_state(tmp_path)
    record_js_auth_otp_signals(
        state, store, host=HOST, source="app.js",
        text='"Username is already taken"; "Incorrect password"')
    finalise_auth_otp_checks(state, store, [
        endpoint("/api/auth/login"), endpoint("/api/auth/check-username")])
    assert ("username_enumeration_surface", "verify") in kinds(state)
    findings = [f for f in build_findings(state)
                if f.category == "username_enumeration_surface"]
    assert len(findings) == 1  # signal folded, not double-counted
    assert findings[0].status == "verify"
    assert findings[0].confidence is not Confidence.CONFIRMED
    assert "not probed" in " ".join(findings[0].evidence)


def test_generic_auth_errors_are_positive_control(tmp_path):
    state, store = make_state(tmp_path)
    record_js_auth_otp_signals(
        state, store, host=HOST, source="app.js",
        text='"Invalid username or password"')
    finalise_auth_otp_checks(state, store, [endpoint("/api/auth/login")])
    assert ("auth_generic_errors", "positive_control") in kinds(state)
    assert ("username_enumeration_surface", "verify") not in kinds(state)


# -- 3. OTP policy -------------------------------------------------------- #


def test_otp_short_fallback_is_verify_medium(tmp_path):
    state, store = make_state(tmp_path)
    record_js_auth_otp_signals(
        state, store, host=HOST, source="admin.js",
        text="length: r.otp_length > 0 ? r.otp_length : 4; "
             "resend_after: 30; otp_attempts_exceeded")
    finalise_auth_otp_checks(state, store, [endpoint("/api/auth/otp/verify")])
    check = next(c for c in state.security_checks if c.kind == "otp_policy")
    assert check.status == "verify"
    assert check.severity == "medium"
    assert any("no OTP request sent" in e for e in check.evidence)


def test_otp_policy_unknown_is_verify_info_not_vulnerable(tmp_path):
    state, store = make_state(tmp_path)
    finalise_auth_otp_checks(state, store, [endpoint("/api/auth/otp/verify")])
    check = next(c for c in state.security_checks if c.kind == "otp_policy")
    assert (check.status, check.severity) == ("verify", "info")
    assert any("policy unknown" in e for e in check.evidence)


def test_otp_controls_signalled_are_positive(tmp_path):
    state, store = make_state(tmp_path)
    record_js_auth_otp_signals(
        state, store, host=HOST, source="app.js",
        text="otp_length: 6; resend_after: 30; max_attempts: 5")
    finalise_auth_otp_checks(state, store, [endpoint("/api/auth/otp/verify")])
    assert ("otp_policy_controls", "positive_control") in kinds(state)


# -- 4. Rate-limit signals ------------------------------------------------ #


def test_rate_limit_headers_are_positive_control(tmp_path):
    state, store = make_state(tmp_path)
    finalise_rate_limit_checks(state, store, [
        (HOST, f"GET https://{HOST}:443/api/users", 200,
         {"x-ratelimit-limit": "100", "retry-after": "5"}, True)])
    assert ("rate_limit_controls", "positive_control") in kinds(state)


def test_no_rate_limit_signal_is_verify_wording(tmp_path):
    state, store = make_state(tmp_path)
    finalise_rate_limit_checks(state, store, [
        (HOST, f"GET https://{HOST}:443/api/users", 200, {}, True)])
    check = next(c for c in state.security_checks
                 if c.kind == "rate_limit_signal_absent")
    assert check.status == "verify"
    assert "No rate-limit signal observed" in check.title
    assert "no rate limiting" not in check.title.lower()


def test_rate_limit_not_checked_without_public_probe(tmp_path):
    state, store = make_state(tmp_path)
    finalise_rate_limit_checks(state, store, [
        (HOST, f"GET https://{HOST}:443/api/me", 401, {}, False)])
    check = next(c for c in state.security_checks
                 if c.kind == "rate_limit_signal_absent")
    assert check.status == "not_checked"
    assert check.checked is False


# -- 6. Source maps ------------------------------------------------------- #


def test_source_map_exposed_with_sources_sample(tmp_path):
    state, store = make_state(tmp_path)
    url, declared = source_map_url(
        f"https://{HOST}/static/app.js",
        "x();\n//# sourceMappingURL=app.js.map")
    assert declared and url.endswith("/static/app.js.map")
    record_source_map_result(
        state, store, host=HOST, bundle_url=f"https://{HOST}/static/app.js",
        map_url=url, declared=True, status=200,
        body='{"version":3,"sources":["../src/app.ts"],"mappings":"AAAA",'
             '"sourcesContent":["secret source"]}', size=120)
    check = next(c for c in state.security_checks
                 if c.kind == "source_map_exposed")
    assert check.status == "confirmed"
    assert any("sources: 1" in e for e in check.evidence)
    assert "secret source" not in str(check.evidence)


def test_source_map_404_positive_and_fallback_verify(tmp_path):
    state, store = make_state(tmp_path)
    record_source_map_result(
        state, store, host=HOST, bundle_url=f"https://{HOST}/a.js",
        map_url=f"https://{HOST}/a.js.map", declared=False, status=404,
        body="not found")
    record_source_map_result(
        state, store, host=HOST, bundle_url=f"https://{HOST}/b.js",
        map_url=f"https://{HOST}/b.js.map", declared=False, status=200,
        body="<html>spa fallback</html>")
    assert ("source_map_absent", "positive_control") in kinds(state)
    assert ("source_map_exposed", "verify") in kinds(state)


# -- 7. Exposed files ----------------------------------------------------- #


def test_exposed_env_confirmed_signature_without_storing_body(tmp_path):
    state, store = make_state(tmp_path)
    record_exposed_file_result(
        state, store, host=HOST, url=f"https://{HOST}/.env", path="/.env",
        status=200, body="APP_KEY=supersecretvalue\nDB_PASS=hunter2value\n",
        content_type="text/plain", size=44)
    check = next(c for c in state.security_checks if c.kind == "exposed_file")
    assert (check.status, check.severity) == ("confirmed", "high")
    assert "supersecretvalue" not in str(check.evidence)
    assert "hunter2value" not in str(check.evidence)
    assert any("values not stored" in e for e in check.evidence)


def test_exposed_file_404_positive_and_spa_fallback_verify(tmp_path):
    state, store = make_state(tmp_path)
    record_exposed_file_result(
        state, store, host=HOST, url=f"https://{HOST}/.env", path="/.env",
        status=404, body="not found")
    record_exposed_file_result(
        state, store, host=HOST, url=f"https://{HOST}/backup.zip",
        path="/backup.zip", status=200, body="<html>spa</html>")
    assert ("exposed_file_absent", "positive_control") in kinds(state)
    assert ("exposed_file_possible", "verify") in kinds(state)
    assert exposed_file_signature("/.git/config",
                                  "[core]\nrepositoryformatversion = 0")
    assert not exposed_file_signature("/.env", "<html>hello</html>")


# -- 8/9/10. Report: public keys, positive controls, grouping ------------ #


def test_public_key_in_evidence_table_not_counted_as_leak(tmp_path):
    state, _store = make_state(tmp_path)
    state.secrets.append(Secret(
        host=HOST, file="app.js", line=3, kind=SecretKind.API_KEY,
        pattern="public_site_key", value="6L" + "fixtureSiteKeyAlphaBetaGammaDelta_9876",
        confidence=Confidence.UNKNOWN, validated_by=["public_identifier"]))
    payload = build_payload(state)
    assert payload["totals"]["secrets"] == 0
    assert payload["totals"]["public_site_keys"] == 1
    assert any(c["kind"] == "public_by_design_keys"
               for c in payload["positive_controls"])
    markdown = render_markdown(state, payload)
    assert "public by design" in markdown
    assert "6L" + "fixtureSiteKeyAlphaBetaGammaDelta_9876" in markdown
    assert not [f for f in build_findings(state)
                if f.category.startswith("secret_")]


def test_report_groups_confirmed_verify_and_states_not_checked(tmp_path):
    state, store = make_state(tmp_path)
    check_admin_dictionary(
        state, store, host=HOST, source="page",
        text='"Audit log" "Blacklist" "Disputes" "Withdrawals" "KYC" '
             '"Promo codes"')
    finalise_rate_limit_checks(state, store, [
        (HOST, f"GET https://{HOST}:443/api/users", 200, {}, True)])
    state.findings = build_findings(state)
    payload = build_payload(state)
    markdown = render_markdown(state, payload)
    assert "### Confirmed findings" in markdown
    assert "### VERIFY items" in markdown
    assert "### Positive controls observed" in markdown
    assert "### Deterministic security checks" in markdown
    assert "Not checked:" in markdown
    assert "source maps" in markdown.split("Not checked:")[1].split("\n")[0]
    for finding in payload["findings"]:
        assert finding["severity"] and finding["status"]
        assert finding["impact"] and finding["recommendation"]


def test_checks_persist_through_store(tmp_path):
    state, store = make_state(tmp_path)
    record_exposed_file_result(
        state, store, host=HOST, url=f"https://{HOST}/.env", path="/.env",
        status=404, body="")
    store.save(state)
    loaded = store.load()
    assert ("exposed_file_absent", "positive_control") in kinds(loaded)


# -- Stage integration ---------------------------------------------------- #


class _Fetcher:
    def __init__(self, pages):
        self.pages = pages
        self.requests = []

    def get(self, url, *, max_bytes=2_000_000):
        self.requests.append(url)
        body, ctype, status, headers = self.pages.get(
            url, ("", "text/html", 404, {}))
        return status, headers, ctype, body[:max_bytes]


class _Tools:
    def __init__(self, tmp_path):
        self.tmp_path = tmp_path
        self.calls = []

    def run(self, argv, *, host=None, timeout_s=120.0, group=None):
        from zer0x.interfaces import ToolResult

        self.calls.append(list(argv))
        path = self.tmp_path / f"katana-{len(self.calls)}.jsonl"
        path.write_text("", encoding="utf-8")
        return ToolResult(argv=list(argv), exit_code=0,
                          stdout_path=str(path), parsed_ok=True)


def _ctx(tmp_path, fetcher):
    from zer0x.interfaces import (
        Budget, Environment, HostRateLimiter, ScopeGate, StageContext,
    )

    state, store = make_state(tmp_path)
    ctx = StageContext(
        state=state, store=store, gate=ScopeGate(state.scope),
        limiter=HostRateLimiter(rps_per_host=50, global_rps=100),
        budget=Budget(state.budgets), tools=_Tools(tmp_path),
        env=Environment(), workdir=tmp_path, fetcher=fetcher)
    return ctx


def test_crawl_stage_runs_header_and_exposed_file_checks(tmp_path):
    from zer0x.stages import CrawlStage

    pages = {
        f"https://{HOST}/": (
            "<html><title>App</title></html>", "text/html", 200,
            {"content-security-policy":
             "default-src 'self'; script-src 'unsafe-inline'"}),
        f"https://{HOST}/.env": (
            "APP_KEY=supersecretvalue\nDB_PASS=hunter2value\n",
            "text/plain", 200, {}),
        f"https://{HOST}/admin/login": (
            "<title>Admin panel</title><form>"
            "<input type='password'></form>"
            '"Audit log" "Blacklist" "Disputes" "Withdrawals" "KYC" '
            '"Promo codes"', "text/html", 200, {}),
    }
    ctx = _ctx(tmp_path, _Fetcher(pages))
    CrawlStage().run(ctx)
    state = ctx.state
    assert ("exposed_file", "confirmed") in kinds(state)
    assert ("admin_dictionary_disclosure", "confirmed") in kinds(state)
    assert ("admin_login_public", "info") in kinds(state)
    assert state.header_checks and state.header_checks[0].weak_headers
    assert "supersecretvalue" not in str(
        [c.evidence for c in state.security_checks])


def test_checkpoint_skip_of_crawl_skips_exposed_file_probes(tmp_path):
    from zer0x.interfaces import ManualCheckpoint, PipelineRunner
    from zer0x.stages import CrawlStage
    from zer0x.state import PipelineStage

    fetcher = _Fetcher({})
    ctx = _ctx(tmp_path, fetcher)
    runner = PipelineRunner(
        store=ctx.store, ctx=ctx, stages=[CrawlStage()],
        checkpoint=ManualCheckpoint({PipelineStage.CRAWL: "skip"}))
    runner.run()
    assert fetcher.requests == []
    assert ctx.state.security_checks == []


def test_js_stage_checks_source_map_and_signals(tmp_path):
    from zer0x.crawl import js_record
    from zer0x.stages import JsAnalysisStage

    bundle = f"https://{HOST}/static/app.js"
    pages = {
        bundle: ('fetch("/api/auth/otp/verify",{method:"POST"});'
                 '"Username is already taken"; "Incorrect password";'
                 "otp_length: 4;"
                 "\n//# sourceMappingURL=app.js.map",
                 "application/javascript", 200, {}),
        f"https://{HOST}/static/app.js.map": (
            '{"version":3,"sources":["../src/app.ts"],"mappings":"AAAA"}',
            "application/json", 200, {}),
        f"https://{HOST}/": ("<html></html>", "text/html", 200, {}),
    }
    ctx = _ctx(tmp_path, _Fetcher(pages))
    ctx.state.js_assets[bundle] = js_record(bundle, host=HOST)
    ctx.store.upsert_js_asset(ctx.state.js_assets[bundle])
    JsAnalysisStage().run(ctx)
    assert ("source_map_exposed", "confirmed") in kinds(ctx.state)
    assert ("auth_error_signals", "verify") in kinds(ctx.state)
    assert ("otp_policy_signals", "verify") in kinds(ctx.state)
