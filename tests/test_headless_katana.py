"""WAF/bot block -> katana headless (-hl -no-sandbox), -jc always.

Operator solution: when Akamai/Cloudflare/any bot protection blocks
the plain crawler, katana runs headless. Flags verified against
katana's documented HEADLESS set (-hl/-headless, -nos/-no-sandbox).
Normal katana stays proven-alive only; headless is one bounded
attempt per blocked host, run-wide cap, concurrency 1, no time
limit, exact dedup. Failure is reported blocked, honestly.
"""

import json
from datetime import date

from zer0x.crawl import MODE_HEADLESS, MODE_HTTP, MODE_SKIP, plan_host
from zer0x.interfaces import (
    Budget, Environment, HostRateLimiter, ScopeGate, StageContext,
    ToolResult,
)
from zer0x.stages import CrawlStage
from zer0x.state import (
    AssetState, Authorization, Budgets, ChallengeProvider,
    ChallengeRecord, Host, HttpFingerprint, RunState, ScanProfile,
    StateStore, TargetScope,
)
from zer0x.toolargs import katana_args, katana_headless_args


def test_katana_jc_always_on_no_jsl():
    for args in (katana_args(), katana_args(js_crawl=False),
                 katana_headless_args()):
        assert "-jc" in args
        assert "-jsl" not in args
    headless = katana_headless_args()
    assert "-hl" in headless and "-no-sandbox" in headless
    assert headless[headless.index("-c") + 1] == "1"
    assert headless[headless.index("-d") + 1] == "3"
    assert headless[headless.index("-fs") + 1] == "fqdn"


class RecordingKatana:
    """Fake katana: records argv, answers per mode."""

    def __init__(self, tmp_path, *, normal_status=200, headless_urls=(),
                 headless_status=200):
        self.tmp_path = tmp_path
        self.calls = []
        self.normal_status = normal_status
        self.headless_urls = list(headless_urls)
        self.headless_status = headless_status

    def run(self, argv, *, host=None, timeout_s=120.0, group=None):
        argv = [str(a) for a in argv]
        self.calls.append(argv)
        path = self.tmp_path / f"katana-{len(self.calls)}.jsonl"
        if "-hl" in argv:
            urls, status = self.headless_urls, self.headless_status
        else:
            urls, status = [f"https://{host}/"], self.normal_status
        with path.open("w", encoding="utf-8") as handle:
            for url in urls:
                handle.write(json.dumps({
                    "request": {"method": "GET", "endpoint": url},
                    "response": {"status_code": status,
                                 "headers": {"content_type": "text/html"}},
                }) + "\n")
        return ToolResult(argv=argv, exit_code=0,
                          stdout_path=str(path), parsed_ok=True)


def make_ctx(tmp_path, *, hosts, tools):
    state = RunState(
        authorization=Authorization(program="example",
                                    scope_text="*.example.com",
                                    issued_on=date(2026, 12, 1)),
        scope=TargetScope(apex="example.com"),
        profile=ScanProfile(), budgets=Budgets())
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    for host in hosts:
        state.hosts[host.host] = host
        store.upsert_host(host)
    return StageContext(
        state=state, store=store, gate=ScopeGate(state.scope),
        limiter=HostRateLimiter(rps_per_host=50, global_rps=100),
        budget=Budget(state.budgets), tools=tools, env=Environment(),
        workdir=tmp_path, tool_binaries={"katana": "katana"})


def akamai_host(state=AssetState.CHALLENGED, classification="confirmed"):
    return Host(
        host="app.example.com", state=state,
        state_reason="HTTP 403 blocked by Akamai/WAF",
        http=HttpFingerprint(url="https://app.example.com",
                             status_code=403, title="Access Denied",
                             server="AkamaiGHost", cdn="akamai"),
        challenge=ChallengeRecord(
            provider=ChallengeProvider.AKAMAI,
            marker="akamai-access-denied", page_type="blocked",
            classification=classification,
            evidence=["status 403", "akamai signal"]))


def test_challenged_akamai_normal_first_then_headless(tmp_path):
    tools = RecordingKatana(
        tmp_path, normal_status=403,
        headless_urls=["https://app.example.com/",
                       "https://app.example.com/app.js"])
    ctx = make_ctx(tmp_path, hosts=[akamai_host()], tools=tools)
    artifact = CrawlStage().run(ctx)
    # Normal katana first (no -hl), headless only after it blocks.
    assert len(tools.calls) == 2
    assert "-hl" not in tools.calls[0] and "-jc" in tools.calls[0]
    argv = tools.calls[1]
    assert "-hl" in argv and "-no-sandbox" in argv and "-jc" in argv
    assert "-jsl" not in argv
    assert argv[argv.index("-c") + 1] == "1"
    host = ctx.state.hosts["app.example.com"]
    assert host.challenge.attempts == 1
    assert host.challenge.resolution.value == "headless"
    assert any("blocked by Akamai/WAF" in n for n in artifact.notes)
    assert "https://app.example.com/app.js" in ctx.state.js_assets


def test_headless_failure_reported_blocked_no_builtin(tmp_path):
    tools = RecordingKatana(tmp_path, normal_status=403, headless_urls=[])
    ctx = make_ctx(tmp_path, hosts=[akamai_host()], tools=tools)
    artifact = CrawlStage().run(ctx)
    assert len(tools.calls) == 2  # normal + headless, no builtin
    host = ctx.state.hosts["app.example.com"]
    assert host.state is AssetState.CHALLENGED
    assert host.challenge.attempts == 1
    assert any("remains blocked by Akamai/WAF" in n
               for n in artifact.notes)


def test_possible_waf_http_error_gets_headless_plan():
    host = akamai_host(state=AssetState.HTTP_ERROR,
                       classification="possible")
    plan = plan_host(host, ScanProfile(), Budgets())
    assert plan.mode == MODE_HTTP and plan.headless_fallback is True
    assert "-hl" not in plan.args and "-jc" in plan.args
    # Generic http_error without WAF record: still excluded.
    plain = Host(host="x.example.com", state=AssetState.HTTP_ERROR, state_reason="HTTP 403",
                 http=HttpFingerprint(url="https://x.example.com",
                                      status_code=403))
    assert plan_host(plain, ScanProfile(), Budgets()).mode == MODE_SKIP
    # Wildcard never headless.
    wild = akamai_host(state=AssetState.HTTP_ERROR,
                       classification="possible")
    wild.wildcard = True
    assert plan_host(wild, ScanProfile(), Budgets()).mode == MODE_SKIP


def test_alive_blocked_rows_retry_headless_once(tmp_path):
    host = Host(host="app.example.com", state=AssetState.ALIVE,
                state_reason="answered 200",
                http=HttpFingerprint(url="https://app.example.com",
                                     status_code=200))
    tools = RecordingKatana(
        tmp_path, normal_status=403,
        headless_urls=["https://app.example.com/",
                       "https://app.example.com/real"])
    ctx = make_ctx(tmp_path, hosts=[host], tools=tools)
    artifact = CrawlStage().run(ctx)
    assert len(tools.calls) == 2
    assert "-hl" not in tools.calls[0] and "-jc" in tools.calls[0]
    assert "-hl" in tools.calls[1] and "-no-sandbox" in tools.calls[1]
    assert "-jc" in tools.calls[1]
    assert any("headless katana produced" in n for n in artifact.notes)
    assert "https://app.example.com/real" in ctx.state.pages


def test_alive_normal_crawl_no_headless(tmp_path):
    host = Host(host="app.example.com", state=AssetState.ALIVE,
                state_reason="answered 200",
                http=HttpFingerprint(url="https://app.example.com",
                                     status_code=200))
    tools = RecordingKatana(tmp_path, normal_status=200)
    ctx = make_ctx(tmp_path, hosts=[host], tools=tools)
    CrawlStage().run(ctx)
    assert len(tools.calls) == 1
    assert "-hl" not in tools.calls[0] and "-jc" in tools.calls[0]


def test_challenged_normal_success_never_invokes_headless(tmp_path):
    # Block signal at liveness, but normal katana crawls fine:
    # headless must NOT run (not preventive).
    tools = RecordingKatana(tmp_path, normal_status=200)
    ctx = make_ctx(tmp_path, hosts=[akamai_host()], tools=tools)
    artifact = CrawlStage().run(ctx)
    assert len(tools.calls) == 1
    assert all("-hl" not in call for call in tools.calls)
    assert any("headless not needed" in n for n in artifact.notes)


def test_headless_run_cap_enforced_at_retry_time(tmp_path):
    hosts = []
    for name in ("a.example.com", "b.example.com"):
        h = akamai_host()
        h.host = name
        h.http.url = f"https://{name}"
        hosts.append(h)
    tools = RecordingKatana(
        tmp_path, normal_status=403,
        headless_urls=["https://a.example.com/"])
    ctx = make_ctx(tmp_path, hosts=hosts, tools=tools)
    ctx.state.profile.max_headless_attempts = 1
    artifact = CrawlStage().run(ctx)
    headless_calls = [c for c in tools.calls if "-hl" in c]
    assert len(headless_calls) == 1
    assert any("headless cap is spent" in n for n in artifact.notes)


def test_headless_slower_note_and_incremental_preserve(tmp_path):
    class CallbackKatana(RecordingKatana):
        def run(self, argv, *, host=None, timeout_s=120.0, group=None,
                progress_callback=None):
            argv = [str(a) for a in argv]
            self.calls.append(argv)
            assert timeout_s is None  # no time-limit killing headless
            path = self.tmp_path / f"katana-{len(self.calls)}.jsonl"
            if "-hl" in argv:
                # Emit one link, report progress, then the rest:
                # the first link must be preserved incrementally.
                with path.open("w", encoding="utf-8") as handle:
                    handle.write(json.dumps({
                        "request": {"endpoint": "https://app.example.com/first"},
                        "response": {"status_code": 200}}) + "\n")
                if progress_callback is not None:
                    progress_callback(str(path), path.stat().st_size, 3.0)
                    preserved = (self.tmp_path
                                 / "crawl-urls-app.example.com.txt")
                    assert "https://app.example.com/first" in (
                        preserved.read_text(encoding="utf-8"))
                with path.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps({
                        "request": {"endpoint": "https://app.example.com/second"},
                        "response": {"status_code": 200}}) + "\n")
                if progress_callback is not None:
                    progress_callback(str(path), path.stat().st_size, 6.0)
            else:
                with path.open("w", encoding="utf-8") as handle:
                    handle.write(json.dumps({
                        "request": {"endpoint": f"https://{host}/"},
                        "response": {"status_code": 403}}) + "\n")
            return ToolResult(argv=argv, exit_code=0,
                              stdout_path=str(path), parsed_ok=True)

    tools = CallbackKatana(tmp_path)
    ctx = make_ctx(tmp_path, hosts=[akamai_host()], tools=tools)
    artifact = CrawlStage().run(ctx)
    assert any("headless katana is slower" in n and "no time limit" in n
               for n in artifact.notes)
    assert "https://app.example.com/first" in ctx.state.pages
    assert "https://app.example.com/second" in ctx.state.pages


def test_runner_progress_callback_and_no_timeout_kill(tmp_path):
    import sys
    from zer0x.runner import SubprocessToolRunner

    seen = []
    runner = SubprocessToolRunner(tmp_path)
    result = runner.run(
        [sys.executable, "-c",
         "import time; print('line1', flush=True); time.sleep(2.2); "
         "print('line2', flush=True)"],
        host="app.example.com", timeout_s=None,
        progress_callback=lambda path, nbytes, elapsed:
            seen.append((nbytes, elapsed)))
    assert result.exit_code == 0
    assert seen and seen[0][0] > 0  # progress reported mid-run
