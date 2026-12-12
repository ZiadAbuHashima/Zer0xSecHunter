"""Live 16k-URL crawl: timeout cap, double crawl, throughput, ingest."""
import json
from datetime import date

from zer0x.crawl import plan_run
from zer0x.interfaces import (
    Budget, Environment, HostRateLimiter, ScopeGate, StageContext, ToolResult,
)
from zer0x.manifest import RecordingToolRunner
from zer0x.stages import CrawlStage
from zer0x.state import (
    AssetState, Authorization, Budgets, Host, HttpFingerprint, RunState,
    ScanProfile, StateStore, TargetScope,
)


def make_ctx(tmp_path, hosts, tools):
    state = RunState(
        authorization=Authorization(scope_text="example.com", issued_on=date(2026, 12, 1)),
        scope=TargetScope(apex="example.com"),
        profile=ScanProfile(), budgets=Budgets(),
    )
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    for host in hosts:
        state.hosts[host.host] = host
        store.upsert_host(host)
    return StageContext(
        state=state, store=store, gate=ScopeGate(state.scope),
        limiter=HostRateLimiter(rps_per_host=1000, global_rps=10000),
        budget=Budget(state.budgets), tools=tools,
        env=Environment(), workdir=tmp_path, fetcher=None,
        tool_binaries={"katana": "katana"},
    )


def alive(name, body_hash="abc"):
    return Host(host=name, state=AssetState.ALIVE, state_reason="HTTP 200",
                http=HttpFingerprint(url=f"https://{name}", status_code=200,
                                     title="Site", body_sha256=body_hash))


class FakeKatana:
    """Truncated partial output, like the live 16616-URL run."""

    def __init__(self, tmp_path, rows_per_host=3000):
        self.tmp_path = tmp_path
        self.rows_per_host = rows_per_host
        self.calls = []

    def run(self, argv, *, host=None, timeout_s=120.0, group=None,
            max_output_bytes=None):
        self.calls.append((list(argv), host, timeout_s))
        out = self.tmp_path / f"katana-{len(self.calls)}.out"
        lines = []
        for i in range(self.rows_per_host):
            lines.append(json.dumps({
                "request": {"endpoint": f"https://{host}/item/{i}"},
                "response": {"status_code": 200},
            }))
        lines.append(json.dumps({
            "request": {"endpoint": f"https://{host}/api/wallet/balance"},
            "response": {"status_code": 200}}))
        lines.append(json.dumps({
            "request": {"endpoint": f"https://{host}/static/app.js"},
            "response": {"status_code": 200}}))
        out.write_text("\n".join(lines), encoding="utf-8")
        return ToolResult(argv=list(argv), exit_code=124, truncated=True,
                          stdout_path=str(out), note="timeout")


def test_no_timeout_deadline_forwarded_through_recording_runner():
    seen = {}

    class Inner:
        def run(self, argv, *, host=None, timeout_s=300.0, group=None,
                max_output_bytes=None):
            seen["timeout_s"] = timeout_s
            return ToolResult(argv=list(argv), exit_code=0)

    runner = RecordingToolRunner(Inner(), [])
    runner.run(["katana"], host="example.com", timeout_s=None)
    # None = no deadline. Stripping it re-applied the 300s default and
    # clock-truncated the live crawl.
    assert seen["timeout_s"] is None


def test_crawl_plan_rate_and_concurrency():
    plan = plan_run([alive("example.com")], ScanProfile(), Budgets())[0]
    assert plan.args[plan.args.index("-rl") + 1] == "20"
    assert plan.args[plan.args.index("-c") + 1] == "10"


def test_one_katana_per_unique_content_no_recrawl_after_truncation(tmp_path):
    tools = FakeKatana(tmp_path)
    ctx = make_ctx(tmp_path, [alive("example.com", "same"),
                              alive("www.example.com", "same")], tools)
    artifact = CrawlStage().run(ctx)
    katana_calls = [c for c in tools.calls if c[0][0] == "katana"]
    # www duplicates apex content: one katana invocation total, and
    # truncation with 3000 rows does not trigger a second full crawl.
    assert len(katana_calls) == 1
    assert katana_calls[0][2] is None  # no clock deadline
    assert any("identical content" in n for n in artifact.notes)
    # Full URL list saved, API/JS prioritised into state despite caps.
    saved = (tmp_path / "crawl-urls-example.com.txt").read_text().splitlines()
    assert len(saved) == 3002
    assert "https://example.com/api/wallet/balance" in ctx.state.pages
    assert "https://example.com/static/app.js" in ctx.state.js_assets
    assert any("exact-deduped crawl URL" in n for n in artifact.notes)


def test_js_duplicate_bundle_analysed_once_distinct_kept(tmp_path):
    from zer0x.crawl import js_record
    from zer0x.stages import JsAnalysisStage

    class Fetcher:
        def __init__(self):
            self.fetched = []

        def get(self, url, *, max_bytes=2_000_000):
            self.fetched.append(url)
            body = ('fetch("/api/wallet/balance");'
                    'var config={apiKey:"a8f5f167f44f4964e6c998dee827110c"};')
            return 200, {}, "application/javascript", body

    tools = FakeKatana(tmp_path)
    ctx = make_ctx(tmp_path, [alive("example.com", "same"),
                              alive("www.example.com", "same")], tools)
    ctx.state.duplicate_hosts = {"www.example.com": "example.com"}
    for url, host in [
            ("https://example.com/static/app.js", "example.com"),
            ("https://www.example.com/static/app.js", "www.example.com"),
            ("https://www.example.com/static/only-www.js", "www.example.com")]:
        ctx.state.js_assets[url] = js_record(url, host=host)
        ctx.store.upsert_js_asset(ctx.state.js_assets[url])
    ctx.fetcher = Fetcher()
    artifact = JsAnalysisStage().run(ctx)
    # Same bundle on duplicate host not fetched again; distinct kept.
    assert "https://www.example.com/static/app.js" not in ctx.fetcher.fetched
    assert "https://www.example.com/static/only-www.js" in ctx.fetcher.fetched
    assert any("duplicate filter" in n for n in artifact.notes)
    # Endpoint and secret counted once despite two hosts/bundles.
    assert list(ctx.state.endpoints) == ["GET https://example.com:443/api/wallet/balance"]
    assert len(ctx.state.secrets) == 1
