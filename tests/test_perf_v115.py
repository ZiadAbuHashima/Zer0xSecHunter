"""v1.15 performance: no crawl truncation, parallel hosts, fast JS.

Live pepper.com run: crawl 20 hosts sequentially 968s, jenkins crawl
truncated at 18,055 URLs by the 64MB output cap, js_analysis past
1000s of serial bundle+source-map fetches.
"""
import json
import sys
import threading
import time
from datetime import date

from zer0x.crawl import js_record
from zer0x.interfaces import (
    Budget, Environment, HostRateLimiter, ScopeGate, StageContext,
    ToolResult,
)
from zer0x.runner import SubprocessToolRunner
from zer0x.stages import (
    CrawlStage, JsAnalysisStage, KATANA_MAX_OUTPUT_BYTES, KATANA_MAX_ROWS,
)
from zer0x.state import (
    AssetState, Authorization, Budgets, Host, HttpFingerprint, RunState,
    ScanProfile, StateStore, TargetScope,
)


def make_ctx(tmp_path, hosts, tools=None, fetcher=None, console=None):
    state = RunState(
        authorization=Authorization(scope_text="example.com",
                                    issued_on=date(2026, 12, 1)),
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
        limiter=HostRateLimiter(rps_per_host=10000, global_rps=100000),
        budget=Budget(state.budgets), tools=tools,
        env=Environment(), workdir=tmp_path, fetcher=fetcher,
        console=console, tool_binaries={"katana": "katana"},
    )


def alive(name, body_hash=None):
    return Host(host=name, state=AssetState.ALIVE,
                state_reason="HTTP 200",
                http=HttpFingerprint(url=f"https://{name}",
                                     status_code=200, title="Site",
                                     body_sha256=body_hash or name))


def test_runner_zero_output_cap_means_uncapped_streamed(tmp_path):
    runner = SubprocessToolRunner(tmp_path, max_output_bytes=1000)
    argv = [sys.executable, "-c", "print('x' * 5000)"]
    capped = runner.run(argv)
    assert capped.truncated and capped.exit_code == 125
    uncapped = runner.run(argv, max_output_bytes=0)
    assert not uncapped.truncated and uncapped.exit_code == 0
    assert uncapped.output_bytes > 5000


def test_katana_caps_are_off():
    assert KATANA_MAX_ROWS == 0
    assert KATANA_MAX_OUTPUT_BYTES == 0


class SlowKatana:
    def __init__(self, tmp_path, rows=50, delay=0.3):
        self.tmp_path = tmp_path
        self.rows = rows
        self.delay = delay
        self.calls = []
        self.active = 0
        self.peak = 0
        self._lock = threading.Lock()

    def run(self, argv, *, host=None, timeout_s=120.0, group=None,
            max_output_bytes=None, progress_callback=None):
        with self._lock:
            self.calls.append((list(argv), host, max_output_bytes))
            self.active += 1
            self.peak = max(self.peak, self.active)
        try:
            time.sleep(self.delay)
            out = self.tmp_path / f"katana-{host}.out"
            out.write_text("\n".join(json.dumps({
                "request": {"endpoint": f"https://{host}/item/{i}"},
                "response": {"status_code": 200},
            }) for i in range(self.rows)), encoding="utf-8")
            return ToolResult(argv=list(argv), exit_code=0,
                              stdout_path=str(out))
        finally:
            with self._lock:
                self.active -= 1


def test_crawl_hosts_run_in_parallel_uncapped(tmp_path):
    hosts = [alive("example.com")] + [
        alive(f"h{i}.example.com") for i in range(3)]
    tools = SlowKatana(tmp_path)
    ctx = make_ctx(tmp_path, hosts, tools=tools)
    started = time.monotonic()
    artifact = CrawlStage().run(ctx)
    elapsed = time.monotonic() - started
    # 4 hosts x 0.3s serially is 1.2s of katana alone.
    assert elapsed < 0.9
    assert tools.peak >= 3
    assert len(tools.calls) == 4
    # Every katana call explicitly uncapped (0), never truncated.
    assert all(call[2] == 0 for call in tools.calls)
    assert not any("truncated" in n for n in artifact.notes)
    assert len(ctx.state.pages) == 200


class FakeConsole:
    def __init__(self):
        self.progress_calls = []
        self.heartbeats = []

    def progress(self, stage, done, total, label=""):
        self.progress_calls.append((stage, done, total, label))

    def set_heartbeat_detail(self, text):
        self.heartbeats.append(text)

    def warn(self, message):
        pass


def test_js_parallel_fetch_dedup_progress(tmp_path):
    hosts = [alive("example.com")] + [
        alive(f"h{i}.example.com") for i in range(1, 10)]
    console = FakeConsole()
    ctx = make_ctx(tmp_path, hosts, console=console)
    # Same bundle body on all 10 hosts + one distinct per host.
    for host in hosts:
        for name in ("app.js", "only.js"):
            url = f"https://{host.host}/static/{name}"
            ctx.state.js_assets[url] = js_record(url, host=host.host)
            ctx.store.upsert_js_asset(ctx.state.js_assets[url])

    class Fetcher:
        def __init__(self):
            self.calls = []
            self.active = 0
            self.peak = 0
            self._lock = threading.Lock()

        def get(self, url, *, max_bytes=2_000_000):
            with self._lock:
                self.calls.append(url)
                self.active += 1
                self.peak = max(self.peak, self.active)
            try:
                time.sleep(0.05)
                if url.endswith("app.js"):
                    body = ('fetch("/api/wallet/balance");'
                            'const apiKey = "9f2bK7xQ1mZ8pR4tL6vN3wY5";')
                elif url.endswith("only.js"):
                    host = url.split("/")[2]
                    body = f'fetch("/api/{host.split(".")[0]}/thing");'
                else:
                    return 200, {}, "text/html", "<html></html>"
                return 200, {}, "application/javascript", body
            finally:
                with self._lock:
                    self.active -= 1

    ctx.fetcher = Fetcher()
    started = time.monotonic()
    artifact = JsAnalysisStage().run(ctx)
    elapsed = time.monotonic() - started
    # 20 bundles + 20 source maps + 10 harvest seeds serially at
    # 50ms is 2.5s; parallel window must be far under that.
    assert elapsed < 1.2
    assert ctx.fetcher.peak >= 5
    # Same endpoints found per host (dedup re-attributed, not lost).
    wallet = [k for k in ctx.state.endpoints if "wallet" in k]
    assert len(wallet) == 10
    assert any("content dedup" in n for n in artifact.notes)
    # Live progress with counts was reported.
    assert any(c[0] == "js_analysis" and c[2] == 20
               for c in console.progress_calls)
    assert any("analysed" in h for h in console.heartbeats)
    assert "20 JS bundles read" in artifact.summary
