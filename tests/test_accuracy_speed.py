"""Accuracy-vs-speed audit: the v1.6 speed changes must not lose results.

Each test pins one way speed could have become a false negative:
parallel != sequential, a slow host/port lost to a shorter timeout, a
host httpx omitted marked filtered with no second look, partial tool
output discarded on timeout, a worker exception dropping other hosts,
and port coverage that is a known limit instead of a silent gap.
"""

import json
import socket
import sys
import threading
import time
import urllib.error
from datetime import date

import zer0x.recon as recon
import zer0x.stages_recon as stages_recon
from zer0x.interfaces import (
    Budget,
    Environment,
    HostRateLimiter,
    ScopeGate,
    StageContext,
    ToolResult,
)
from zer0x.runner import SubprocessToolRunner
from zer0x.state import (
    AssetState,
    Authorization,
    Budgets,
    Host,
    PortFinding,
    RunState,
    ScanProfile,
    StateStore,
    TargetScope,
)
from zer0x.stages_recon import LivenessStage, PortScanStage, WildcardStage


def make_ctx(tmp_path, *, hosts=(), tools=None, fetcher=None, binaries=None):
    state = RunState(
        authorization=Authorization(
            program="example", scope_text="*.example.com",
            issued_on=date(2026, 12, 1)),
        scope=TargetScope(apex="example.com"),
        profile=ScanProfile(),
        budgets=Budgets(),
    )
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    for host in hosts:
        state.hosts[host.host] = host
        store.upsert_host(host)
    return StageContext(
        state=state, store=store, gate=ScopeGate(state.scope),
        limiter=HostRateLimiter(rps_per_host=1000, global_rps=10000),
        budget=Budget(state.budgets),
        tools=tools or MissingTools(),
        env=Environment(), workdir=tmp_path, fetcher=fetcher,
        tool_binaries=binaries or {},
    )


class MissingTools:
    def run(self, argv, *, host=None, timeout_s=120.0, group=None):
        return ToolResult(argv=list(argv), exit_code=127,
                          stderr_tail="command not found")


def resolved(name):
    return Host(host=name, state=AssetState.RESOLVED,
                state_reason="1 address", ips=["203.0.113.10"])


# -- 1. parallel == sequential ------------------------------------------------

def test_tcp_scan_parallel_equals_sequential(monkeypatch):
    answers = {80: "open", 443: "timeout", 22: "closed", 8080: "open",
               3306: "error", 6379: "timeout"}
    calls = []

    def fake_probe(host, port, timeout_s=2.0):
        calls.append((port, timeout_s))
        # Reverse completion order: later ports answer first.
        time.sleep(0.01 * (len(recon.BUILTIN_PORTS) - list(recon.BUILTIN_PORTS).index(port)))
        status = answers.get(port, "closed")
        if status == "timeout" and timeout_s > 2.0:
            return "open" if port == 443 else "timeout"
        return status

    monkeypatch.setattr(recon, "tcp_probe", fake_probe)
    parallel = recon.tcp_scan("203.0.113.10", timeout_s=2.0, recheck_timeout_s=5.0)
    # Sequential reference, same rules, computed by hand from `answers`.
    sequential = sorted(
        port for port in recon.BUILTIN_PORTS
        if answers.get(port) == "open"
        or (answers.get(port) == "timeout" and port == 443))
    assert parallel == sequential == [80, 443, 8080]
    # Refused/error ports were never rechecked; timed-out ones were, once.
    rechecked = sorted(port for port, timeout in calls if timeout == 5.0)
    assert rechecked == [443, 6379]


def test_liveness_parallel_equals_sequential(tmp_path):
    """Same synthetic hosts, run twice: states, fingerprints and notes
    (in target order) must be identical despite completion order."""
    behaviours = {
        "a.example.com": (200, "nginx/1.24.0"),
        "b.example.com": None,          # refused both schemes
        "c.example.com": (403, "Apache/2.4.58"),
        "d.example.com": None,
        "e.example.com": (500, ""),
    }

    class Fetcher:
        def probe(self, url, *, max_bytes=2_000_000, timeout_s=None):
            host = url.split("//")[1]
            time.sleep(0.02 * (5 - list(behaviours).index(host)))  # reverse order
            answer = behaviours[host]
            if answer is None:
                raise urllib.error.URLError(ConnectionRefusedError(111, "refused"))
            status, server = answer
            if url.startswith("http://"):
                raise urllib.error.URLError(ConnectionRefusedError(111, "refused"))
            return status, {"server": server}, "text/html", "<title>x</title>"

        get = probe

    snapshots = []
    for run in range(2):
        ctx = make_ctx(tmp_path / f"r{run}", hosts=[resolved(h) for h in behaviours],
                       fetcher=Fetcher(), binaries={"httpx": "", "subzy": ""})
        (tmp_path / f"r{run}").mkdir(exist_ok=True)
        artifact = LivenessStage().run(ctx)
        snapshots.append((
            {h.host: (h.state, h.http.status_code if h.http else None,
                      h.http.server if h.http else None)
             for h in ctx.state.hosts.values()},
            artifact.notes,
        ))
    assert snapshots[0] == snapshots[1]
    states = snapshots[0][0]
    assert states["a.example.com"][0] is AssetState.ALIVE
    assert states["b.example.com"][0] is AssetState.FILTERED
    assert states["e.example.com"][0] is AssetState.HTTP_ERROR


def test_liveness_worker_exception_loses_only_that_host(tmp_path):
    class Fetcher:
        def probe(self, url, *, max_bytes=2_000_000, timeout_s=None):
            if "zer0x-" in url:  # wildcard baseline label: no HTTP wildcard
                raise urllib.error.URLError(ConnectionRefusedError(111, "refused"))
            if "bad.example.com" in url:
                raise RuntimeError("fetcher exploded")
            if url.startswith("https://"):
                return 200, {"server": "nginx/1.24.0"}, "text/html", "<title>x</title>"
            raise urllib.error.URLError(ConnectionRefusedError(111, "refused"))

        get = probe

    hosts = [resolved("bad.example.com"), resolved("good.example.com")]
    ctx = make_ctx(tmp_path, hosts=hosts, fetcher=Fetcher(),
                   binaries={"httpx": "", "subzy": ""})
    artifact = LivenessStage().run(ctx)
    # The exploding host is unchecked (still RESOLVED, named in a note),
    # never FILTERED, and the other host is unaffected.
    assert ctx.state.hosts["bad.example.com"].state is AssetState.RESOLVED
    assert ctx.state.hosts["good.example.com"].state is AssetState.ALIVE
    assert any("bad.example.com" in n and "unchecked" in n for n in artifact.notes)


def test_wildcard_temporary_dns_is_not_nxdomain(tmp_path, monkeypatch):
    answers = {
        "example.com": (["203.0.113.10"], [], "resolved"),
        "gone.example.com": ([], [], "nxdomain"),
        "flaky.example.com": ([], [], "temporary"),
    }
    monkeypatch.setattr(stages_recon, "resolve_status",
                        lambda name: answers[name])
    monkeypatch.setattr(stages_recon, "wildcard_baseline", lambda *a, **k: set())
    hosts = [Host(host=name, state=AssetState.DISCOVERED) for name in answers]
    ctx = make_ctx(tmp_path, hosts=hosts, binaries={"dnsx": ""})
    artifact = WildcardStage().run(ctx)
    assert ctx.state.hosts["example.com"].state is AssetState.RESOLVED
    assert ctx.state.hosts["gone.example.com"].state is AssetState.NXDOMAIN
    # Temporary failure: left DISCOVERED and named, not buried as NXDOMAIN.
    assert ctx.state.hosts["flaky.example.com"].state is AssetState.DISCOVERED
    assert any("flaky.example.com" in n and "not NXDOMAIN" in n
               for n in artifact.notes)


def test_takeover_temporary_dns_is_not_a_suspect(tmp_path):
    from zer0x.takeover import check_all

    host = Host(host="old.example.com", state=AssetState.RESOLVED,
                state_reason="1 address", cnames=["abandoned.herokuapp.com"])
    ctx = make_ctx(tmp_path, hosts=[host])
    notes = []

    def flaky_resolve(target):
        raise socket.gaierror(-3, "temporary failure in name resolution")

    assert check_all(ctx.state, resolve=flaky_resolve, notes=notes) == []
    assert any("inconclusive" in n and "old.example.com" in n for n in notes)


# -- 2/6. slow host recovery --------------------------------------------------- #

def test_slow_host_recovered_by_retry_refused_not_retried(tmp_path):
    seen = []

    class Fetcher:
        def probe(self, url, *, max_bytes=2_000_000, timeout_s=None):
            seen.append((url, timeout_s))
            if "slow.example.com" in url:
                if timeout_s <= 5.0:
                    raise urllib.error.URLError(TimeoutError("timed out"))
                return 200, {"server": "nginx/1.24.0"}, "text/html", "<title>s</title>"
            raise urllib.error.URLError(ConnectionRefusedError(111, "refused"))

        get = probe

    hosts = [resolved("slow.example.com"), resolved("refused.example.com")]
    ctx = make_ctx(tmp_path, hosts=hosts, fetcher=Fetcher(),
                   binaries={"httpx": "", "subzy": ""})
    artifact = LivenessStage().run(ctx)
    assert ctx.state.hosts["slow.example.com"].state is AssetState.ALIVE
    assert ctx.state.hosts["refused.example.com"].state is AssetState.FILTERED
    assert any("slow host recovered" in n for n in artifact.notes)
    # Refused host: exactly the two first-pass probes, no retry.
    refused_calls = [c for c in seen if "refused.example.com" in c[0]]
    assert len(refused_calls) == 2
    assert all(timeout == 5.0 for _url, timeout in refused_calls)


def test_httpx_omitted_host_is_rechecked_builtin(tmp_path):
    """httpx -timeout 5 omits the slow host; it must not become FILTERED
    without the builtin slow-retry probe."""
    class HttpxTools:
        def run(self, argv, *, host=None, timeout_s=120.0, group=None):
            path = tmp_path / "httpx.out"
            path.write_text(json.dumps({
                "input": "fast.example.com", "host": "fast.example.com",
                "url": "https://fast.example.com", "status_code": 200,
                "webserver": "nginx/1.24.0",
            }) + "\n", encoding="utf-8")
            return ToolResult(argv=list(argv), exit_code=0,
                              stdout_path=str(path), parsed_ok=True)

    class Fetcher:
        def probe(self, url, *, max_bytes=2_000_000, timeout_s=None):
            if timeout_s <= 5.0:
                raise urllib.error.URLError(TimeoutError("timed out"))
            return 200, {"server": "Apache/2.4.58"}, "text/html", "<title>s</title>"

        get = probe

    hosts = [resolved("fast.example.com"), resolved("slow.example.com")]
    ctx = make_ctx(tmp_path, hosts=hosts, tools=HttpxTools(), fetcher=Fetcher(),
                   binaries={"httpx": "httpz", "subzy": ""})
    artifact = LivenessStage().run(ctx)
    assert ctx.state.hosts["fast.example.com"].state is AssetState.ALIVE
    assert ctx.state.hosts["slow.example.com"].state is AssetState.ALIVE
    assert any("rechecked with the builtin probe" in n for n in artifact.notes)


# -- 3. slow port recovery ----------------------------------------------------- #

def test_slow_port_recovered_by_recheck(monkeypatch):
    def fake_probe(host, port, timeout_s=2.0):
        if port == 8443:
            return "timeout" if timeout_s <= 2.0 else "open"  # answers in 3s
        if port == 80:
            return "open"
        return "closed"

    monkeypatch.setattr(recon, "tcp_probe", fake_probe)
    assert recon.tcp_scan("203.0.113.10", timeout_s=2.0,
                          recheck_timeout_s=5.0) == [80, 8443]
    # With the recheck disabled the slow port is lost - the old behaviour.
    assert recon.tcp_scan("203.0.113.10", timeout_s=2.0,
                          recheck_timeout_s=None) == [80]


# -- 4/5. coverage + partial output -------------------------------------------- #

def test_portscan_coverage_note_names_checked_ports(tmp_path, monkeypatch):
    monkeypatch.setattr(stages_recon, "tcp_scan", lambda *a, **k: [80])
    host = Host(host="app.example.com", state=AssetState.ALIVE,
                state_reason="answered 200", ips=["203.0.113.10"])
    ctx = make_ctx(tmp_path, hosts=[host],
                   binaries={"naabu": "", "nmap": ""})
    artifact = PortScanStage().run(ctx)
    assert artifact.notes[0].startswith("port coverage:")
    assert "80,443,8080" in artifact.notes[0]
    assert "NOT checked" in artifact.notes[0]


def test_naabu_timeout_partial_kept_and_rechecked(tmp_path, monkeypatch):
    class NaabuTools:
        def run(self, argv, *, host=None, timeout_s=120.0, group=None):
            path = tmp_path / "naabu.out"
            path.write_text(json.dumps(
                {"host": "app.example.com", "port": 8080}) + "\n",
                encoding="utf-8")
            return ToolResult(argv=list(argv), exit_code=124,
                              stdout_path=str(path), stderr_tail="timeout",
                              note="timeout")

    monkeypatch.setattr(stages_recon, "tcp_scan", lambda *a, **k: [80, 443])
    host = Host(host="app.example.com", state=AssetState.ALIVE,
                state_reason="answered 200", ips=["203.0.113.10"])
    ctx = make_ctx(tmp_path, hosts=[host], tools=NaabuTools(),
                   binaries={"naabu": "naabu", "nmap": ""})
    ctx.state.profile.port_scanner = "naabu"  # opt-in path
    artifact = PortScanStage().run(ctx)
    # Partial naabu port kept AND builtin recheck merged, deduplicated.
    assert [p.port for p in ctx.state.hosts["app.example.com"].ports] == [80, 443, 8080]
    assert artifact.notes[0].startswith("port coverage INCOMPLETE")
    assert any("naabu timed out" in n for n in artifact.notes)


def test_timed_out_tool_partial_stdout_is_kept(tmp_path):
    runner = SubprocessToolRunner(tmp_path)
    result = runner.run(
        [sys.executable, "-c",
         "import time; print('{\"host\": \"a.example.com\"}', flush=True);"
         " time.sleep(5)"],
        timeout_s=0.5)
    assert result.exit_code == 124
    assert "a.example.com" in open(result.stdout_path, encoding="utf-8").read()


def test_socket_cap_queues_instead_of_dropping(monkeypatch):
    """The 50-socket cap must only delay probes: with the cap forced to
    2, every port is still probed and the result is unchanged."""
    monkeypatch.setattr(recon, "_tcp_scan_slots", threading.BoundedSemaphore(2))
    probed = []

    def fake_probe(host, port, timeout_s=2.0):
        probed.append(port)
        time.sleep(0.01)
        return "open" if port in (80, 443) else "closed"

    monkeypatch.setattr(recon, "tcp_probe", fake_probe)
    assert recon.tcp_scan("203.0.113.10", timeout_s=0.2) == [80, 443]
    assert sorted(probed) == sorted(recon.BUILTIN_PORTS)


# -- loud fallback warnings (live evidence: enumerate 1 item in 0.0s) ------- #

def test_enumerate_missing_subfinder_warns_loudly(tmp_path):
    import io

    from zer0x.console import Console
    from zer0x.stages_recon import EnumerateStage

    stream = io.StringIO()
    host = Host(host="example.com", state=AssetState.DISCOVERED)
    ctx = make_ctx(tmp_path, hosts=[host], binaries={"subfinder": ""})
    ctx.console = Console(stream=stream, color=False)
    ctx.fetcher = None
    artifact = EnumerateStage().run(ctx)
    out = stream.getvalue()
    assert "[!] [enumerate] subfinder did not run" in out
    assert "only the apex will be scanned" in out
    assert any("only the apex" in n for n in artifact.notes)


def test_stage_done_line_says_incomplete(tmp_path):
    import io

    from zer0x.console import Console
    from zer0x.interfaces import (
        Artifact, ArtifactKind, ManualCheckpoint, PipelineRunner)
    from zer0x.state import PipelineStage

    class FallbackStage:
        name = PipelineStage.ENUMERATE
        outputs = ArtifactKind.HOSTS
        touches_target = False

        def run(self, ctx):
            return Artifact(kind=self.outputs, stage=self.name, count=1,
                            notes=["subfinder did not run: only the apex"])

    stream = io.StringIO()
    ctx = make_ctx(tmp_path)
    ctx.console = Console(stream=stream, color=False)
    PipelineRunner(store=ctx.store, ctx=ctx, stages=[FallbackStage()],
                   checkpoint=ManualCheckpoint({})).run()
    out = stream.getvalue()
    assert "[enumerate] done: 1 item in" in out
    assert "INCOMPLETE:" in out and "subfinder did not run" in out


def test_ai_off_missing_config_warns(tmp_path, capsys, monkeypatch):
    import zer0x.__main__ as cli
    import zer0x.runner as runner_mod
    from zer0x.state import RunState

    def fake_run_pipeline(config, **kwargs):
        return RunState(authorization=config.authorization, scope=config.scope), None

    monkeypatch.setattr(runner_mod, "run_pipeline", fake_run_pipeline)
    assert cli.main(["run", "-s", "example.com", "--out", str(tmp_path / "r"),
                     "--config", str(tmp_path / "absent.yaml"), "--yes"]) == 0
    out = capsys.readouterr().out
    assert "AI off" in out and "config.yaml" in out


# -- crawl resource bounds (no time limit) ----------------------------------- #

def test_runner_output_cap_stops_flood_and_keeps_partial(tmp_path):
    runner = SubprocessToolRunner(tmp_path, max_output_bytes=10_000)
    result = runner.run(
        [sys.executable, "-c",
         "import sys\n"
         "for i in range(100000):\n"
         "    print('x' * 100, flush=True)\n"],
        timeout_s=30)
    assert result.truncated is True
    assert result.exit_code == 125
    assert "output_cap" in result.note
    assert result.output_bytes <= 10_000


def test_large_crawl_output_streamed_and_accounted(tmp_path):
    """60k URLs: streamed parse + incremental ingest, bounded kept
    collections, and every URL accounted for (kept or truncated with
    a count in the notes)."""
    import tracemalloc

    from zer0x.crawl import CrawlPlan
    from zer0x.stages import CrawlStage, iter_katana_rows
    from zer0x.state import CrawlPhase

    path = tmp_path / "katana.jsonl"
    with open(path, "w", encoding="utf-8") as handle:
        for i in range(60_000):
            handle.write(json.dumps({
                "request": {"endpoint": f"https://example.com/p{i}"},
                "response": {"status_code": 200,
                             "headers": {"content_type": "text/html"},
                             "body": "y" * 500},
                "depth": 1,
            }) + "\n")

    host = Host(host="example.com", state=AssetState.ALIVE,
                state_reason="answered 200", ips=["203.0.113.10"])
    ctx = make_ctx(tmp_path, hosts=[host])
    plan = CrawlPlan("example.com", "http", CrawlPhase.SHALLOW, 25, ())
    notes, collected = [], []
    tracemalloc.start()
    rows = iter_katana_rows(path, max_records=100_000)
    CrawlStage()._ingest(ctx, plan, rows, notes, collected)
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    # Kept collections are capped (25 pages), not 60k pages in state.
    assert len(ctx.state.pages) == 25
    assert len(collected) == 25
    # Bounded memory while streaming 60k rows with 500-byte bodies:
    # raw bodies are discarded line by line, never accumulated.
    assert peak < 30 * 1024 * 1024
    # Accounting: truncation note names kept + not-kept counts.
    assert any("crawl truncated by resource caps" in n
               and "pages kept 25/25" in n
               and "59975 not kept" in n
               and "60000 rows" in n for n in notes)


# -- tool verification: subfinder banner, Python httpx still rejected ------- #

def test_subfinder_banner_without_projectdiscovery_accepted():
    from zer0x.toolpaths import resolve_tool

    which = lambda n: "/usr/bin/subfinder" if n == "subfinder" else None

    def runner(argv, **kwargs):
        return type("P", (), {
            "stdout": "[INF] Current subfinder version v2.17.0 (latest)\n",
            "stderr": ""})()

    status = resolve_tool("subfinder", which=which, runner=runner)
    assert status["ok"] is True
    assert status["binary"] == "subfinder"
    assert status["version"] == "2.17.0"


def test_python_httpx_still_rejected_and_wrong_binary_rejected():
    from zer0x.toolpaths import resolve_tool

    def make_runner(text):
        return lambda argv, **kwargs: type(
            "P", (), {"stdout": text, "stderr": ""})()

    # Python httpx names itself with a version: still not ProjectDiscovery.
    status = resolve_tool(
        "httpx", which=lambda n: "/usr/bin/httpx" if n == "httpx" else None,
        runner=make_runner("httpx, version 0.28.1\n"))
    assert status["ok"] is False

    # A random wrong binary under subfinder's name: no identity, rejected.
    status = resolve_tool(
        "subfinder",
        which=lambda n: "/usr/bin/subfinder" if n == "subfinder" else None,
        runner=make_runner("some other tool entirely\n"))
    assert status["ok"] is False

    # Real httpz banner still passes.
    status = resolve_tool(
        "httpx", which=lambda n: "/usr/local/bin/httpz" if n == "httpz" else None,
        runner=make_runner(
            "[INF] Current Version: v1.12.0\n"
            "https://github.com/projectdiscovery/httpx\n"))
    assert status["ok"] is True and status["binary"] == "httpz"
