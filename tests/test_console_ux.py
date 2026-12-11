"""Terminal UX round: banner, colours, progress, less text, fast liveness,
three-choice checkpoints, and ProjectDiscovery binary discovery."""

import io
import json
import time
import urllib.error
from datetime import date

import pytest

from zer0x.console import Console
from zer0x.interfaces import (
    Artifact,
    ArtifactKind,
    AwaitingReview,
    Budget,
    Environment,
    HostRateLimiter,
    ManualCheckpoint,
    PipelineRunner,
    ScopeGate,
    StageContext,
    ToolResult,
)
from zer0x.state import (
    AssetState,
    Authorization,
    Budgets,
    Host,
    PipelineStage,
    RunState,
    ScanProfile,
    StageStatus,
    StateStore,
    TargetScope,
)


class FakeTTY(io.StringIO):
    def isatty(self):
        return True


# -- colours ---------------------------------------------------------------- #

def test_colours_off_when_not_a_tty():
    stream = io.StringIO()
    console = Console(stream=stream)
    assert console.color is False
    console.ok("done")
    console.warn("careful")
    assert "\033[" not in stream.getvalue()


def test_colours_off_with_no_color_even_on_a_tty(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    console = Console(stream=FakeTTY())
    assert console.color is False


def test_colours_on_a_tty_without_no_color(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    stream = FakeTTY()
    console = Console(stream=stream)
    assert console.color is True
    console.stage_start("liveness", index=5, total=11)
    console.stage_done("liveness", count=9, seconds=4.2)
    out = stream.getvalue()
    assert "\033[" in out
    assert "[liveness]" in out and "9 items in 4.2s" in out


def test_banner_is_compact_and_names_target_and_mode():
    stream = io.StringIO()
    Console(stream=stream).banner(target="example.com", mode="-s domain + subdomains",
                                  version="1.6.0")
    out = stream.getvalue()
    assert "Zer0xSecHunter" in out and "v1.6.0" in out
    assert "example.com" in out and "-s domain + subdomains" in out
    assert out.count("Scan only targets you are authorised to test.") == 1
    assert len(out.splitlines()) <= 12


# -- CLI: banner once, estimate collapsed ----------------------------------- #

def _fake_pipeline(monkeypatch, captured):
    import zer0x.runner as runner_mod

    def fake_run_pipeline(config, **kwargs):
        captured["config"] = config
        captured.update(kwargs)
        return RunState(authorization=config.authorization, scope=config.scope), None

    monkeypatch.setattr(runner_mod, "run_pipeline", fake_run_pipeline)


def test_cli_banner_once_and_no_estimate_table_by_default(monkeypatch, tmp_path, capsys):
    import zer0x.__main__ as cli

    captured = {}
    _fake_pipeline(monkeypatch, captured)
    assert cli.main(["run", "-s", "example.com", "--out", str(tmp_path / "r"),
                     "--no-ai", "--yes"]) == 0
    out = capsys.readouterr().out
    assert out.count("Zer0xSecHunter") == 1
    assert out.count("Scan only targets you are authorised to test.") == 1
    assert "| kind |" not in out          # no estimate table by default
    assert "AI: off" in out


def test_cli_verbose_and_estimate_only_show_the_table(monkeypatch, tmp_path, capsys):
    import zer0x.__main__ as cli

    captured = {}
    _fake_pipeline(monkeypatch, captured)
    # --no-ai suppresses the estimate; use a missing config so ai falls back
    # offline but the estimate path still runs.
    base = ["run", "-d", "example.com", "--out", str(tmp_path / "r"),
            "--config", str(tmp_path / "absent.yaml"), "--yes"]
    assert cli.main([*base, "--verbose"]) == 0
    assert "| kind |" in capsys.readouterr().out
    assert cli.main(base) == 0
    out = capsys.readouterr().out
    assert "| kind |" not in out
    # Config missing: AI is off and says so loudly, instead of printing
    # a model-call estimate for a model that will never be called.
    assert "AI off" in out and "model calls expected" not in out
    assert cli.main([*base, "--estimate-only"]) == 0
    assert "| kind |" in capsys.readouterr().out


def test_cli_no_color_flag(monkeypatch, tmp_path, capsys):
    import zer0x.__main__ as cli

    captured = {}
    _fake_pipeline(monkeypatch, captured)
    assert cli.main(["run", "-d", "example.com", "--out", str(tmp_path / "r"),
                     "--no-ai", "--yes", "--no-color"]) == 0
    assert "\033[" not in capsys.readouterr().out
    assert captured["console"].color is False


# -- progress lines per stage ------------------------------------------------ #

class _Stage:
    def __init__(self, name, outputs, touches=False):
        self.name, self.outputs, self.touches_target = name, outputs, touches
        self.calls = 0

    def run(self, ctx):
        self.calls += 1
        return Artifact(kind=self.outputs, stage=self.name, count=3, digest="d")


def _ctx(tmp_path, console=None):
    state = RunState(
        authorization=Authorization(program="x", scope_text="*.example.com",
                                    issued_on=date(2026, 12, 1)),
        scope=TargetScope(apex="example.com"), budgets=Budgets(),
    )
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    return state, store, StageContext(
        state=state, store=store, gate=ScopeGate(state.scope),
        limiter=HostRateLimiter(rps_per_host=1000), budget=Budget(state.budgets),
        tools=object(), env=Environment(), workdir=tmp_path, console=console,
    )


def test_progress_lines_per_stage(tmp_path):
    stream = io.StringIO()
    _, store, ctx = _ctx(tmp_path, console=Console(stream=stream))
    stages = [_Stage(PipelineStage.SCOPE, ArtifactKind.SCOPE),
              _Stage(PipelineStage.CRAWL, ArtifactKind.URLS, touches=True)]
    PipelineRunner(store=store, ctx=ctx, stages=stages,
                   checkpoint=ManualCheckpoint({PipelineStage.CRAWL: True})).run()
    out = stream.getvalue()
    assert "[scope] 1/11 running" in out
    assert "[scope] done: 3 items in" in out
    assert "[crawl] 7/11 running" in out
    assert "[crawl] done: 3 items in" in out


# -- checkpoint: y / s / n --------------------------------------------------- #

def _artifact():
    return Artifact(kind=ArtifactKind.HOSTS, stage=PipelineStage.PORTSCAN,
                    count=9, digest="d")


@pytest.mark.parametrize("reply,expected", [("y", "run"), ("yes", "run"),
                                            ("s", "skip"), ("skip", "skip")])
def test_checkpoint_y_and_s(reply, expected):
    prompts = []
    checkpoint = ManualCheckpoint(ask=lambda p: prompts.append(p) or reply)
    assert checkpoint.confirm(PipelineStage.PORTSCAN, _artifact(), "?") == expected
    assert "[portscan] 9 items ready" in prompts[0]
    assert "[y]es / [s]kip stage / [n]o stop" in prompts[0]


@pytest.mark.parametrize("reply", ["n", "no", ""])
def test_checkpoint_n_stops(reply, monkeypatch):
    monkeypatch.setattr("sys.stdin", FakeTTY())
    checkpoint = ManualCheckpoint(ask=lambda p: reply)
    with pytest.raises(AwaitingReview):
        checkpoint.confirm(PipelineStage.PORTSCAN, _artifact(), "?")


def test_checkpoint_reprompts_on_garbage(monkeypatch):
    monkeypatch.setattr("sys.stdin", FakeTTY())
    replies = iter(["maybe", "s"])
    checkpoint = ManualCheckpoint(ask=lambda p: next(replies))
    assert checkpoint.confirm(PipelineStage.PORTSCAN, _artifact(), "?") == "skip"


def test_skip_stage_continues_and_is_recorded(tmp_path):
    stream = io.StringIO()
    state, store, ctx = _ctx(tmp_path, console=Console(stream=stream))
    portscan = _Stage(PipelineStage.PORTSCAN, ArtifactKind.PORTS, touches=True)
    crawl = _Stage(PipelineStage.CRAWL, ArtifactKind.URLS, touches=True)
    answers = {PipelineStage.PORTSCAN: "skip", PipelineStage.CRAWL: True}
    PipelineRunner(store=store, ctx=ctx, stages=[portscan, crawl],
                   checkpoint=ManualCheckpoint(answers)).run()
    assert portscan.calls == 0
    assert crawl.calls == 1
    assert store.last_stage_status(PipelineStage.PORTSCAN) is StageStatus.SKIPPED
    assert store.checkpoint_status(PipelineStage.PORTSCAN) == "skipped"
    assert "[portscan] skipped by operator" in stream.getvalue()
    skipped = [r for r in state.stage_runs if r.status is StageStatus.SKIPPED]
    assert skipped and "skipped by operator" in skipped[0].notes[0]


def test_skipped_portscan_full_run_completes(tmp_path):
    """Fixture end-to-end with portscan skipped: report still produced,
    skipped stage named in coverage, no invented port findings."""
    from zer0x.fixture import start_site, write_site
    from zer0x.runner import OfflineAiClient, RunConfig, run_pipeline

    site_root = tmp_path / "site"
    write_site(site_root)
    site, port = start_site(site_root)
    try:
        answers = {stage: True for stage in PipelineStage}
        answers[PipelineStage.PORTSCAN] = "skip"
        config = RunConfig(
            apex=f"127.0.0.1:{port}",
            authorization=Authorization(
                program="test fixture", scope_text=f"127.0.0.1:{port} only",
                issued_on=date.today()),
            workdir=tmp_path / "run",
            profile=ScanProfile(),
            budgets=Budgets(shallow_pages_per_host=25),
            scope=TargetScope(apex=f"127.0.0.1:{port}",
                              allowed_domains=[f"127.0.0.1:{port}"],
                              fixture_mode=True),
        )
        state, _ctx2 = run_pipeline(config, ai=OfflineAiClient(),
                                    checkpoint=ManualCheckpoint(answers))
    finally:
        site.shutdown()
    payload = json.loads(
        (tmp_path / "run" / f"report-{state.run_id}.json").read_text(encoding="utf-8"))
    assert payload["coverage"]["skipped_stages"] == ["portscan"]
    stages = {s["stage"]: s for s in payload["coverage"]["stages"]}
    assert stages["portscan"]["status"] == "skipped"
    assert stages["crawl"]["status"] == "done"
    assert payload["totals"]["secrets"] >= 1
    for host in state.hosts.values():
        assert host.ports == []  # nothing invented for the skipped stage
    report_md = (tmp_path / "run" / f"report-{state.run_id}.md").read_text(encoding="utf-8")
    assert "skipped by operator" in report_md and "`portscan`" in report_md


# -- liveness parallelism / timeout ------------------------------------------ #

class _MissingTools:
    def run(self, argv, *, host=None, timeout_s=120.0, group=None):
        return ToolResult(argv=list(argv), exit_code=127, stderr_tail="command not found")


def test_liveness_nine_dead_hosts_in_parallel(tmp_path):
    from zer0x.stages_recon import LivenessStage

    seen_timeouts = []

    class SlowFetcher:
        def probe(self, url, *, max_bytes=2_000_000, timeout_s=None):
            seen_timeouts.append(timeout_s)
            time.sleep(0.5)
            raise urllib.error.URLError("timed out")

        get = probe

    state, store, ctx = _ctx(tmp_path)
    ctx.tools = _MissingTools()
    ctx.fetcher = SlowFetcher()
    for i in range(9):
        host = Host(host=f"h{i}.example.com", state=AssetState.RESOLVED,
                    state_reason="test", ips=["203.0.113.10"])
        state.hosts[host.host] = host
        store.upsert_host(host)
    started = time.monotonic()
    LivenessStage().run(ctx)
    elapsed = time.monotonic() - started
    # Sequential would be 9 hosts x 2 schemes x 0.5s = 9s; parallel is ~1s.
    assert elapsed < 4.0
    assert all(h.state is AssetState.FILTERED for h in state.hosts.values())
    # First pass uses the short probe timeout; timed-out schemes are
    # then retried once at the longer retry timeout (accuracy rule),
    # so both values reach the fetcher - and nothing else.
    assert set(seen_timeouts) == {ScanProfile().probe_timeout_s,
                                  ScanProfile().probe_retry_timeout_s}
    assert ScanProfile().probe_timeout_s <= 5.0


def test_tcp_scan_ports_in_parallel(monkeypatch):
    import zer0x.recon as recon

    monkeypatch.setattr(recon, "tcp_probe",
                        lambda h, p, timeout_s=2.0: (time.sleep(0.2), "closed")[1])
    started = time.monotonic()
    assert recon.tcp_scan("203.0.113.10", timeout_s=0.2) == []
    assert time.monotonic() - started < 1.5  # sequential: 15 x 0.2 = 3s


# -- binary discovery --------------------------------------------------------- #

def _runner_for(mapping):
    def runner(argv, **kwargs):
        return type("P", (), {"stdout": mapping.get(argv[0], ""), "stderr": ""})()
    return runner


PD_BANNER = "[INF] Current Version: v1.6.0\nhttps://github.com/projectdiscovery/httpx"


def test_httpxz_found_and_python_stub_never_used():
    from zer0x.toolpaths import resolve_tool

    which = lambda n: {"httpx": "/usr/bin/httpx",
                       "httpxz": "/usr/local/bin/httpxz"}.get(n)
    runner = _runner_for({"/usr/bin/httpx": "The httpx command line client",
                          "/usr/local/bin/httpxz": PD_BANNER})
    status = resolve_tool("httpx", which=which, runner=runner)
    assert status["ok"] is True
    assert status["binary"] == "httpxz"
    assert status["path"] == "/usr/local/bin/httpxz"
    assert status["source"] == "alternative"


def test_python_stub_alone_is_rejected():
    from zer0x.toolpaths import resolve_tool

    status = resolve_tool("httpx", which=lambda n: "/usr/bin/httpx" if n == "httpx" else None,
                          runner=_runner_for({"/usr/bin/httpx": "The httpx command line client"}))
    assert status["ok"] is False
    assert "tools.httpx" in status["note"]


def test_config_override_wins_and_is_verified():
    from zer0x.toolpaths import resolve_tool

    which = lambda n: {"myhttpx": "/opt/bin/myhttpx"}.get(n)
    status = resolve_tool("httpx", "myhttpx", which=which,
                          runner=_runner_for({"/opt/bin/myhttpx": PD_BANNER}))
    assert status["ok"] is True and status["source"] == "config"
    bad = resolve_tool("httpx", "myhttpx", which=which,
                       runner=_runner_for({"/opt/bin/myhttpx": "some other tool entirely"}))
    assert bad["ok"] is False  # override never silently replaced
    missing = resolve_tool("httpx", "nope", which=which, runner=_runner_for({}))
    assert missing["ok"] is False and missing["missing"] is True


def test_config_json_tools_override_loads(tmp_path):
    from zer0x.config import ToolConfig

    path = tmp_path / "config.json"
    path.write_text(json.dumps({"tools": {"httpx": "httpxz", "katana": "katanaz"}}),
                    encoding="utf-8")
    assert ToolConfig.load(path).tools == {"httpx": "httpxz", "katana": "katanaz"}
    path.write_text(json.dumps({"tools": {"bogus": "x"}}), encoding="utf-8")
    with pytest.raises(Exception):
        ToolConfig.load(path)


def test_doctor_reports_binary_name_and_path(monkeypatch):
    from zer0x import doctor

    monkeypatch.setattr(doctor.shutil, "which",
                        lambda n: {"httpx": "/usr/bin/httpx",
                                   "httpxz": "/usr/local/bin/httpxz"}.get(n))
    monkeypatch.setattr(doctor.subprocess, "run", _runner_for(
        {"/usr/bin/httpx": "The httpx command line client",
         "/usr/local/bin/httpxz": PD_BANNER}))
    status = doctor.tool_status("httpx", "projectdiscovery", optional=False)
    assert status["ok"] is True and status["binary"] == "httpxz"
    report = {"api": {"model": "m", "ok": True, "note": ""},
              "tools": [status],
              "config": {"path": "config.json", "ok": True, "note": ""},
              "call_log": {"calls": 0, "calls_today": 0, "prompt_tokens": 0,
                           "provider_tokens": 0, "path": "x", "by_kind": {},
                           "by_status": {}},
              "probe_calls": 0, "limits": {}}
    lines = doctor.render(report)
    assert any("httpxz at /usr/local/bin/httpxz" in line for line in lines)
