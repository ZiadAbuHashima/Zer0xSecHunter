"""Phase-4 audit fix: points 16 (nmap config), 20 (update origin),
17 (authorization expiry - rejected paperwork gate, informational only).

Updater tests use local bare-repo fixtures only - no network. The
ssh/https origin forms are accepted via git insteadOf rewrites that
point the fetch at the local bare repo, while the configured origin
URL itself is the real GitHub form under test.
"""

from __future__ import annotations

import io
import json
import subprocess
from datetime import date, timedelta
from pathlib import Path

import pytest

from zer0x import updater
from zer0x.config import ToolConfig
from zer0x.console import Console
from zer0x.export import build_export
from zer0x.interfaces import (
    Budget, Environment, HostRateLimiter, ManualCheckpoint, PipelineRunner,
    ScopeGate, StageContext, ToolResult,
)
from zer0x.manifest import RecordingToolRunner
from zer0x.report import build_payload, render_markdown
from zer0x.state import (
    AssetState, Authorization, Budgets, Host, PortFinding, RunState,
    ScanProfile, StateStore, TargetScope,
)
import zer0x.stages_recon as stages_recon
from zer0x.stages_recon import PortScanStage, ScopeStage
from zer0x.toolargs import (
    nmap_service_args, resolve_nmap_args, validate_nmap_extra_args,
)

DEFAULT_ARGS = ["--open", "-sV", "--version-light", "-T3",
                "--max-retries", "2", "--host-timeout", "60s",
                "--max-parallelism", "10", "-p", "80,443"]


# -- point 16: nmap config wired through a resolver ---------------------- #

def test_nmap_default_unchanged_when_config_absent():
    assert nmap_service_args([443, 80]) == DEFAULT_ARGS
    resolved = resolve_nmap_args([80, 443], state_profile=ScanProfile(),
                                 config=None)
    assert resolved.args == DEFAULT_ARGS
    assert resolved.profile == "safe" and resolved.source == "default"


def test_each_nmap_profile_changes_the_command():
    safe = nmap_service_args([80], profile="safe")
    service = nmap_service_args([80], profile="service")
    vuln = nmap_service_args([80], profile="vuln_opt_in")
    assert len({tuple(safe), tuple(service), tuple(vuln)}) == 3
    assert "--version-light" in safe and "--script" not in safe
    assert service[service.index("--version-intensity") + 1] == "7"
    assert "--script" not in service
    assert vuln[vuln.index("--script") + 1] == "vuln"
    for args in (safe, service, vuln):  # invariants never widen
        assert "-Pn" not in args and "--open" in args
        assert args[args.index("-p") + 1] == "80"
        assert args[args.index("--host-timeout") + 1] == "60s"
    # OS detection only where raw sockets actually work, never safe.
    assert "-O" in nmap_service_args([80], profile="service",
                                     can_use_raw_sockets=True)
    assert "-O" not in nmap_service_args([80], profile="safe",
                                         can_use_raw_sockets=True)
    assert "-O" not in nmap_service_args([80], profile="service")
    with pytest.raises(ValueError, match="unknown nmap_profile"):
        nmap_service_args([80], profile="aggressive")


def test_nmap_extra_args_applied_before_port_list():
    args = nmap_service_args(
        [443, 80], profile="service",
        extra_args=["-T4", "--max-retries=1", "--host-timeout", "120s", "-n"])
    assert args.index("-T4") < args.index("-p")
    assert "--max-retries=1" in args and "-n" in args
    assert args[args.index("-p") + 1] == "80,443"
    assert validate_nmap_extra_args(["-T", "2"]) == ["-T", "2"]


@pytest.mark.parametrize("extra", [
    ["-oN", "/tmp/out"], ["-oX", "/tmp/out.xml"], ["-oA", "/tmp/out"],
    ["--script", "/tmp/evil.nse"], ["--script=vuln"], ["--script-args", "x=1"],
    ["-sC"], ["-A"], ["-iL", "targets.txt"], ["-iR", "10"],
    ["-p", "1-65535"], ["-p80"], ["--top-ports", "1000"], ["-F"],
    ["203.0.113.9"], ["-sU"], ["-sS"], ["-D", "1.2.3.4"], ["-S", "1.2.3.4"],
    ["--proxies", "socks4://127.0.0.1:9050"], ["--dns-servers", "8.8.8.8"],
    ["--excludefile", "x"], ["--resume", "scan"], ["--stylesheet", "x.xsl"],
    ["--datadir", "/tmp"], ["--bogus-flag"],
    ["--max-retries", "99"], ["--host-timeout", "abc"],
    ["--version-intensity", "42"], ["--max-parallelism"],
])
def test_nmap_dangerous_extra_args_rejected(extra):
    with pytest.raises(ValueError, match="nmap extra arg"):
        validate_nmap_extra_args(extra)
    with pytest.raises(ValueError, match="nmap extra arg"):
        nmap_service_args([80], extra_args=extra)


def test_nmap_config_section_and_aliases_and_load_rejection(tmp_path):
    cfg = ToolConfig.model_validate(
        {"nmap": {"profile": "service", "extra_args": ["-T4"]}})
    assert cfg.nmap.profile == "service" and cfg.nmap.extra_args == ["-T4"]
    alias = ToolConfig.model_validate(
        {"nmap": {"nmap_profile": "vuln_opt_in", "nmap_extra_args": []}})
    assert alias.nmap.profile == "vuln_opt_in" and alias.nmap.extra_args == []
    assert ToolConfig().nmap.profile is None  # absent = defaults unchanged
    with pytest.raises(Exception, match="not allowed"):
        ToolConfig.model_validate({"nmap": {"extra_args": ["-oN", "/tmp/x"]}})
    with pytest.raises(Exception, match="unknown nmap_profile"):
        ToolConfig.model_validate({"nmap": {"profile": "loud"}})
    # Template round-trips through load (config-init writes it).
    path = tmp_path / "config.json"
    path.write_text(json.dumps(ToolConfig().template()), encoding="utf-8")
    assert ToolConfig.load(path).nmap.profile is None


def test_nmap_state_profile_validated_at_entry():
    profile = ScanProfile(nmap_profile="service", nmap_extra_args=["-T4"])
    assert profile.nmap_profile == "service"
    with pytest.raises(Exception, match="not allowed"):
        ScanProfile(nmap_extra_args=["--script", "/tmp/evil.nse"])
    with pytest.raises(Exception, match="unknown nmap_profile"):
        ScanProfile(nmap_profile="nope")


def test_resolver_config_overrides_state_and_records_source():
    state = ScanProfile(nmap_profile="safe", nmap_extra_args=["-T2"])
    cfg = ToolConfig.model_validate(
        {"nmap": {"profile": "service", "extra_args": ["-T4"]}}).nmap
    resolved = resolve_nmap_args([80], state_profile=state, config=cfg)
    assert resolved.profile == "service"
    assert "-T4" in resolved.args and "-T2" not in resolved.args
    assert resolved.source == "config.json nmap"
    assert "profile=service" in resolved.describe()
    state_only = resolve_nmap_args([80], state_profile=state)
    assert "-T2" in state_only.args and state_only.source == "state profile"


class _FakeNmap:
    def __init__(self, tmp_path):
        self.tmp_path = tmp_path
        self.calls: list[list[str]] = []

    def run(self, argv, *, host=None, timeout_s=120.0, group=None):
        argv = [str(a) for a in argv]
        self.calls.append(argv)
        out = argv[argv.index("-oX") + 1]
        Path(out).write_text(
            '<?xml version="1.0"?><nmaprun><host>'
            '<address addr="203.0.113.10" addrtype="ipv4"/><ports>'
            '<port protocol="tcp" portid="80"><state state="open"/>'
            '<service name="http" product="nginx" version="1.25"/></port>'
            "</ports></host></nmaprun>", encoding="utf-8")
        stdout = self.tmp_path / "nmap-stdout.txt"
        stdout.write_text("text\n", encoding="utf-8")
        return ToolResult(argv=argv, exit_code=0, stdout_path=str(stdout),
                          parsed_ok=True)


def _portscan_ctx(tmp_path, monkeypatch, *, profile=None, tool_config=None):
    monkeypatch.setattr(stages_recon, "tcp_scan", lambda *a, **k: [])
    state = RunState(
        authorization=Authorization(scope_text="example.com",
                                    issued_on=date(2026, 12, 1)),
        scope=TargetScope(apex="example.com"),
        profile=profile or ScanProfile(), budgets=Budgets())
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    host = Host(host="example.com", state=AssetState.ALIVE,
                state_reason="answered 200",
                ports=[PortFinding(port=80), PortFinding(port=443)])
    state.hosts[host.host] = host
    store.upsert_host(host)
    fake = _FakeNmap(tmp_path)
    invocations: list = []
    ctx = StageContext(
        state=state, store=store, gate=ScopeGate(state.scope),
        limiter=HostRateLimiter(rps_per_host=50, global_rps=100),
        budget=Budget(state.budgets),
        tools=RecordingToolRunner(fake, invocations),
        env=Environment(), workdir=tmp_path,
        console=Console(stream=io.StringIO(), color=False),
        tool_binaries={"naabu": "", "nmap": "nmap"},
        tool_config=tool_config, tool_invocations=invocations)
    return ctx, fake, invocations


def test_portscan_stage_uses_config_and_records_settings(tmp_path, monkeypatch):
    cfg = ToolConfig.model_validate(
        {"nmap": {"profile": "service", "extra_args": ["-T4"]}})
    ctx, fake, invocations = _portscan_ctx(tmp_path, monkeypatch,
                                           tool_config=cfg)
    artifact = PortScanStage().run(ctx)
    assert len(fake.calls) == 1
    argv = fake.calls[0]
    # nmap primary discovery: same profile/extra args, --top-ports 1000
    # instead of a preset -p list, discovery host-timeout 300s.
    expected = nmap_service_args([80, 443], profile="service",
                                 extra_args=["-T4"])[:-2]
    expected[expected.index("--host-timeout") + 1] = "300s"
    assert argv[1:-3] == expected + ["--top-ports", "1000"]
    notes = "\n".join(artifact.notes)
    assert "nmap settings: profile=service extra_args=-T4 " \
           "source=config.json nmap" in notes
    assert "nmap command for example.com: nmap " in notes
    assert "--version-intensity 7" in notes and "--top-ports 1000" in notes
    # Manifest invocation record carries the actual command too.
    assert invocations and invocations[0]["tool"] == "nmap"
    assert "--version-intensity 7" in invocations[0]["command"]
    assert "-T4" in invocations[0]["command"]


def test_portscan_stage_default_command_unchanged(tmp_path, monkeypatch):
    ctx, fake, _inv = _portscan_ctx(tmp_path, monkeypatch)
    artifact = PortScanStage().run(ctx)
    # Default = nmap primary discovery: plain-nmap top-1000 set, no
    # -Pn, discovery host-timeout 300s (fingerprint default is 60s).
    expected = DEFAULT_ARGS[:-2]
    expected[expected.index("--host-timeout") + 1] = "300s"
    assert fake.calls[0][1:-3] == expected + ["--top-ports", "1000"]
    assert "-Pn" not in fake.calls[0]
    assert any("profile=safe" in note and "source=default" in note
               for note in artifact.notes)


# -- point 17: expiry informational only, run proceeds ------------------- #

def _expired_state() -> RunState:
    return RunState(
        authorization=Authorization(
            scope_text="example.com (operator-confirmed scope)",
            issued_on=date.today() - timedelta(days=30),
            expires_on=date.today() - timedelta(days=1)),
        scope=TargetScope(apex="example.com"),
        profile=ScanProfile(), budgets=Budgets())


def test_expired_saved_state_run_proceeds_and_is_noted(tmp_path):
    state = _expired_state()
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    ctx = StageContext(
        state=state, store=store, gate=ScopeGate(state.scope),
        limiter=HostRateLimiter(rps_per_host=50, global_rps=100),
        budget=Budget(state.budgets), tools=object(), env=Environment(),
        workdir=tmp_path, console=Console(stream=io.StringIO(), color=False))
    runner = PipelineRunner(store=store, ctx=ctx, stages=[ScopeStage()],
                            checkpoint=ManualCheckpoint(answers={}))
    artifacts = runner.run()  # must NOT raise PermissionError
    assert artifacts and artifacts[0].count == 1
    notes = "\n".join(state.stage_runs[-1].notes)
    assert "expiry date in saved state is in the past" in notes
    assert "informational only, run proceeds" in notes
    payload = build_payload(state)
    assert "informational only" in payload["authorization"]["expiry_note"]
    assert "informational only" in render_markdown(state, payload)
    assert "informational only" in build_export(state)["authorization"]["expiry_note"]
    assert payload["coverage"]["nmap"] == {"profile": "safe", "extra_args": []}


def test_no_expiry_no_note():
    state = _expired_state()
    state.authorization.expires_on = None
    assert build_payload(state)["authorization"]["expiry_note"] == ""


# -- point 20: update origin verified ------------------------------------ #

def _git(cwd: Path, *args: str) -> str:
    result = subprocess.run(["git", "-C", str(cwd), *args],
                            capture_output=True, text=True, check=True)
    return result.stdout.strip()


@pytest.fixture()
def bare_remote(tmp_path: Path) -> Path:
    seed = tmp_path / "seed"
    (seed / "zer0x").mkdir(parents=True)
    _git(seed, "init", "-q", "-b", "main")
    _git(seed, "config", "user.email", "t@t")
    _git(seed, "config", "user.name", "t")
    (seed / "zer0x" / "__init__.py").write_text('__version__ = "1.0.0"\n')
    (seed / ".gitignore").write_text(
        "config.yaml\nconfig.json\n*.db\nai-cache.json\nzer0x-run/\n.zer0x/\n")
    _git(seed, "add", "-A")
    _git(seed, "commit", "-qm", "v1")
    (seed / "zer0x" / "__init__.py").write_text('__version__ = "2.0.0"\n')
    _git(seed, "add", "-A")
    _git(seed, "commit", "-qm", "v2")
    bare = tmp_path / "remote.git"
    subprocess.run(["git", "clone", "-q", "--bare", str(seed), str(bare)],
                   check=True)
    return bare


def _clone_behind(tmp_path: Path, bare: Path, name: str = "clone") -> Path:
    root = tmp_path / name
    subprocess.run(["git", "clone", "-q", str(bare), str(root)], check=True)
    _git(root, "config", "user.email", "t@t")
    _git(root, "config", "user.name", "t")
    _git(root, "reset", "-q", "--hard", "HEAD~1")
    (root / "config.yaml").write_text("api_key: KEEP-ME\n")
    run = root / "zer0x-run"
    run.mkdir(exist_ok=True)
    (run / "run.db").write_bytes(b"sqlite-bytes")
    return root


@pytest.mark.parametrize("url", [
    "https://github.com/ZiadAbuHashima/Zer0xSecHunter.git",
    "https://github.com/ZiadAbuHashima/Zer0xSecHunter",
    "https://github.com/ziadabuhashima/zer0xsechunter.git/",
    "git@github.com:ZiadAbuHashima/Zer0xSecHunter.git",
    "git@github.com:ZiadAbuHashima/Zer0xSecHunter",
    "ssh://git@github.com/ZiadAbuHashima/Zer0xSecHunter.git",
    "git://github.com/ZiadAbuHashima/Zer0xSecHunter.git",
])
def test_normalize_remote_url_accepted_forms(url):
    assert updater.normalize_remote_url(url) == \
        "github.com/ziadabuhashima/zer0xsechunter"


@pytest.mark.parametrize("url", [
    "https://github.com/SomeoneElse/Zer0xSecHunter.git",
    "https://evil.example/ZiadAbuHashima/Zer0xSecHunter.git",
    "https://github.com/ZiadAbuHashima/Zer0xSecHunter/extra",
    "/tmp/remote.git", "",
])
def test_normalize_remote_url_rejects_other_repos(url):
    assert updater.normalize_remote_url(url) != \
        "github.com/ziadabuhashima/zer0xsechunter"


def test_correct_origin_updates_and_records_commits(tmp_path, bare_remote):
    root = _clone_behind(tmp_path, bare_remote)
    before = _git(root, "rev-parse", "HEAD")
    lines: list[str] = []
    assert updater.update(root, remote=str(bare_remote),
                          out=lines.append) == 0
    after = _git(root, "rev-parse", "HEAD")
    assert before != after and updater.read_version(root) == "2.0.0"
    record = json.loads((root / ".zer0x" / "last-update.json").read_text())
    assert record["previous_head"] == before
    assert record["new_head"] == after
    assert record["branch"] == "main" and record["origin"]
    assert any(f"{before[:8]} -> {after[:8]}" in line for line in lines)
    assert (root / "config.yaml").read_text() == "api_key: KEEP-ME\n"


def test_wrong_origin_refused_untouched(tmp_path, bare_remote):
    root = _clone_behind(tmp_path, bare_remote)
    _git(root, "remote", "set-url", "origin",
         "https://github.com/SomeoneElse/Zer0xSecHunter.git")
    before = _git(root, "rev-parse", "HEAD")
    with pytest.raises(updater.UpdateError) as excinfo:
        updater.update(root, remote=updater.DEFAULT_REMOTE,
                       out=lambda *_: None)
    message = str(excinfo.value)
    assert "\n" not in message and "nothing touched" in message
    assert "someoneelse" in message
    assert _git(root, "rev-parse", "HEAD") == before
    assert updater.read_version(root) == "1.0.0"
    assert (root / "config.yaml").read_text() == "api_key: KEEP-ME\n"
    assert (root / "zer0x-run" / "run.db").read_bytes() == b"sqlite-bytes"
    assert not (root / ".zer0x" / "last-update.json").exists()
    # --check refuses the same way, before any fetch.
    with pytest.raises(updater.UpdateError, match="nothing touched"):
        updater.update(root, check_only=True, out=lambda *_: None)
    assert _git(root, "rev-parse", "HEAD") == before


def _instead_of(monkeypatch, bare: Path, url: str) -> None:
    """Redirect fetch transport to the local fixture via env config
    (GIT_CONFIG_*): the origin under verification stays the real
    GitHub URL; only the transport is local, no network."""
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", f"url.{bare}.insteadOf")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", url)


def test_ssh_form_origin_accepted(tmp_path, bare_remote, monkeypatch):
    root = _clone_behind(tmp_path, bare_remote)
    ssh_url = "git@github.com:ZiadAbuHashima/Zer0xSecHunter.git"
    _git(root, "remote", "set-url", "origin", ssh_url)
    _instead_of(monkeypatch, bare_remote, ssh_url)
    lines: list[str] = []
    assert updater.update(root, out=lines.append) == 0  # default remote
    assert updater.read_version(root) == "2.0.0"
    assert any("github.com/ziadabuhashima/zer0xsechunter" in line
               for line in lines)


def test_https_form_origin_without_dotgit_accepted(tmp_path, bare_remote,
                                                   monkeypatch):
    root = _clone_behind(tmp_path, bare_remote)
    https_url = "https://github.com/ZiadAbuHashima/Zer0xSecHunter"
    _git(root, "remote", "set-url", "origin", https_url)
    _instead_of(monkeypatch, bare_remote, https_url)
    assert updater.update(root, out=lambda *_: None) == 0
    assert updater.read_version(root) == "2.0.0"


def test_wrong_branch_refused_untouched(tmp_path, bare_remote):
    root = _clone_behind(tmp_path, bare_remote)
    _git(root, "switch", "-qc", "feature")
    before = _git(root, "rev-parse", "HEAD")
    with pytest.raises(updater.UpdateError, match="local branch is 'feature'"):
        updater.update(root, remote=str(bare_remote), out=lambda *_: None)
    assert _git(root, "rev-parse", "HEAD") == before
    assert (root / "config.yaml").read_text() == "api_key: KEEP-ME\n"


def test_diverged_history_refused_before_recording(tmp_path, bare_remote):
    root = _clone_behind(tmp_path, bare_remote)
    (root / "local.txt").write_text("local commit\n")
    _git(root, "add", "local.txt")
    _git(root, "commit", "-qm", "local divergent")
    before = _git(root, "rev-parse", "HEAD")
    with pytest.raises(updater.UpdateError, match="diverged"):
        updater.update(root, remote=str(bare_remote), out=lambda *_: None)
    assert _git(root, "rev-parse", "HEAD") == before
    assert not (root / ".zer0x" / "last-update.json").exists()


def test_nmap_top_ports_config_overrides_default_1000(tmp_path, monkeypatch):
    cfg = ToolConfig.model_validate({"nmap": {"top_ports": 100}})
    ctx, fake, _inv = _portscan_ctx(tmp_path, monkeypatch, tool_config=cfg)
    artifact = PortScanStage().run(ctx)
    argv = fake.calls[0]
    assert argv[argv.index("--top-ports") + 1] == "100"
    # Coverage notes report the configured set, not the default.
    assert any("--top-ports 100" in note for note in artifact.notes)
    assert not any("--top-ports 1000" in note for note in artifact.notes)
