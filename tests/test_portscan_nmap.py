"""nmap is the PRIMARY port scanner, bounded so it never freezes Kali.

Operator's original spec, restored: nmap does discovery + service
versions by default (--top-ports 100, never the default top-1000,
sequential per unique IP, --host-timeout). naabu is opt-in only.
Regression context: an unbounded nmap once froze Kali in a VM, and a
later design demoted nmap to fingerprinting naabu's ports - when naabu
did not run, only a builtin 15-port scan remained.
"""

import io
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import date

import pytest

import zer0x.recon as recon
import zer0x.stages_recon as stages_recon
from zer0x.console import Console
from zer0x.interfaces import (
    Budget,
    Environment,
    HostRateLimiter,
    ScopeGate,
    StageContext,
    ToolResult,
)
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
from zer0x.stages_recon import PortScanStage
from zer0x.toolargs import nmap_service_args


def _xml(host: str, services: dict[int, tuple[str, str, str]]) -> str:
    ports = "".join(
        f'<port protocol="tcp" portid="{port}"><state state="open"/>'
        f'<service name="{name}" product="{product}" version="{version}"/></port>'
        for port, (name, product, version) in sorted(services.items())
    )
    return (
        '<?xml version="1.0"?><nmaprun><host>'
        f'<address addr="203.0.113.10" addrtype="ipv4"/>'
        f'<hostnames><hostname name="{host}"/></hostnames>'
        f"<ports>{ports}</ports></host></nmaprun>"
    )


class FakeNmap:
    """Answers nmap calls the way the real binary does: XML in the -oX
    file, plain text on stdout. `services` is per host; hosts in
    `timeouts` return the executor's timeout result, hosts in `raises`
    blow up."""

    def __init__(self, tmp_path, services, *, timeouts=(), raises=()):
        self.tmp_path = tmp_path
        self.services = services
        self.timeouts = set(timeouts)
        self.raises = set(raises)
        self.calls: list[list[str]] = []

    def run(self, argv, *, host=None, timeout_s=120.0, group=None):
        argv = [str(a) for a in argv]
        self.calls.append(argv)
        assert argv[0] == "nmap", f"unexpected tool call: {argv}"
        if host in self.raises:
            raise RuntimeError("nmap exploded")
        stdout = self.tmp_path / f"nmap-stdout-{len(self.calls)}.txt"
        stdout.write_text("Nmap scan report (plain text, not XML)\n", encoding="utf-8")
        if host in self.timeouts:
            return ToolResult(argv=argv, exit_code=124, stdout_path=str(stdout),
                              stderr_tail="timeout", note="timeout")
        out = argv[argv.index("-oX") + 1]
        with open(out, "w", encoding="utf-8") as handle:
            handle.write(_xml(host, self.services.get(host, {})))
        return ToolResult(argv=argv, exit_code=0, stdout_path=str(stdout),
                          parsed_ok=True)


def make_ctx(tmp_path, monkeypatch, *, hosts, tools):
    # The built-in connect scan is not under test here; no real sockets.
    monkeypatch.setattr(stages_recon, "tcp_scan", lambda *a, **k: [])
    state = RunState(
        authorization=Authorization(
            program="example", scope_text="*.example.com",
            issued_on=date(2026, 12, 1),
        ),
        scope=TargetScope(apex="example.com"),
        profile=ScanProfile(),
        budgets=Budgets(),
    )
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    for host in hosts:
        state.hosts[host.host] = host
        store.upsert_host(host)
    stream = io.StringIO()
    ctx = StageContext(
        state=state,
        store=store,
        gate=ScopeGate(state.scope),
        limiter=HostRateLimiter(rps_per_host=50, global_rps=100),
        budget=Budget(state.budgets),
        tools=tools,
        env=Environment(),
        workdir=tmp_path,
        console=Console(stream=stream, color=False),
        # nmap primary by default; naabu absent and not configured.
        tool_binaries={"naabu": "", "nmap": "nmap"},
    )
    return ctx, stream


def alive(name, ports=()):
    return Host(
        host=name,
        state=AssetState.ALIVE,
        state_reason="answered 200",
        ports=[PortFinding(port=port) for port in ports],
    )


# -- the argument builder --------------------------------------------------- #

def test_nmap_args_only_the_open_ports_bounded():
    args = nmap_service_args([443, 80, 80])
    assert args[args.index("-p") + 1] == "80,443"
    assert "-Pn" in args
    assert "--open" in args
    assert args[args.index("--host-timeout") + 1] == "60s"
    assert args[args.index("--max-parallelism") + 1] == "10"
    assert "-sV" in args and "--version-light" in args
    assert "--script" not in args


def test_nmap_args_refuse_an_empty_port_list():
    # No ports must mean "do not run nmap", never "scan the top 1000".
    with pytest.raises(ValueError):
        nmap_service_args([])


# -- the stage -------------------------------------------------------------- #

def test_nmap_per_host_exact_ports_and_own_services(tmp_path, monkeypatch):
    hosts = [
        alive("app.example.com", ports=[443, 80]),
        alive("ssh.example.com", ports=[22]),
        alive("bare.example.com", ports=[]),
    ]
    tools = FakeNmap(tmp_path, {
        "app.example.com": {80: ("http", "nginx", "1.24.0"),
                            443: ("https", "nginx", "1.24.0")},
        "ssh.example.com": {22: ("ssh", "OpenSSH", "9.6")},
    })
    ctx, stream = make_ctx(tmp_path, monkeypatch, hosts=hosts, tools=tools)

    artifact = PortScanStage().run(ctx)

    # nmap primary: one sequential discovery+service call per host/IP,
    # bounded --top-ports 100 (never nmap's default top-1000), even for
    # the host with no preset ports - discovery is nmap's job now.
    assert [call[-1] for call in tools.calls] == [
        "app.example.com", "bare.example.com", "ssh.example.com",
    ]
    for call in tools.calls:
        assert call[call.index("--top-ports") + 1] == "100"
        assert "-Pn" in call and "-sV" in call
        assert call[call.index("--host-timeout") + 1] == "60s"
    assert any("nmap primary" in note for note in artifact.notes)
    # Each host carries ITS OWN parsed services, not the first host's.
    app = {p.port: p for p in ctx.state.hosts["app.example.com"].ports}
    ssh = {p.port: p for p in ctx.state.hosts["ssh.example.com"].ports}
    assert app[80].service == "http" and app[443].product == "nginx"
    assert ssh[22].service == "ssh" and ssh[22].product == "OpenSSH"
    assert ctx.state.hosts["bare.example.com"].ports == []
    assert artifact.count == 3
    out = stream.getvalue()
    assert "[portscan] 1/3 nmap hosts (app.example.com)" in out


def test_nmap_timeout_keeps_ports_and_stage_completes(tmp_path, monkeypatch):
    hosts = [
        alive("slow.example.com", ports=[80, 443]),
        alive("app.example.com", ports=[8080]),
    ]
    tools = FakeNmap(
        tmp_path,
        {"app.example.com": {8080: ("http-proxy", "squid", "6.1")}},
        timeouts={"slow.example.com"},
    )
    ctx, _stream = make_ctx(tmp_path, monkeypatch, hosts=hosts, tools=tools)

    artifact = PortScanStage().run(ctx)

    slow = ctx.state.hosts["slow.example.com"]
    assert [p.port for p in slow.ports] == [80, 443]  # discovery intact
    app = ctx.state.hosts["app.example.com"]
    assert app.ports[0].service == "http-proxy"  # later hosts still run
    assert any(
        "nmap timed out on slow.example.com" in note
        for note in artifact.notes
    )
    assert any("INCOMPLETE" in note for note in artifact.notes)


def test_nmap_failure_keeps_ports_and_stage_completes(tmp_path, monkeypatch):
    hosts = [alive("app.example.com", ports=[80])]
    tools = FakeNmap(tmp_path, {}, raises={"app.example.com"})
    ctx, _stream = make_ctx(tmp_path, monkeypatch, hosts=hosts, tools=tools)

    artifact = PortScanStage().run(ctx)

    assert [p.port for p in ctx.state.hosts["app.example.com"].ports] == [80]
    assert any("nmap failed on app.example.com" in note
               for note in artifact.notes)


# -- built-in connect scan socket cap --------------------------------------- #

def test_tcp_scan_total_sockets_capped_across_hosts(monkeypatch):
    lock = threading.Lock()
    current = 0
    peak = 0

    def fake_probe(host, port, timeout_s=2.0):
        nonlocal current, peak
        with lock:
            current += 1
            peak = max(peak, current)
        time.sleep(0.05)
        with lock:
            current -= 1
        return "closed"

    monkeypatch.setattr(recon, "tcp_probe", fake_probe)
    # 10 hosts x 15 ports would be 150 simultaneous sockets uncapped.
    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(
            lambda i: recon.tcp_scan(f"203.0.113.{i}", timeout_s=0.2),
            range(10),
        ))
    assert results == [[]] * 10
    assert peak <= recon.TCP_SCAN_MAX_SOCKETS


def test_naabu_not_used_by_default_even_when_present(tmp_path, monkeypatch):
    hosts = [alive("app.example.com")]
    tools = FakeNmap(tmp_path, {"app.example.com": {443: ("https", "nginx", "1.24")}})
    ctx, _ = make_ctx(tmp_path, monkeypatch, hosts=hosts, tools=tools)
    ctx.tool_binaries = {"naabu": "naabu", "nmap": "nmap"}
    PortScanStage().run(ctx)
    assert tools.calls and all(c[0] == "nmap" for c in tools.calls)


def test_nmap_missing_builtin_only_no_naabu_substitution(tmp_path, monkeypatch):
    hosts = [alive("app.example.com")]
    tools = FakeNmap(tmp_path, {})
    ctx, stream = make_ctx(tmp_path, monkeypatch, hosts=hosts, tools=tools)
    ctx.tool_binaries = {"naabu": "naabu", "nmap": ""}
    artifact = PortScanStage().run(ctx)
    assert tools.calls == []  # neither nmap nor naabu invoked
    assert any("builtin connect scan only" in n for n in artifact.notes)
    assert "nmap not found" in stream.getvalue()


def test_cdn_target_scanned_80_443_only(tmp_path, monkeypatch):
    host = alive("cdn.example.com")
    host.cdn = "cloudflare"
    tools = FakeNmap(tmp_path, {"cdn.example.com": {443: ("https", "cloudflare", "")}})
    ctx, _ = make_ctx(tmp_path, monkeypatch, hosts=[host], tools=tools)
    PortScanStage().run(ctx)
    call = tools.calls[0]
    assert call[call.index("-p") + 1] == "80,443"
    assert "--top-ports" not in call
