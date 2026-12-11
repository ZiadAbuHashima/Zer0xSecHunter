"""Research adoption: manifest, delta loop, exact dedup, IP dedup,
adaptive rate, auditable rejects.

Adopted from BBOT / reconFTW / Osmedeus / puredns / ProjectDiscovery
practice (see QA.md). The operator's exact-duplicate rule overrides
the research's shape/similarity dedup: similar URLs are never dropped.
"""

import urllib.error
from datetime import date

import zer0x.delta as delta_mod
from zer0x.crawl import split_urls
from zer0x.delta import collect_delta_names, run_delta_pass
from zer0x.http import GovernedClient, Response
from zer0x.interfaces import (
    Budget, Environment, HostRateLimiter, ScopeGate, StageContext,
    ToolResult,
)
from zer0x.manifest import (
    RecordingToolRunner, checked_summary, completeness, redact_command,
)
from zer0x.report import build_payload, render_markdown
from zer0x.stages_recon import PortScanStage
from zer0x.state import (
    AssetState, Authorization, Budgets, Host, PortFinding, RunState,
    ScanProfile, StateStore, TargetScope,
)


def make_ctx(tmp_path, *, hosts=(), tools=None, fetcher=None, binaries=None,
             scope=None):
    state = RunState(
        authorization=Authorization(program="example", scope_text="*.example.com",
                                    issued_on=date(2026, 12, 1)),
        scope=scope or TargetScope(apex="example.com"),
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
        budget=Budget(state.budgets), tools=tools or MissingTools(),
        env=Environment(), workdir=tmp_path, fetcher=fetcher,
        tool_binaries=binaries or {},
    )


class MissingTools:
    def run(self, argv, *, host=None, timeout_s=120.0, group=None):
        return ToolResult(argv=list(argv), exit_code=127,
                          stderr_tail="command not found")


# -- exact-duplicate-only URL removal (operator rule) -------------------- #

def test_similar_urls_all_kept_only_exact_duplicates_removed():
    urls = [
        "https://app.example.com/users/1",
        "https://app.example.com/users/2",          # path segment differs
        "https://app.example.com/search?id=1",
        "https://app.example.com/search?id=2",      # parameter value differs
        "https://app.example.com/search?id=1&page=2",  # query differs
        "https://app.example.com/users/1",          # exact duplicate
        "https://app.example.com/search?id=1",      # exact duplicate
    ]
    split = split_urls(urls, host="app.example.com")
    assert split.pages == urls[:5]
    assert split.duplicates == 2


# -- manifest ------------------------------------------------------------ #

def test_redact_command_masks_auth_and_keys():
    line = redact_command([
        "/usr/bin/katana", "-u", "https://app.example.com",
        "-H", "Authorization: Bearer secret-token-value",
        "-H", "Cookie: session=abc123",
    ])
    assert "secret-token-value" not in line
    assert "abc123" not in line
    assert "Authorization: <redacted>" in line
    assert line.startswith("katana ")


def test_completeness_verdicts():
    assert completeness("done", []) == ("complete", "")
    assert completeness("done", ["katana did not run: fallback"])[0] == "partial"
    assert completeness("done", ["crawl truncated by caps"])[0] == "truncated"
    assert completeness("skipped", ["skipped by operator"])[0] == "skipped"
    assert completeness("failed", [], "boom") == ("failed", "boom")
    assert checked_summary("liveness", input_count=9, output_count=2) == \
        "2 of 9 hosts checked"
    assert checked_summary("crawl", input_count=9, output_count=2) == ""


def test_recording_runner_records_version_and_redacted_command(tmp_path):
    class Fake:
        def run(self, argv, *, host=None, timeout_s=120.0, group=None):
            return ToolResult(argv=list(argv), exit_code=0, duration_s=1.5)

    invocations = []
    runner = RecordingToolRunner(Fake(), invocations, {"katana": "1.8.0"})
    runner.run(["katana", "-H", "Authorization: Bearer x"],
               host="app.example.com", max_output_bytes=1024)
    assert invocations[0]["tool"] == "katana"
    assert invocations[0]["version"] == "1.8.0"
    assert "Bearer x" not in invocations[0]["command"]


# -- delta loop ---------------------------------------------------------- #

class DeltaFetcher:
    def probe(self, url, *, max_bytes=2_000_000, timeout_s=None):
        host = url.split("//")[1].split("/")[0]
        if host.startswith("zer0x-"):
            return (404, {"server": "nginx"}, "text/html",
                    "<title>404</title>default vhost")
        if host == "api.example.com":
            return (200, {"server": "Apache"}, "text/html",
                    "<title>api real</title>content")
        raise urllib.error.URLError(ConnectionRefusedError(111, "refused"))

    get = probe


def test_delta_pass_checks_new_names_once_scope_checked(tmp_path, monkeypatch):
    ctx = make_ctx(tmp_path, hosts=[
        Host(host="www.example.com", state=AssetState.ALIVE, state_reason="answered 200")], fetcher=DeltaFetcher())
    ctx.state.discovered_names = [
        "api.example.com", "api.example.com", "evil.test",
        "www.example.com",  # already known
    ]
    monkeypatch.setattr(delta_mod, "resolve_status",
                        lambda name: (["203.0.113.20"], [], "resolved"))
    monkeypatch.setattr(delta_mod, "wildcard_baseline", lambda apex, probes=5: set())
    record = run_delta_pass(ctx)
    assert record["candidates"] == 2  # api + evil; dup/known removed
    assert record["checked"] == 1
    assert record["alive"] == 1
    assert ctx.state.hosts["api.example.com"].state is AssetState.ALIVE
    assert "evil.test" not in ctx.state.hosts
    assert "evil.test" in record["skipped_names"]
    # Second pass: no new candidates, original record preserved.
    again = run_delta_pass(ctx)
    assert again["checked"] == 1


def test_delta_collects_js_backend_hosts(tmp_path):
    from zer0x.state import JsAsset

    ctx = make_ctx(tmp_path, hosts=[
        Host(host="www.example.com", state=AssetState.ALIVE, state_reason="answered 200")])
    ctx.state.js_assets["https://www.example.com/app.js"] = JsAsset(
        url="https://www.example.com/app.js", host="www.example.com",
        backend_hosts=["internal.example.com"],
        api_bases=["https://api.example.com/v1"])
    assert collect_delta_names(ctx.state) == [
        "api.example.com", "internal.example.com"]


def test_delta_respects_scope_only_and_liveness_skip(tmp_path):
    ctx = make_ctx(tmp_path, scope=TargetScope(apex="example.com",
                                               scope_only=True))
    ctx.state.discovered_names = ["api.example.com"]
    record = run_delta_pass(ctx)
    assert record["checked"] == 0
    assert "scope-only" in record["reason"]


# -- portscan IP dedup --------------------------------------------------- #

def test_nmap_once_per_shared_ip(tmp_path, monkeypatch):
    import zer0x.stages_recon as stages_recon

    monkeypatch.setattr(stages_recon, "tcp_scan", lambda *a, **k: [])
    hosts = [
        Host(host="a.example.com", state=AssetState.ALIVE, state_reason="answered 200",
             ips=["203.0.113.10"], ports=[PortFinding(port=443)]),
        Host(host="b.example.com", state=AssetState.ALIVE, state_reason="answered 200",
             ips=["203.0.113.10"], ports=[PortFinding(port=443)]),
        Host(host="c.example.com", state=AssetState.ALIVE, state_reason="answered 200",
             ips=["203.0.113.11"], ports=[PortFinding(port=443)]),
    ]

    class FakeNmap:
        def __init__(self):
            self.calls = []

        def run(self, argv, *, host=None, timeout_s=120.0, group=None):
            argv = [str(a) for a in argv]
            self.calls.append(argv)
            out = argv[argv.index("-oX") + 1]
            with open(out, "w", encoding="utf-8") as handle:
                handle.write(
                    '<?xml version="1.0"?><nmaprun><host>'
                    '<address addr="203.0.113.10" addrtype="ipv4"/>'
                    '<ports><port protocol="tcp" portid="443">'
                    '<state state="open"/><service name="https" '
                    'product="nginx" version="1.24"/></port></ports>'
                    "</host></nmaprun>")
            stdout = tmp_path / f"out-{len(self.calls)}.txt"
            stdout.write_text("text", encoding="utf-8")
            return ToolResult(argv=argv, exit_code=0,
                              stdout_path=str(stdout), parsed_ok=True)

    tools = FakeNmap()
    ctx = make_ctx(tmp_path, hosts=hosts, tools=tools,
                   binaries={"naabu": "", "nmap": "nmap"})
    artifact = PortScanStage().run(ctx)
    assert len(tools.calls) == 2  # one per unique IP, not per hostname
    assert [call[-1] for call in tools.calls] == ["203.0.113.10", "203.0.113.11"]
    for name in ("a.example.com", "b.example.com", "c.example.com"):
        ports = {p.port: p for p in ctx.state.hosts[name].ports}
        assert ports[443].product == "nginx"
    assert any("deduplicated by IP" in note for note in artifact.notes)


# -- adaptive rate ------------------------------------------------------- #

def test_governed_client_backs_off_on_429_and_recovers(tmp_path):
    limiter = HostRateLimiter(rps_per_host=10, global_rps=100)
    statuses = iter([429, 200, 200, 200])

    class Transport:
        def get(self, url, *, timeout_s=15.0, max_bytes=None):
            return Response(url=url, status=next(statuses),
                            headers={}, content_type="text/html", body="ok")

    ctx = make_ctx(tmp_path, hosts=[
        Host(host="app.example.com", state=AssetState.ALIVE, state_reason="answered 200")])
    client = GovernedClient(Transport(), gate=ScopeGate(ctx.state.scope),
                            limiter=limiter, budget=Budget(ctx.state.budgets))
    for _ in range(4):
        client.get("https://app.example.com/")
    actions = [e["action"] for e in limiter.adaptive_events]
    assert actions[0] == "backoff"
    assert "recover" in actions


# -- rejects auditable --------------------------------------------------- #

def test_rejects_list_every_non_answering_host(tmp_path):
    hosts = [
        Host(host="www.example.com", state=AssetState.ALIVE, state_reason="answered 200"),
        Host(host="wild.example.com", state=AssetState.WILDCARD_SUSPECT,
             state_reason="identical to wildcard baseline"),
        Host(host="gone.example.com", state=AssetState.NXDOMAIN,
             state_reason="no A/AAAA"),
        Host(host="new.example.com", state=AssetState.DISCOVERED,
             state_reason=""),
        Host(host="blocked.example.com", state=AssetState.BLOCKED,
             state_reason="hard block"),
    ]
    ctx = make_ctx(tmp_path, hosts=hosts)
    payload = build_payload(ctx.state)
    rejects = {row["host"]: row for row in payload["rejects"]}
    assert set(rejects) == {"wild.example.com", "gone.example.com",
                            "new.example.com", "blocked.example.com"}
    assert rejects["wild.example.com"]["reason"]
    markdown = render_markdown(ctx.state, payload)
    assert "Rejects" in markdown
    assert "wild.example.com" in markdown
    assert "1 of 5 hosts checked" in markdown
