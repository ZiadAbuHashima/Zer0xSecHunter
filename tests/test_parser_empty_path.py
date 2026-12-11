"""Regression: empty stdout_path crashed enumerate with IsADirectoryError.

Path("") is Path("."), which exists() - so a missing subfinder's stub
result (stdout_path="") passed the parsers' exists() check and then
read_text() raised IsADirectoryError, killing the whole run with a
traceback. Every parser must return empty for an empty, missing or
directory path, and EnumerateStage without subfinder must complete on
the crt.sh + apex fallback.
"""

from __future__ import annotations

from datetime import date

import pytest

from zer0x.interfaces import (
    Budget,
    Environment,
    HostRateLimiter,
    ScopeGate,
    StageContext,
)
from zer0x.recon import (
    parse_dnsx_jsonl,
    parse_httpx_jsonl,
    parse_naabu_jsonl,
    parse_nmap_xml,
    parse_subfinder_jsonl,
    read_stdout_text,
    readable_file,
)
from zer0x.stages import parse_katana_jsonl
from zer0x.stages_recon import EnumerateStage
from zer0x.state import (
    Authorization,
    Budgets,
    RunState,
    ScanProfile,
    StateStore,
    TargetScope,
)

BAD_PATHS = ["", "   ", ".", None, "/nonexistent/definitely-not-here.out"]


@pytest.mark.parametrize("path", BAD_PATHS)
def test_parsers_return_empty_for_bad_paths(path):
    assert parse_subfinder_jsonl(path) == []
    assert parse_dnsx_jsonl(path) == {}
    assert parse_httpx_jsonl(path) == {}
    assert parse_naabu_jsonl(path) == {}
    assert parse_katana_jsonl(path) == []
    assert parse_nmap_xml(path) == {}
    assert read_stdout_text(path) == ""
    assert readable_file(path) is None


def test_parsers_return_empty_for_a_directory(tmp_path):
    assert parse_subfinder_jsonl(tmp_path) == []
    assert parse_nmap_xml(tmp_path) == {}
    assert parse_katana_jsonl(str(tmp_path)) == []


def test_enumerate_without_subfinder_completes_with_apex(tmp_path):
    state = RunState(
        authorization=Authorization(
            program="test", scope_text="test", issued_on=date(2026, 12, 1)
        ),
        scope=TargetScope(apex="example.com"),
        profile=ScanProfile(),
        budgets=Budgets(),
    )
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)

    class NoTools:
        def run(self, argv, *, host=None, timeout_s=120.0, group=None):
            raise AssertionError("no tool may run when subfinder is missing")

    ctx = StageContext(
        state=state,
        store=store,
        gate=ScopeGate(state.scope),
        limiter=HostRateLimiter(rps_per_host=50, global_rps=100),
        budget=Budget(state.budgets),
        tools=NoTools(),
        env=Environment(),
        workdir=tmp_path,
        fetcher=None,
        tool_binaries={"subfinder": ""},  # resolved map: missing/unverified
    )
    artifact = EnumerateStage().run(ctx)
    assert list(ctx.state.hosts) == ["example.com"]
    assert any("subfinder did not run" in note for note in artifact.notes)
    assert any("crt.sh and the apex only" in note for note in artifact.notes)


def test_z_variant_discovery_for_every_pd_tool():
    """His Kali tools are PATH symlinks with z names (httpx=httpz,
    subfinder a z-name). Every PD tool must resolve via its z variant,
    verified by -version saying projectdiscovery, PATH only."""
    from zer0x.toolpaths import ALTERNATIVES, resolve_tool

    for tool in ("httpx", "katana", "subfinder", "dnsx", "naabu"):
        assert any(name.endswith("z") for name in ALTERNATIVES[tool]), tool
    assert "httpz" in ALTERNATIVES["httpx"]
    assert "subfinderz" in ALTERNATIVES["subfinder"]

    found = {"httpz": "/usr/local/bin/httpz",
             "subfinderz": "/usr/local/bin/subfinderz",
             "katanaz": "/usr/local/bin/katanaz",
             "dnsz": "/usr/local/bin/dnsz",
             "naabuz": "/usr/local/bin/naabuz"}

    class Proc:
        stdout = "Current Version: v1.2.3\nprojectdiscovery.io"
        stderr = ""

    for tool, binary in [("httpx", "httpz"), ("subfinder", "subfinderz"),
                         ("katana", "katanaz"), ("dnsx", "dnsz"),
                         ("naabu", "naabuz")]:
        status = resolve_tool(tool, which=found.get,
                              runner=lambda argv, **kw: Proc())
        assert status["ok"] and status["binary"] == binary, (tool, status)
        assert status["path"] == found[binary]
