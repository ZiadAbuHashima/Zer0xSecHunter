"""v1.16 external-audit regressions."""
import os
import stat

import pytest

from zer0x.interfaces import ScopeGate
from zer0x.state import TargetScope


def test_fixture_scope_loopback_only():
    scope = TargetScope(apex="127.0.0.1", fixture_mode=True)
    gate = ScopeGate(scope)
    assert gate.check("http://127.0.0.1/").allowed
    assert not gate.check("http://192.168.1.1/").allowed
    assert not gate.check("https://evil.example/").allowed
    with pytest.raises(ValueError):
        TargetScope(apex="127.0.0.1", fixture_mode=True,
                    allowed_domains=["evil.example"])
    with pytest.raises(ValueError):
        TargetScope(apex="127.0.0.1", fixture_mode=True,
                    allowed_ips=["192.168.1.1"])


def test_write_site_refuses_symlink(tmp_path):
    from zer0x.fixture import write_site
    outside = tmp_path / "outside.html"
    outside.write_text("keep", encoding="utf-8")
    site = tmp_path / "site"
    site.mkdir()
    (site / "index.html").symlink_to(outside)
    with pytest.raises(ValueError):
        write_site(site)
    assert outside.read_text(encoding="utf-8") == "keep"


def test_tool_identity_kr_subzy():
    from zer0x.toolpaths import _verified
    assert not _verified("subzy", "random text 1.2.3")
    assert not _verified("kr", "hello world")
    assert _verified("subzy", "subzy version 1.2.3")
    assert _verified("kr", "kiterunner v1.0.20")


def test_backup_names_unique(tmp_path):
    from zer0x.updater import _backup_files
    (tmp_path / "a.txt").write_text("x", encoding="utf-8")
    first = _backup_files(tmp_path, ["a.txt"])
    second = _backup_files(tmp_path, ["a.txt"])
    assert first != second and first.exists() and second.exists()


def test_estimate_accounts_for_chunking():
    from zer0x.estimate import estimate_calls
    est = estimate_calls(100, js_assets=100, frugal=True)
    assert all(row["batch"] <= 20 for row in est["rows"] if row["batch"])


def test_head_method_reaches_transport():
    from zer0x.http import GovernedClient, Response
    seen = {}

    class Transport:
        extra_headers = {}

        def get(self, url, *, timeout_s, max_bytes, headers=None, method="GET"):
            seen["method"] = method
            return Response(url=url, status=200, headers={},
                            content_type="application/json", body="",
                            bytes=0, final_url=url)

    scope = TargetScope(apex="example.com")
    client = GovernedClient(Transport(), gate=ScopeGate(scope))
    client.fetch_response("https://example.com/api", kind="api", method="HEAD")
    assert seen["method"] == "HEAD"
    with pytest.raises(Exception):
        client.fetch_response("https://example.com/api", kind="api",
                              method="DELETE")


def test_stall_detection_keeps_partial(tmp_path):
    from zer0x.runner import SubprocessToolRunner
    script = tmp_path / "hang.py"
    script.write_text(
        "import time\nprint('partial-line', flush=True)\ntime.sleep(60)\n",
        encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    runner = SubprocessToolRunner(tmp_path)
    result = runner.run(["python3", str(script)], host="h",
                        timeout_s=None, stall_timeout_s=1.0)
    assert result.note == "stalled" and result.truncated
    assert "partial-line" in open(result.stdout_path).read()


def test_existing_incomplete_run(tmp_path):
    from zer0x.runner import RunConfig, existing_incomplete_run, new_state
    from zer0x.state import Authorization, PipelineStage, StageRun, StageStatus, StateStore
    from datetime import date
    config = RunConfig(
        apex="example.com",
        authorization=Authorization(program="x", scope_text="x",
                                    issued_on=date.today()),
        workdir=tmp_path)
    state = new_state(config)
    store = StateStore(tmp_path / "run.db")
    store.reset()
    store.initialise(state)
    store.save(state)
    store.close()
    assert existing_incomplete_run(tmp_path, "example.com")
    assert not existing_incomplete_run(tmp_path, "other.com")
