"""Major-fix round: katana killed, JS/API fallback, English report, E2E."""
import json
import re
from pathlib import Path

import pytest

from zer0x.correlate import build_findings
from zer0x.http import GovernedClient, Response, ScopeRefusal
from zer0x.interfaces import ScopeGate
from zer0x.selftest import run_self_test
from zer0x.state import (
    AssetState, Authorization, DiscoveryMethod, Endpoint, Host, RunState,
    TargetScope,
)


def _state():
    return RunState(authorization=Authorization(scope_text='example.com'),
                    scope=TargetScope(apex='example.com'))
from zer0x.toolargs import katana_args


def test_katana_omits_bodies_so_output_cannot_explode():
    args = katana_args()
    assert "-ob" in args and "-or" in args


def test_public_search_page_is_not_an_unauthenticated_finding():
    state = _state()
    state.endpoints["GET /ar/search/results"] = Endpoint(
        key="GET /ar/search/results", host="example.com",
        discovery=DiscoveryMethod.HTML_LINK, auth="none",
        auth_evidence="unauthenticated_success", probe_status="probed",
        response_shape={"status": "200"})
    state.endpoints["GET /api/v1/users"] = Endpoint(
        key="GET /api/v1/users", host="example.com",
        discovery=DiscoveryMethod.OPENAPI, auth="none",
        auth_evidence="unauthenticated_success", probe_status="probed",
        response_shape={"status": "200"})
    cats = [f.category for f in build_findings(state)]
    assert cats.count("unauthenticated_endpoint") == 1


def test_passive_sources_allowed_others_refused():
    class Transport:
        def get(self, url, *, timeout_s, max_bytes):
            return Response(url=url, status=200, headers={},
                            content_type="application/json", body="[]", bytes=2)
    gate = ScopeGate(TargetScope(apex="example.com",
                                 allowed_domains=["example.com"]))
    client = GovernedClient(Transport(), gate=gate)
    assert client.passive("https://crt.sh/?q=%25.example.com&output=json")[0] == 200
    assert client.passive("https://web.archive.org/cdx/search/cdx?url=example.com")[0] == 200
    with pytest.raises(ScopeRefusal):
        client.passive("https://evil.example.net/")


def test_liveness_summary_counts_all_hosts():
    from zer0x.stages_recon import LivenessStage
    hosts = [Host(host=f"h{i}.example.com", state_reason="test",
                  state=AssetState.ALIVE if i < 3 else AssetState.NXDOMAIN)
             for i in range(12)]
    summary = LivenessStage._liveness_summary(hosts, set(), http_checked=3)
    assert summary.startswith("3 alive, 9 nxdomain of 12 hosts (3 HTTP-checked")


@pytest.fixture(scope="module")
def e2e(tmp_path_factory):
    return run_self_test(tmp_path_factory.mktemp("e2e-major"))


def test_e2e_api_js_backend_cve_all_work(e2e):
    payload = json.loads(e2e.payload_path.read_text(encoding="utf-8"))
    totals = payload["totals"]
    assert totals["answering"] == 1
    assert totals["pages"] >= 200, "232-URL sitemap ingested"
    assert totals["js_assets"] >= 2
    assert totals["secrets"] >= 3
    assert totals["endpoints"] >= 3
    assert totals["parameters_api"] >= 1, payload["inventory"]
    assert totals["cve_candidates"] >= 1
    backend = payload["inventory"]["js_backend"]
    assert backend and any(b["api_bases"] or b["backend_hosts"] for b in backend)
    md = e2e.report_path.read_text(encoding="utf-8")
    assert md.startswith("# Zer0xSecHunter report")
    assert not re.search(r"[\u0600-\u06ff]", md), "report must be English"
    assert "## 7. API surface" in md and "/api/v1/users" in md
    stages = {s["stage"]: s for s in payload["coverage"]["stages"]}
    assert stages["crawl"]["completeness"] in {"complete", "partial", "truncated"}


def test_katana_killed_partial_rows_kept(tmp_path):
    """Simulate exit -9: rows printed before the kill are kept."""
    from zer0x.stages import CrawlStage
    from zer0x.crawl import plan_run
    from zer0x.state import Budgets, ScanProfile
    from zer0x.interfaces import ToolResult

    out = tmp_path / "katana.out"
    rows = [
        {"request": {"endpoint": "https://example.com/"},
         "response": {"status_code": 200, "headers": {"content_type": "text/html"}}},
        {"request": {"endpoint": "https://example.com/static/app.js"},
         "response": {"status_code": 200, "headers": {"content_type": "application/javascript"}}},
        {"request": {"endpoint": "https://example.com/api/v1/users"},
         "response": {"status_code": 200, "headers": {"content_type": "application/json"}}},
    ]
    out.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")

    class Tools:
        def run(self, argv, *, host=None, timeout_s=0, max_output_bytes=None):
            return ToolResult(argv=list(argv), exit_code=-9,
                              stdout_path=str(out), stderr_tail="killed")

    class Ctx:
        pass
    state = _state()
    host = Host(host="example.com", state=AssetState.ALIVE, state_reason="HTTP 200")
    from zer0x.state import HttpFingerprint
    host.http = HttpFingerprint(url="https://example.com/", status_code=200)
    state.hosts["example.com"] = host
    ctx = Ctx(); ctx.state = state; ctx.tools = Tools(); ctx.console = None
    ctx.tool_config = None
    plans = plan_run([host], ScanProfile(), Budgets())
    notes = []
    import zer0x.toolpaths as tp
    orig = tp.binary_for
    tp.binary_for = lambda ctx, name: "katana"
    try:
        got = CrawlStage()._rows_from_tool(ctx, plans[0], notes)
    finally:
        tp.binary_for = orig
    assert got is not None and len(got) == 3
    assert any("kept 3 URLs" in n and "truncated" in n for n in notes)
