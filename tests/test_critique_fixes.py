"""User critique round: OOM crawl, seeded pages, honest counts, noise filters."""
import json

import pytest

from zer0x.apidetect import from_html, from_js, is_api_endpoint
from zer0x.crawl import plan_run
from zer0x.inventory import collect_parameters
from zer0x.jsintel import extract_backend_info, find_candidates, find_weaknesses
from zer0x.selftest import run_self_test
from zer0x.state import AssetState, Budgets, Host, ScanProfile
from zer0x.toolargs import katana_args


# Fake fixture value, split so GitHub secret scanning does not flag it;
# the joined value is unchanged.
FAKE_STRIPE_TEST_KEY = "sk_" + "test_51H7exampleStripeKey123456"


def test_katana_lean_no_jsluice_no_known_files_in_plan():
    args = katana_args()
    assert "-jsl" not in args  # jsluice: documented memory intensive
    assert "-jc" in args
    assert args[args.index("-mrs") + 1] == "4194304"  # coverage audit: 1MiB truncated large bundles
    host = Host(host="example.com", state=AssetState.ALIVE, state_reason="HTTP 200")
    plan = plan_run([host], ScanProfile(), Budgets())[0]
    assert "-kf" not in plan.args  # pre-crawl ingests robots/sitemap itself
    assert plan.args[plan.args.index("-c") + 1] == "10"  # throughput: -c 1 took 946s+ on 16k URLs


def test_minified_fragments_are_not_secret_candidates():
    text = (
        'var x={ty:{body:1}};window.somethingItem=x.ty.body;'
        'var frag="x.ty.bodyLongFragmentHere";'
        'var doc=document.currentScript;var flow="document.currentScriptFlow";'
        'var config={apiKey:"9f2bK7xQ1mZ8pR4tL6vN3wY5"};'
        'var stripe="' + FAKE_STRIPE_TEST_KEY + '";'
    )
    values = [c.value for c in find_candidates(text, host="h", file="a.js")]
    assert not any("bodyLongFragment" in v or "currentScript" in v for v in values)
    assert "9f2bK7xQ1mZ8pR4tL6vN3wY5" in values


def test_framework_sink_not_a_weakness_app_sink_is():
    framework = (
        'var c=document.currentScript;function r(el,h){el.innerHTML=h;}'
        'throw new Error("Minified React error #418; visit https://react.dev/errors/418");'
    )
    assert find_weaknesses(framework, host="h", file="framework.js") == []
    app = 'el.innerHTML = location.hash.slice(1);'
    found = find_weaknesses(app, host="h", file="app.js")
    assert [(w.kind, w.severity) for w in found] == [("dangerous_sink", "medium")]
    bare = find_weaknesses('el.innerHTML = tpl;', host="h", file="app.js")
    assert [(w.kind, w.severity) for w in bare] == [("dangerous_sink", "info")]


def test_backend_hosts_real_only():
    info = extract_backend_info(
        'fetch("//a/x");fetch("https://react.dev/errors/1");'
        'fetch("https://www.w3.org/2000/svg");'
        'fetch("https://api.example.com/api/v1/users");'
        'var u="https://github.com/org/repo";'
    )
    assert info["backend_hosts"] == ["api.example.com"]


def test_pages_are_not_api_endpoints_and_params_are_real():
    assert from_html('<form action="/ar/services" method="get">'
                     '<input name="q"></form>',
                     host="example.com", page_url="https://example.com/") == []
    eps = from_js(
        'fetch("/ar/services");fetch(`/api/ads/${encodeURIComponent(e)}/negotiation`);'
        'fetch("/api/wallet/balance");',
        host="example.com", file="app.js")
    keys = sorted(e.key for e in eps)
    assert keys == ["GET https://example.com:443/api/ads/{param}/negotiation", "GET https://example.com:443/api/wallet/balance"]
    assert all(is_api_endpoint(e) for e in eps)
    params = collect_parameters(endpoints=eps)
    assert [p.name for p in params] == ["param"]


@pytest.fixture(scope="module")
def e2e(tmp_path_factory):
    return run_self_test(tmp_path_factory.mktemp("e2e-critique"))


def test_e2e_seeded_endpoints_honest_counts(e2e):
    payload = json.loads(e2e.payload_path.read_text(encoding="utf-8"))
    totals = payload["totals"]
    endpoints = [k for surface in payload["api"] for k in surface["endpoints"]]
    # Seeded admin/auth/wallet pages -> their bundle -> these endpoints.
    for wanted in ("/api/admin/auth/login", "/api/auth/otp/verify",
                   "/api/wallet/balance", "/api/settings/payment/methods",
                   "/api/me/kyc", "/api/commissions"):
        assert any(wanted in k for k in endpoints), endpoints
    assert not any("/ar/services" in k or "pay-commission" in k for k in endpoints)
    assert totals["api_endpoints"] >= 7
    assert totals["site_endpoints"] <= totals["endpoints"]
    # Honest secrets: real-format secrets counted, unknown candidates apart.
    assert totals["secrets"] >= 3
    assert totals["secrets"] == totals["secrets_confirmed"] + totals["secrets_likely"]
    md = e2e.report_path.read_text(encoding="utf-8")
    assert "API endpoints:" in md
    assert "unknown candidates needing review" in md
    # Framework chunk sink is not a finding.
    assert not any(f["category"] == "js_weakness_dangerous_sink"
                   for f in payload["findings"]), payload["findings"]
    # Parameter names are real.
    names = [p["name"] for p in payload["inventory"]["parameters_api"]]
    assert not any("(" in n or ")" in n for n in names), names
    # Backend hosts are real hostnames only.
    for row in payload["inventory"]["js_backend"]:
        for host in row["backend_hosts"]:
            assert "." in host and host not in {"react.dev", "www.w3.org", "github.com"}
    stages = {s["stage"]: s for s in payload["coverage"]["stages"]}
    crawl_notes = " ".join(stages["crawl"]["notes"])
    assert "seeded" in crawl_notes


def test_template_extraction_and_recheck_queue():
    from zer0x.apidetect import needs_recheck
    eps = from_js(
        'fetch(`/api/users/${ user.id }/wallet`);'
        'fetch(`/api/${a}${b}`);fetch("/api/auth/login",{method:"POST"});',
        host="example.com", file="app.js")
    keys = sorted(e.key for e in eps)
    assert "GET https://example.com:443/api/users/{param}/wallet" in keys, keys
    assert "POST https://example.com:443/api/auth/login" in keys, keys
    recheck = [e for e in eps if needs_recheck(e)]
    assert len(recheck) == 1 and not is_api_endpoint(recheck[0])


def test_secret_values_visible_by_default_mask_opt_in(e2e):
    payload = json.loads(e2e.payload_path.read_text(encoding="utf-8"))
    assert payload["secret_values_visible"] is True
    values = [s["value"] for s in payload["secrets"]]
    assert any(v.startswith("sk_test_") for v in values), values
    md = e2e.report_path.read_text(encoding="utf-8")
    assert "contains full secret values" in md
    assert "sk_test_" in md
    from zer0x.export import build_export
    assert build_export(e2e.state)["summary"]["secrets_masked"] is False
    masked = build_export(e2e.state, mask_secrets=True)
    assert masked["summary"]["secrets_masked"] is True
    assert not any(s["value"].startswith(FAKE_STRIPE_TEST_KEY)
                   for s in masked["secrets"])
