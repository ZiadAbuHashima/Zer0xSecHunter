"""Live -s critique: 301/400 alive, katana crippled, JS/API zero."""
import json
from datetime import date

from zer0x.crawl import plan_host
from zer0x.http import GovernedClient, Response
from zer0x.interfaces import Budget, Environment, HostRateLimiter, ScopeGate, StageContext, ToolResult
from zer0x.stages import CrawlStage, JsAnalysisStage
from zer0x.stages_recon import LivenessStage
from zer0x.state import (AssetState, Authorization, Budgets, Host, RunState,
                         ScanProfile, StateStore, TargetScope)
from zer0x.toolargs import katana_args


def make_ctx(tmp_path, hosts, fetcher=None, tools=None, binaries=None):
    state = RunState(
        authorization=Authorization(program="x", scope_text="*.example.com",
                                    issued_on=date(2026, 12, 1)),
        scope=TargetScope(apex="example.com"), profile=ScanProfile(),
        budgets=Budgets())
    store = StateStore(tmp_path / "run.db"); store.initialise(state)
    for h in hosts:
        state.hosts[h.host] = h; store.upsert_host(h)
    return StageContext(state=state, store=store, gate=ScopeGate(state.scope),
                        limiter=HostRateLimiter(rps_per_host=1000, global_rps=10000),
                        budget=Budget(state.budgets), tools=tools or Missing(),
                        env=Environment(), workdir=tmp_path, fetcher=fetcher,
                        tool_binaries=binaries or {})


class Missing:
    def run(self, argv, **kw):
        return ToolResult(argv=list(argv), exit_code=127)


def resolved(name):
    return Host(host=name, state=AssetState.RESOLVED, state_reason="1 address", ips=["203.0.113.1"])


class Transport:
    def __init__(self, routes): self.routes = routes
    def get(self, url, *, timeout_s, max_bytes, headers=None):
        status, hdrs, body = self.routes.get(
            url, (404, {}, "<title>no</title>"))
        return Response(url=url, status=status, headers=hdrs,
                        content_type="text/html", body=body,
                        bytes=len(body))


def governed(ctx, routes):
    return GovernedClient(transport=Transport(routes), gate=ctx.gate,
                          limiter=ctx.limiter, budget=ctx.budget)


def test_301_to_dead_final_not_alive(tmp_path):
    ctx = make_ctx(tmp_path, [resolved("old.example.com")],
                   binaries={"httpx": "", "subzy": ""})
    ctx.fetcher = governed(ctx, {
        "https://old.example.com": (301, {"location": "https://old.example.com/gone"}, ""),
        "https://old.example.com/gone": (404, {}, "<title>gone</title>"),
        "http://old.example.com": (404, {}, "<title>gone</title>"),
    })
    LivenessStage().run(ctx)
    h = ctx.state.hosts["old.example.com"]
    assert h.state is AssetState.HTTP_ERROR
    assert h.http.final_url == "https://old.example.com/gone"
    assert h.http.final_status_code == 404
    assert plan_host(h, ctx.state.profile, ctx.state.budgets).skip


def test_301_to_alive_final_is_alive(tmp_path):
    ctx = make_ctx(tmp_path, [resolved("old.example.com")],
                   binaries={"httpx": "", "subzy": ""})
    ctx.fetcher = governed(ctx, {
        "https://old.example.com": (301, {"location": "https://www.example.com/"}, ""),
        "https://www.example.com/": (200, {"server": "nginx"}, "<title>Real</title>hi"),
    })
    LivenessStage().run(ctx)
    h = ctx.state.hosts["old.example.com"]
    assert h.state is AssetState.ALIVE
    assert h.http.final_url == "https://www.example.com/"
    assert h.http.status_code == 200


def test_301_external_not_alive(tmp_path):
    ctx = make_ctx(tmp_path, [resolved("old.example.com")],
                   binaries={"httpx": "", "subzy": ""})
    ctx.fetcher = governed(ctx, {
        "https://old.example.com": (301, {"location": "https://evil.test/"}, ""),
        "http://old.example.com": (301, {"location": "https://evil.test/"}, ""),
    })
    LivenessStage().run(ctx)
    h = ctx.state.hosts["old.example.com"]
    assert h.state is AssetState.HTTP_ERROR
    assert h.http.redirect_error == "redirect_out_of_scope"


def test_400_never_alive_or_crawlable(tmp_path):
    ctx = make_ctx(tmp_path, [resolved("bad.example.com")],
                   binaries={"httpx": "", "subzy": ""})
    ctx.fetcher = governed(ctx, {
        "https://bad.example.com": (400, {}, "<title>Bad Request</title>"),
        "http://bad.example.com": (400, {}, "<title>Bad Request</title>"),
    })
    LivenessStage().run(ctx)
    h = ctx.state.hosts["bad.example.com"]
    assert h.state is AssetState.HTTP_ERROR
    assert plan_host(h, ctx.state.profile, ctx.state.budgets).skip


def test_httpx_301_rechecked_to_final(tmp_path):
    class Httpx:
        def run(self, argv, **kw):
            out = tmp_path / "h.out"
            out.write_text(json.dumps({
                "input": "old.example.com", "host": "old.example.com",
                "url": "https://old.example.com", "status_code": 301,
                "location": "https://old.example.com/gone"}) + "\n")
            return ToolResult(argv=list(argv), exit_code=0, stdout_path=str(out))
    ctx = make_ctx(tmp_path, [resolved("old.example.com")], tools=Httpx(),
                   binaries={"httpx": "httpz", "subzy": ""})
    ctx.fetcher = governed(ctx, {
        "https://old.example.com": (301, {"location": "/gone"}, ""),
        "https://old.example.com/gone": (410, {}, "gone"),
        "http://old.example.com": (410, {}, "gone"),
    })
    LivenessStage().run(ctx)
    assert ctx.state.hosts["old.example.com"].state is AssetState.HTTP_ERROR


def test_katana_args_close_to_manual():
    args = katana_args(depth=3, rate=20, field_scope="rdn", known_files=False,
                       concurrency=10)
    assert "-jc" in args and args[args.index("-d") + 1] == "3"
    assert args[args.index("-fs") + 1] == "rdn"
    for excess in ("-mrs", "-retry", "-xhr-extraction", "-p", "-jsl"):
        assert excess not in args
    plan = plan_host(Host(host="app.example.com", state=AssetState.ALIVE, state_reason="200"),
                     ScanProfile(), Budgets())
    assert plan.args[plan.args.index("-fs") + 1] == "rdn"
    assert plan.page_cap == 0


class KatanaTools:
    def __init__(self, rows, tmp_path):
        self.rows, self.tmp_path, self.calls = rows, tmp_path, []
    def run(self, argv, **kw):
        self.calls.append(list(argv))
        path = self.tmp_path / "k.jsonl"
        with path.open("w") as fh:
            for url, ctype in self.rows:
                fh.write(json.dumps({"request": {"endpoint": url},
                    "response": {"status_code": 200,
                                 "headers": {"content_type": ctype}}}) + "\n")
        return ToolResult(argv=list(argv), exit_code=0, stdout_path=str(path))


class Fetcher:
    def __init__(self, pages): self.pages = pages
    def get(self, url, *, max_bytes=2_000_000):
        body, ctype, status = self.pages.get(url, ("", "text/html", 404))
        return status, {}, ctype, body[:max_bytes]
    probe = get


def test_page_budget_chunk_continuation_keeps_all(tmp_path):
    rows = [(f"https://app.example.com/p{i}", "text/html") for i in range(600)]
    host = Host(host="app.example.com", state=AssetState.ALIVE, state_reason="200")
    ctx = make_ctx(tmp_path, [host], tools=KatanaTools(rows, tmp_path),
                   fetcher=Fetcher({}))
    artifact = CrawlStage().run(ctx)
    assert len([p for p in ctx.state.pages.values()
                if p.source == "katana"]) == 600
    assert not any("page budget reached" in n for n in artifact.notes)


def test_crawl_js_urls_feed_js_analysis(tmp_path):
    rows = [("https://app.example.com/", "text/html"),
            ("https://app.example.com/static/app.js", "application/javascript"),
            ("https://app.example.com/bundle", "application/javascript"),
            ("https://app.example.com/api/v1/users", "application/json")]
    host = Host(host="app.example.com", state=AssetState.ALIVE, state_reason="200")
    js = "fetch('/api/v1/me'); var x=1;"
    fetcher = Fetcher({
        "https://app.example.com/": ('<script src="/static/app.js"></script>', "text/html", 200),
        "https://app.example.com/static/app.js": (js, "application/javascript", 200),
        "https://app.example.com/bundle": (js, "application/javascript", 200),
    })
    ctx = make_ctx(tmp_path, [host], tools=KatanaTools(rows, tmp_path),
                   fetcher=fetcher)
    CrawlStage().run(ctx)
    assert "https://app.example.com/static/app.js" in ctx.state.js_assets
    assert "https://app.example.com/bundle" in ctx.state.js_assets
    artifact = JsAnalysisStage().run(ctx)
    assert "2 JS bundles read" in artifact.summary
    assert ctx.state.endpoints


def test_empty_200_not_alive(tmp_path):
    ctx = make_ctx(tmp_path, [resolved("empty.example.com")],
                   binaries={"httpx": "", "subzy": ""})
    ctx.fetcher = governed(ctx, {
        "https://empty.example.com": (200, {"server": "nginx"}, ""),
        "http://empty.example.com": (204, {"server": "nginx"}, ""),
    })
    LivenessStage().run(ctx)
    h = ctx.state.hosts["empty.example.com"]
    assert h.state is AssetState.HTTP_ERROR
    assert "empty" in h.state_reason
    assert plan_host(h, ctx.state.profile, ctx.state.budgets).skip


def test_empty_https_but_real_http_is_alive(tmp_path):
    ctx = make_ctx(tmp_path, [resolved("mix.example.com")],
                   binaries={"httpx": "", "subzy": ""})
    ctx.fetcher = governed(ctx, {
        "https://mix.example.com": (200, {}, ""),
        "http://mix.example.com": (200, {}, "<title>Real</title>content"),
    })
    LivenessStage().run(ctx)
    assert ctx.state.hosts["mix.example.com"].state is AssetState.ALIVE


def test_baseline_match_by_size_server_type():
    from zer0x.state import HttpFingerprint
    base = HttpFingerprint(url="https://x.example.com", status_code=200,
                           server="nginx", content_type="text/html",
                           content_length=512)
    same = HttpFingerprint(url="https://a.example.com", status_code=200,
                           server="nginx", content_type="text/html",
                           content_length=512)
    diff = HttpFingerprint(url="https://b.example.com", status_code=200,
                           server="nginx", content_type="text/html",
                           content_length=9000)
    assert LivenessStage._matches_baseline(same, base)
    assert not LivenessStage._matches_baseline(diff, base)


def test_tool_commands_match_official_docs():
    from zer0x.toolargs import (dnsx_args, httpx_args, kiterunner_args,
                               naabu_args_for_target, subfinder_args)
    from zer0x.takeover import subzy_args
    assert subfinder_args("example.com") == ["-d", "example.com", "-silent", "-json"]
    d = dnsx_args()
    assert "-auto-wildcard" in d and "-resp" in d and "-t" not in d
    hx = httpx_args(ScanProfile())
    assert "-location" in hx and "-content-length" in hx
    assert "-follow-redirects" not in hx and "-fr" not in hx
    assert not any(a in hx for a in ("-mc", "-fc", "-match-code", "-filter-code"))
    # kiterunner: no invented -m flag; .kite=scan, .txt=brute
    kr = kiterunner_args("https://api.example.com", "routes.kite")
    assert kr[:2] == ["kr", "scan"] and "-m" not in kr
    assert kiterunner_args("https://api.example.com", "words.txt")[:2] == ["kr", "brute"]
    assert "--force-method" in kiterunner_args(
        "https://api.example.com", "routes.kite", methods=["POST"])
    nb = naabu_args_for_target(cdn=False)
    assert "-top-ports" in nb and "-ports" not in nb
    assert subzy_args("targets.txt")[:3] == ["subzy", "run", "--targets"]
