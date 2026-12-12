import pytest

from zer0x.crawl import (
    MODE_HEADLESS,
    MODE_HTTP,
    MODE_SKIP,
    is_js_url,
    looks_like_api,
    plan_host,
    plan_run,
    split_urls,
    worth_deep,
)
from zer0x.interfaces import ScopeGate
from zer0x.state import (
    AssetState,
    Budgets,
    ChallengeProvider,
    ChallengeRecord,
    ChallengeResolution,
    Host,
    HttpFingerprint,
    PortFinding,
    ScanProfile,
    TargetScope,
)

PROFILE = ScanProfile()
BUDGETS = Budgets()


def host(name="app.example.com", state=AssetState.ALIVE, **kw):
    return Host(host=name, state=state, state_reason="test", **kw)


def test_alive_host_crawls_over_http():
    plan = plan_host(host(), PROFILE, BUDGETS)
    assert plan.mode == MODE_HTTP
    assert "-hl" not in plan.args and "-headless" not in plan.args
    assert plan.page_cap == BUDGETS.shallow_pages_per_host


def test_deep_host_gets_the_bigger_cap():
    plan = plan_host(host(), PROFILE, BUDGETS, deep=True)
    assert plan.page_cap == BUDGETS.deep_pages_per_host


def test_dead_host_is_not_crawled():
    plan = plan_host(host(state=AssetState.NXDOMAIN), PROFILE, BUDGETS)
    assert plan.skip
    assert "nxdomain" in plan.reason


def test_challenged_host_normal_katana_first_headless_only_as_retry():
    # Operator condition: headless ONLY when normal katana cannot
    # crawl due to a block - never default, never preventive.
    h = host(state=AssetState.CHALLENGED, challenge=ChallengeRecord(
        provider=ChallengeProvider.CLOUDFLARE, marker="cf-ray", page_type="interstitial"))
    plan = plan_host(h, PROFILE, BUDGETS, headless_used=0)
    assert plan.mode == MODE_HTTP
    assert "-hl" not in plan.args and "-jc" in plan.args
    assert plan.headless_fallback is True


def test_browser_budget_not_spent_preventively_at_plan_time():
    h = host(state=AssetState.CHALLENGED, challenge=ChallengeRecord(
        provider=ChallengeProvider.CLOUDFLARE, marker="cf-ray"))
    plan = plan_host(h, PROFILE, BUDGETS, headless_used=PROFILE.max_headless_attempts)
    # Normal katana still runs; the stage enforces the cap at retry.
    assert plan.mode == MODE_HTTP and not plan.skip


def test_challenged_without_a_record_is_not_guessed_at():
    plan = plan_host(host(state=AssetState.CHALLENGED), PROFILE, BUDGETS)
    assert plan.skip


def test_client_allowlist_means_wait_not_retry():
    h = host(state=AssetState.CHALLENGED, challenge=ChallengeRecord(
        provider=ChallengeProvider.CLOUDFLARE, marker="cf-ray",
        resolution=ChallengeResolution.CLIENT_ALLOWLIST))
    assert plan_host(h, PROFILE, BUDGETS).skip


def test_plan_run_spends_the_browser_budget_in_order():
    hosts = [
        host(f"c{i}.example.com", state=AssetState.CHALLENGED,
             challenge=ChallengeRecord(provider=ChallengeProvider.CLOUDFLARE, marker="cf-ray"))
        for i in range(8)
    ]
    plans = plan_run(hosts, PROFILE, BUDGETS)
    # No preventive headless plans at all.
    assert sum(1 for p in plans if p.mode == MODE_HEADLESS) == 0
    assert all(p.mode == MODE_HTTP and p.headless_fallback for p in plans)


def test_worth_deep_on_a_service_port():
    h = host(ports=[PortFinding(port=8080)])
    assert worth_deep(h)


def test_worth_deep_on_technology():
    h = host(http=HttpFingerprint(url="https://app.example.com", status_code=200, tech=["nginx"]))
    assert worth_deep(h)


def test_url_buckets():
    urls = [
        "https://app.example.com/",
        "https://app.example.com/about/",
        "https://app.example.com/static/app.js",
        "https://app.example.com/api/v1/users",
        "https://api.example.com/v2/things",
        "https://evil.test/x",
    ]
    gate = ScopeGate(TargetScope(apex="example.com"))
    split = split_urls(urls, host="app.example.com", gate=gate)
    assert "https://app.example.com/about/" in split.pages
    assert split.js == ["https://app.example.com/static/app.js"]
    assert split.api == ["https://app.example.com/api/v1/users"]
    assert split.other_hosts == ["https://api.example.com/v2/things"]
    assert split.out_of_scope == ["https://evil.test/x"]


def test_only_exact_duplicates_collapse_never_similar_urls():
    # Operator rule (intentional change): remove only completely
    # identical duplicate links, never similar ones. Trailing-slash
    # and fragment variants can be different endpoints and are kept;
    # only the byte-identical repeat is a duplicate.
    urls = ["https://app.example.com/a/", "https://app.example.com/a",
            "https://app.example.com/a#x", "https://app.example.com/a"]
    split = split_urls(urls, host="app.example.com")
    assert split.pages == [
        "https://app.example.com/a/", "https://app.example.com/a",
        "https://app.example.com/a#x"]
    assert split.duplicates == 1


def test_query_string_is_kept_in_the_bucket_url():
    split = split_urls(["https://app.example.com/api/v1/users?page=2"], host="app.example.com")
    assert split.api == ["https://app.example.com/api/v1/users?page=2"]


def test_js_and_api_detection():
    assert is_js_url("https://a.example.com/x/app.min.js?v=2")
    assert not is_js_url("https://a.example.com/json")
    assert looks_like_api("https://a.example.com/api/v1/x")
    assert looks_like_api("https://a.example.com/graphql")
    assert not looks_like_api("https://a.example.com/about")


def test_bucket_cap_truncates_without_dropping_the_rest_silently():
    urls = [f"https://app.example.com/p{i}" for i in range(10)]
    split = split_urls(urls, host="app.example.com", max_per_bucket=3)
    assert len(split.pages) == 3
