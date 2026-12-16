"""Crawl planning and URL classification.

Two decisions live here, and both are rules rather than judgement calls:

  * which hosts get crawled, and with which tool mode. A host that answered is
    crawlable; a host behind a challenge is crawlable only through the browser
    path and only while the run's browser budget lasts; a dead name is not
    crawlable at all.
  * which bucket a crawled URL belongs to: a page, a script, an API-looking
    path, another in-scope hostname, or something the scope gate refuses.

The buckets matter because the next two stages read different ones: the JS
stage takes `js`, the API stage takes `api` plus what it finds inside `js`, and
`other_hosts` feeds the crawl queue so a hostname discovered on a page is not
lost just because it was not in the subdomain list.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

from .state import (
    AssetState,
    Budgets,
    ChallengeResolution,
    CrawlPage,
    CrawlPhase,
    Host,
    JsAsset,
    ScanProfile,
)
from .inventory import is_file_url
from .toolargs import katana_args, katana_headless_args
from .urlresolve import repair_url, resolve_url

#: Crawlable states: only a host proven to serve (ALIVE = distinct
#: 2xx/3xx answer) for normal katana, plus CHALLENGED for the one
#: bounded headless browser attempt (-hl -no-sandbox). An HTTP_ERROR
#: host with a possible-WAF record from a known provider and a
#: distinct block status also gets that one headless attempt (see
#: plan_host) - it answered, it is not wildcard/dead. Generic
#: HTTP_ERROR, FILTERED, WILDCARD_SUSPECT and NXDOMAIN are excluded:
#: feeding a dead/wrong host to katana is what froze the operator's
#: Kali, and its output would be fiction.
CRAWLABLE_STATES = frozenset({AssetState.ALIVE, AssetState.CHALLENGED})

JS_SUFFIXES = (".js", ".mjs", ".cjs", ".jsx", ".map")
API_HINT = re.compile(
    r"/(?:api|apis|rest|graphql|gql|rpc|service|services|odata|v\d+(?:\.\d+)?)(?:/|$|\?)",
    re.I,
)

#: Mode names, kept as strings so they can be logged and compared without an enum import.
MODE_HTTP = "http"
MODE_HEADLESS = "headless"
MODE_SKIP = "skip"


@dataclass(frozen=True)
class CrawlPlan:
    host: str
    mode: str
    phase: CrawlPhase
    page_cap: int
    args: tuple[str, ...] = ()
    reason: str = ""
    #: Headless is NEVER preventive (operator condition): normal
    #: katana runs first, and only if it cannot crawl because of a
    #: WAF/bot block may the stage retry once with -hl -no-sandbox.
    headless_fallback: bool = False

    @property
    def skip(self) -> bool:
        return self.mode == MODE_SKIP


def worth_deep(host: Host, *, extra_hosts: int = 0) -> bool:
    """Deep crawl is for hosts that showed something worth reading.

    Signals: versioned services on non-standard ports, detected technology, an
    API-looking response, or a host that turned out to carry several names.
    Everything else gets the shallow cap and stays cheap.
    """
    if any(p.port not in (80, 443) for p in host.ports):
        return True
    if host.http and (host.http.tech or "json" in (host.http.content_type or "")):
        return True
    return extra_hosts >= 3


#: Parallel normal-katana workers the crawl stage runs at once.
#: Kept here so planning and execution agree on the divisor for
#: the aggregate crawl rate. Headless stays sequential at -rl 1.
CRAWL_HOST_WORKERS = 4


def katana_rate_for_workers(budgets: Budgets | None,
                            workers: int,
                            *, reserved_rps: float = 0) -> int:
    """Per-worker katana -rl under the aggregate crawl cap (v1.17).

    Total crawl rate (`crawl_total_rps`, default 50) is divided
    among the active parallel workers, bounded above by the
    per-host ceiling (`crawl_rps_per_host`, default 20) and below
    by 1 (katana's minimum integer rate). So: 1 worker -> 20
    (single-host default command unchanged), 2 -> 20 (aggregate
    40), 3 -> 16 (48), 4 -> 12 (48) - never 4 x 20 = 80. A total
    of 0 disables the aggregate cap (per-host ceiling only), an
    explicit operator choice. Rounding is floor, so the aggregate
    never exceeds the total except at the -rl 1 floor.
    """
    limits = budgets or Budgets()
    per_host = max(1, int(limits.crawl_rps_per_host))
    total = float(limits.crawl_total_rps or 0)
    if total <= 0:
        return per_host
    workers = max(1, int(workers))
    available = max(0.0, total - max(0.0, float(reserved_rps or 0)))
    return max(1, min(per_host, int(available // workers)))


def with_katana_rate(plan: CrawlPlan, rate: int) -> CrawlPlan:
    """Copy of `plan` with its -rl value set to `rate` (exact)."""
    if "-rl" not in plan.args:
        return plan
    args = list(plan.args)
    args[args.index("-rl") + 1] = str(max(1, int(rate)))
    from dataclasses import replace as _replace
    return _replace(plan, args=tuple(args))


def plan_host(
    host: Host,
    profile: ScanProfile,
    budgets: Budgets | None = None,
    *,
    deep: bool = False,
    headless_used: int = 0,
    headless_attempts: int = 0,
    scope_only: bool = False,
    extra_headers: dict[str, str] | None = None,
    crawl_workers: int = 1,
) -> CrawlPlan:
    """One host in, one decision out. No request is made here."""
    # Possible-WAF http_error: distinct block response (403/429/503)
    # with a known-provider challenge record, not wildcard. It gets
    # a bounded NORMAL katana attempt first; headless only as retry
    # if normal katana cannot crawl (operator condition).
    possible_waf = (
        host.state is AssetState.HTTP_ERROR
        and host.challenge is not None
        and host.challenge.classification == "possible"
        and host.challenge.provider.value != "other"
        and not host.wildcard
        and host.http is not None
        and host.http.status_code in (403, 429, 503))
    if host.state not in CRAWLABLE_STATES and not possible_waf:
        return CrawlPlan(host.host, MODE_SKIP, CrawlPhase.SHALLOW, 0, (), f"state {host.state.value}")

    limits = budgets or Budgets()
    phase = CrawlPhase.DEEP if deep else CrawlPhase.SHALLOW
    page_cap = limits.deep_pages_per_host if deep else limits.shallow_pages_per_host
    # Normal alive crawl uses katana's own default field scope
    # (-fs rdn, root domain) like plain manual katana: -fs fqdn
    # dropped the very redirect/sibling URLs a working site serves,
    # so the tool crawl found a fraction of the manual crawl.
    # Ingest scope-checks every URL; other in-scope hosts are
    # recorded for the delta pass, never trusted inline. Challenged/
    # possible-WAF hosts keep -fs fqdn below (bounded, exact host).
    # Scope-only (-d, one domain): exact host only, fqdn.
    field_scope = "fqdn" if scope_only else "rdn"

    if host.state is AssetState.CHALLENGED or possible_waf:
        record = host.challenge
        if record is None:
            return CrawlPlan(host.host, MODE_SKIP, phase, 0, (), "challenged without a challenge record")
        if record.resolution is ChallengeResolution.HEADLESS:
            return CrawlPlan(
                host.host, MODE_HTTP, phase, profile.headless_page_cap,
                tuple(katana_args(depth=2, rate=1, field_scope="fqdn",
                                  known_files=False,
                                  concurrency=1, extra_headers=extra_headers)),
                "browser pass already cleared the interstitial",
            )
        if record.resolution is ChallengeResolution.COOKIE:
            return CrawlPlan(
                host.host, MODE_HTTP, phase, profile.headless_page_cap,
                tuple(katana_args(depth=2, rate=1, field_scope="fqdn",
                                  known_files=False,
                                  concurrency=1, extra_headers=extra_headers)),
                "operator cookie in use",
            )
        if record.resolution is ChallengeResolution.CLIENT_ALLOWLIST:
            return CrawlPlan(host.host, MODE_SKIP, phase, 0, (), "waiting on a client-side allowlist")
        # Normal katana FIRST, bounded (rate/concurrency 1, depth 3,
        # -jc, page-cap ingest): headless is not preventive and not
        # default. Only if normal katana cannot crawl because of the
        # block does the stage retry once with -hl -no-sandbox,
        # within 1/host and the run-wide cap (enforced at retry time,
        # so budget is spent only on hosts that actually need it).
        fallback = headless_attempts < profile.headless_attempts_per_host
        return CrawlPlan(
            host.host, MODE_HTTP, phase, profile.headless_page_cap,
            tuple(katana_args(depth=3, rate=1, field_scope="fqdn",
                              known_files=False,
                              concurrency=1, extra_headers=extra_headers)),
            f"normal katana first on a {record.provider.value}-blocked "
            "host; headless (-hl -no-sandbox) only if normal katana "
            "cannot crawl" if fallback else
            f"normal katana on a {record.provider.value}-blocked host; "
            "headless attempt already used for this host",
            headless_fallback=fallback,
        )

    return CrawlPlan(
        host.host, MODE_HTTP, phase, page_cap,
        tuple(katana_args(depth=3, rate=katana_rate_for_workers(limits, crawl_workers),
                          field_scope=field_scope,
                          # Pre-crawl ingests robots/sitemap itself; katana
                          # -kf re-crawling them fed the OOM. Concurrency
                          # 10 at 20 rps: -c 1 -rl 2 took 946s+ on a
                          # 16k-URL site. Memory is bounded by -mrs 4MiB
                          # per response (~40MiB in flight), no -jsl,
                          # output streamed to disk.
                          known_files=profile.known_files,
                          concurrency=max(1, int(limits.crawl_concurrency)),
                          extra_headers=extra_headers)),
        f"{phase.value} crawl of an answering host",
        headless_fallback=True,
    )


def plan_run(
    hosts: list[Host],
    profile: ScanProfile,
    budgets: Budgets | None = None,
    *,
    host_aliases: dict[str, int] | None = None,
    scope_only: bool = False,
    order: list[str] | None = None,
    extra_headers: dict[str, str] | None = None,
) -> list[CrawlPlan]:
    """Plan the whole run in one pass, risk order first.

    Headless is a retry, not a plan mode: plans are normal katana,
    and the crawl stage spends the per-run browser budget only on
    hosts whose normal crawl actually hits a WAF/bot block.

    `order` is the risk-prioritised host order (`risk.risk_order`): when
    given, hosts are planned highest-risk first, so a limited crawl budget
    is spent on the most valuable hosts first. Without it, hosts are
    planned alphabetically (the old behaviour). Either way the order is
    deterministic: the same state always plans the same sequence.
    """
    aliases = host_aliases or {}
    plans: list[CrawlPlan] = []
    headless_used = 0
    per_host: dict[str, int] = {}
    # Aggregate rate divisor: normal (alive, non-challenged) hosts
    # that will actually run in parallel, capped at the worker
    # count. The crawl stage re-derives this from the hosts it
    # really crawls (duplicates/completed excluded) and rewrites
    # -rl to match, so planning here is the honest estimate.
    _normal = sum(1 for h in hosts if h.state is AssetState.ALIVE)
    crawl_workers = max(1, min(CRAWL_HOST_WORKERS, _normal)) if _normal else 1
    if order:
        rank = {name: index for index, name in enumerate(order)}
        ordered = sorted(hosts, key=lambda h: (rank.get(h.host, len(rank)), h.host))
    else:
        ordered = sorted(hosts, key=lambda h: h.host)
    for host in ordered:
        plan = plan_host(
            host,
            profile,
            budgets,
            deep=(
                host.deep_crawl
                if host.deep_crawl is not None
                else worth_deep(host, extra_hosts=aliases.get(host.host, 0))
            ),
            headless_used=headless_used,
            headless_attempts=per_host.get(host.host, 0),
            scope_only=scope_only,
            extra_headers=extra_headers,
            crawl_workers=crawl_workers,
        )
        # No preventive budget spend: headless budget is consumed in
        # the crawl stage only when a normal crawl actually blocks.
        plans.append(plan)
    return plans


@dataclass
class CrawlSplit:
    """Crawled URLs, separated by what reads them next."""

    pages: list[str] = field(default_factory=list)
    js: list[str] = field(default_factory=list)
    api: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    other_hosts: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    duplicates: int = 0
    #: Corrupt nested URLs (``/ar/ads/static/chunks/static/chunks/x.js``)
    #: repaired to the origin-root asset path before bucketing. The
    #: caller records this count; a corrupt URL is never inventoried
    #: or counted as a real, distinct URL.
    corrupt_repaired: int = 0

    @property
    def total(self) -> int:
        return len(self.pages) + len(self.js) + len(self.api) + len(self.files) + len(self.other_hosts)


def is_js_url(url: str) -> bool:
    path = urlsplit(url).path.lower()
    return path.endswith(JS_SUFFIXES)


def looks_like_api(url: str) -> bool:
    parts = urlsplit(url)
    return bool(API_HINT.search(parts.path)) or bool(API_HINT.search(parts.query or ""))


def _key(url: str) -> str:
    """Exact-duplicate key: the URL string itself, nothing normalised.

    Operator rule: remove only completely identical duplicate links,
    never similar ones. `/users/1` and `/users/2`, `?id=1` and
    `?id=2`, `/a` and `/a/` can be different endpoints/parameters
    and are ALL kept. Trailing-slash / query-order / fragment
    normalisation would merge distinct URLs, so there is none here:
    when in doubt, keep both. (Endpoint *grouping* for the inventory
    is `normalize.endpoint_key`, which keeps every raw URL.)
    """
    return (url or "").strip()


def split_urls(urls: list[str], *, host: str, gate=None, max_per_bucket: int = 0) -> CrawlSplit:
    """Bucket one host's crawl output.

    Scope is checked before anything else: a URL the gate refuses never reaches a
    bucket, so a crawler that wandered off-domain cannot smuggle a host into the
    next stage.
    """
    split = CrawlSplit()
    seen: set[str] = set()
    host = host.lower().rstrip(".")
    for raw in urls:
        url = (raw or "").strip()
        if not url:
            continue
        if "://" not in url:
            # Root-relative / protocol-relative / framework-asset
            # reference: resolve against this host's origin root,
            # never a page path.
            if url.startswith(("/", "static/chunks/", "_next/", "_nuxt/")):
                url = resolve_url(f"https://{host}/", url)
            else:
                continue
        url, was_corrupt = repair_url(url)
        if was_corrupt:
            split.corrupt_repaired += 1
        key = _key(url)
        if key in seen:
            split.duplicates += 1
            continue
        seen.add(key)

        parts = urlsplit(url)
        netloc = (parts.hostname or "").lower().rstrip(".")

        if gate is not None and not gate.check(url).allowed:
            split.out_of_scope.append(url)
            continue

        if netloc != host and not netloc.endswith("." + host):
            if netloc and gate is not None and gate.check(url).allowed:
                split.other_hosts.append(url)
            else:
                split.out_of_scope.append(url)
            continue

        if is_js_url(url):
            split.js.append(url)
            split.files.append(url)
        elif is_file_url(url):
            split.files.append(url)
        elif looks_like_api(url):
            split.api.append(url)
        else:
            split.pages.append(url)

    if max_per_bucket > 0:
        split.pages = split.pages[:max_per_bucket]
        split.js = split.js[:max_per_bucket]
        split.api = split.api[:max_per_bucket]
        split.files = split.files[:max_per_bucket]
    return split


def page_record(url: str, *, host: str, phase: CrawlPhase, status_code: int = 0,
                content_type: str = "", depth: int = 0, source: str = "katana",
                discovered_from: str = "") -> CrawlPage:
    return CrawlPage(
        url=url,
        host=host,
        status_code=status_code,
        content_type=content_type,
        depth=depth,
        phase=phase,
        source=source,
        is_js=is_js_url(url),
        discovered_from=discovered_from,
    )


def js_record(url: str, *, host: str) -> JsAsset:
    return JsAsset(url=url, host=host)
