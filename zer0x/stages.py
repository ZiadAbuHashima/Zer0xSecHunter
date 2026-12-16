"""The crawl, JS and API stages.

Order matters: the crawl decides which hosts are readable and which URLs belong
to which bucket; the JS stage reads the bundles once and takes both the secrets
and the API calls out of the same bytes; the API stage merges what every source
saw, probes each endpoint once (read-only) and writes one surface per host.

Every network call goes through `ctx.fetcher`, which is a `GovernedClient` in a
real run: scope gate, rate limiter and budget are applied there, not here. These
stages decide *what* to ask for, never *how* to reach it.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from urllib.parse import urlsplit

from .apidetect import (
    COMMON_SPEC_PATHS,
    SIGNAL_SPEC_PATHS,
    api_bases_from_urls,
    auth_requirement,
    classify_api_base,
    classify_api_host,
    classify_probe,
    extract_form_params,
    extract_js_routes,
    from_forms,
    from_html,
    from_js,
    from_observation,
    from_openapi,
    merge,
    parse_kiterunner_output,
    probe_plan,
    spec_probe_urls,
)
from .crawl import (
    CRAWL_HOST_WORKERS as _PLAN_CRAWL_WORKERS,
    is_js_url, js_record, katana_rate_for_workers, looks_like_api,
    page_record, plan_run, split_urls, with_katana_rate,
)
from .inventory import (
    collect_parameters,
    deterministic_endpoint_labels,
    file_record,
    is_file_url,
    parameters_from_html,
)
from .simplecrawl import crawl as simple_crawl
from .toolargs import kiterunner_args
from .urlresolve import repair_url, resolve_url
from .jsintel import (
    MAX_CANDIDATES_PER_HOST,
    MAX_CANDIDATES_TOTAL,
    MAX_JS_REVIEW_TOTAL,
    extract_backend_info,
    extract_versions,
    find_candidates,
    find_js_review_candidates,
    find_weaknesses,
    version_candidates,
)
from .interfaces import Artifact, ArtifactKind, BudgetExhausted, StageContext
from .secrets import scan_bundle
from .state import (
    ApiSurface,
    AssetState,
    CrawlPhase,
    ToolPath,
    Confidence,
    Endpoint,
    Indicator,
    IndicatorClass,
    PipelineStage,
)

CRAWL_TIMEOUT_S = None  # no crawl time limit (user rule): a slow -c 1 crawl
# takes the time the site needs; per-request -timeout 10 and the output
# byte cap bound a hung/flooding tool without losing coverage to a clock.

#: Katana output: NO row cap and NO byte cap (0 = uncapped). The
#: operator rejected limits that lose results, and the live pepper.com
#: run proved the point: the 64MB stdout cap killed the jenkins crawl
#: at 18,055 URLs while more existed. What froze the VM historically
#: was unbounded *memory*: stdout loaded into RAM, raw JSONL parsed
#: whole. That is already fixed without a coverage cap: output
#: streams to a file on disk, rows are flattened one line at a time
#: (raw bodies discarded by -ob/-or and the parser), ingest is
#: chunked, and the raw file is emptied after parsing. Disk, not a
#: byte knob, is the bound - and a crawl that ends is katana's own
#: depth/scope ending, reported complete only then.
KATANA_MAX_ROWS = 0
KATANA_MAX_OUTPUT_BYTES = 0

#: Hosts crawled at once (normal katana only). The aggregate
#: crawl rate (Budgets.crawl_total_rps) is divided among these
#: workers; each katana keeps its -c bound and the per-host -rl
#: ceiling. This only overlaps the waiting.
CRAWL_HOST_WORKERS = _PLAN_CRAWL_WORKERS
#: JS bundle/page fetches in flight at once. The governed rate
#: limiter still paces per host; this overlaps request latency.
JS_FETCH_WORKERS = 10


def parse_katana_jsonl_capped(
        path: str | Path | None, *, max_records: int = 0) -> tuple[list[dict], bool]:
    """Stream katana JSONL, stopping at `max_records` (0 = no row cap).

    Never loads the whole file into memory: one line at a time, and a
    line longer than 1MB is skipped rather than parsed. Returns
    (records, truncated). Empty/missing/directory path -> ([], False):
    Path("") is Path("."), which exists() and then crashes read_text()
    with IsADirectoryError.
    """
    from .recon import readable_file

    file = readable_file(path)
    if file is None:
        return [], False
    records: list[dict] = []
    truncated = False
    with open(file, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if len(line) > 1_000_000:
                continue
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if max_records and len(records) >= max_records:
                truncated = True
                break
            records.append(record)
    return records, truncated


def parse_katana_jsonl(path: str | Path | None, *, max_records: int = 0) -> list[dict]:
    """katana -jsonl: one object per URL, with the request and the response."""
    records, _truncated = parse_katana_jsonl_capped(path, max_records=max_records)
    return records


def katana_row(record: dict) -> dict:
    """Flatten one katana record into the four facts the state keeps."""
    request = record.get("request") or {}
    response = record.get("response") or {}
    headers = response.get("headers") or {}
    content_type = (headers.get("content_type") or headers.get("Content-Type")
                    or headers.get("content-type") or "")
    url = request.get("endpoint") or request.get("url") or record.get("url") or ""
    return {
        "url": url,
        "status": int(response.get("status_code") or 0),
        "content_type": str(content_type).split(";")[0].strip(),
        "depth": int(record.get("depth") or 0),
        "source": str(record.get("source") or request.get("source") or ""),
    }


def iter_katana_rows(path: str | Path | None, *, max_records: int = 0):
    """Yield flattened katana rows one line at a time.

    The raw record (request/response/body) is discarded as soon as its
    four kept facts are extracted, so memory stays bounded no matter
    how large the crawl output is. A line over 1MB is skipped.
    """
    from .recon import readable_file

    file = readable_file(path)
    if file is None:
        return
    kept = 0
    with open(file, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if len(line) > 1_000_000:
                continue
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if max_records and kept >= max_records:
                return
            kept += 1
            yield katana_row(record)

class _CrawlRows:
    """File-backed crawl rows: JSONL on disk, streamed on iteration.

    Parallel prefetch and ingest used to hold every host's rows as
    lists in RAM, so memory grew with crawl size. Rows now live in a
    temp file in the workdir; only count/status summary is in memory.
    Exact-duplicate handling happens in ingest (SQLite), unchanged.
    """

    def __init__(self, path, count=0, all_blocked=False, statuses=()):
        self.path = Path(path)
        self._count = count
        self.all_blocked = all_blocked
        self.statuses = tuple(statuses)

    @classmethod
    def write(cls, workdir, host, rows):
        import uuid
        path = Path(workdir) / f".crawl-rows-{host}-{uuid.uuid4().hex[:8]}.jsonl"
        count = 0
        statuses = set()
        all_blocked = True
        with open(path, "w", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row) + "\n")
                count += 1
                status = int(row.get("status") or 0)
                statuses.add(status)
                if status not in (403, 429, 503):
                    all_blocked = False
        return cls(path, count, all_blocked and count > 0, sorted(statuses))

    def __len__(self):
        return self._count

    def __bool__(self):
        return self._count > 0

    def __eq__(self, other):
        if isinstance(other, list):
            return self._count == len(other) and list(self) == other
        return NotImplemented

    def __iter__(self):
        if not self.path.exists():
            return
        with open(self.path, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line:
                    yield json.loads(line)

    def extend_with(self, other, workdir, host):
        def chained():
            yield from self
            yield from other
        combined = _CrawlRows.write(workdir, host, chained())
        self.cleanup()
        if isinstance(other, _CrawlRows):
            other.cleanup()
        return combined

    def cleanup(self):
        try:
            self.path.unlink(missing_ok=True)
        except OSError:
            pass



def _api_scope_class(host: str, state) -> str:
    """Uniform API scope class for a host: in_scope | external | unknown."""
    return classify_api_host(
        host, state.scope.allowed_domains,
        scope_only=bool(getattr(state.scope, "scope_only", False)),
        apex_host=state.scope.apex_host)


def _in_scope_host(host: str, state) -> bool:
    """Compare names, not `host:port` strings: a port is not a different site."""
    return _api_scope_class(host, state) == "in_scope"


def _scheme_for(state, host: str) -> str:
    """The scheme that actually answered. A host reached over http is probed over
    http; asking for https first would turn a real endpoint into a TLS failure."""
    record = state.hosts.get(host)
    if record is not None and record.http is not None and record.http.url.startswith("http://"):
        return "http"
    return "https"


def _with_scheme(url: str, scheme: str) -> str:
    if "://" not in url:
        return url
    return f"{scheme}://{url.split('://', 1)[1]}"


def _fetch(fetcher, url: str, *, kind: str, max_bytes: int = 0):
    """Fetch with the caller's explicit size limit actually applied.

    The old version called the intent method as `method(url)` and dropped
    `max_bytes` on the floor (the governed client's 2MB default silently
    replaced e.g. the JS stage's 8MB bundle limit, and truncation was
    then undetectable).  Now the limit is passed whenever the method
    accepts it; a test double that does not is called without it."""
    return _fetch_meta(fetcher, url, kind=kind, max_bytes=max_bytes)[0]


def _fetch_meta(fetcher, url: str, *, kind: str, max_bytes: int = 0, method: str = "GET"):
    """(tuple, Response|None): the tuple every caller already uses, plus
    the response metadata (bytes read, limit, truncated, redirect chain)
    when the fetcher can provide it, so partial reads are recorded."""
    import inspect

    fetch_response = getattr(fetcher, "fetch_response", None)
    if callable(fetch_response):
        import inspect as _inspect
        _kw = {"kind": kind, "max_bytes": max_bytes or None}
        if method.upper() != "GET":
            if "method" not in _inspect.signature(fetch_response).parameters:
                raise ValueError(f"fetcher cannot send {method.upper()}")
            _kw["method"] = method.upper()
        response = fetch_response(url, **_kw)
        return response.as_tuple(), response
    method = getattr(fetcher, kind, None)
    if callable(method):
        try:
            params = inspect.signature(method).parameters
        except (TypeError, ValueError):
            params = {}
        if "max_bytes" in params or any(
                p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
            return method(url, max_bytes=max_bytes or None), None
        return method(url), None
    return fetcher.get(url, max_bytes=max_bytes or 2_000_000), None


def _auth_configured(ctx) -> bool:
    """Will governed fetches carry config auth? (checks honesty)."""
    fetcher = getattr(ctx, "fetcher", None)
    headers = getattr(fetcher, "auth_headers", None)
    if isinstance(headers, dict):
        return bool(headers)
    return bool(CrawlStage._auth_headers(ctx))


def _fetch_noauth(fetcher, url: str, *, max_bytes: int = 0):
    """Read-only GET with NO config credentials, for public-exposure
    checks (exposed files, source maps). Falls back to the plain
    fetcher shape for test doubles; the governed client strips auth.
    Returns ((status, headers, ctype, body), response|None)."""
    import inspect

    fetch_response = getattr(fetcher, "fetch_response", None)
    if callable(fetch_response):
        try:
            params = inspect.signature(fetch_response).parameters
        except (TypeError, ValueError):
            params = {}
        kwargs = {"kind": "probe", "max_bytes": max_bytes or None}
        if "auth" in params:
            kwargs["auth"] = False
        response = fetch_response(url, **kwargs)
        return response.as_tuple(), response
    return _fetch_meta(fetcher, url, kind="probe", max_bytes=max_bytes)


def _html_cache(ctx):
    """The run's shared HTML feature cache, created on first use.

    Hand-built contexts (unit tests) may carry the default cache
    from StageContext or none at all; either way stages sharing a
    ctx share the cache, which is the whole point (crawl -> JS ->
    API reuse of one fetch per exact URL).
    """
    cache = getattr(ctx, "html_cache", None)
    if cache is None:
        from .htmlcache import HtmlCache
        cache = HtmlCache()
        try:
            ctx.html_cache = cache
        except Exception:
            pass
    return cache


def _fetch_html(ctx, url: str, *, kind: str, max_bytes: int):
    """(features, body_or_None, response_or_None, cache_hit).

    Cache hit: extracted links/forms/config signals from the first
    fetch of this exact URL, no new request, no budget charge.
    Miss: one governed fetch, features extracted and cached, body
    returned for callers that still need it this once. Errors are
    never cached and propagate exactly as _fetch_meta raises them.
    """
    cache = _html_cache(ctx)
    hit = cache.get(url, max_bytes=max_bytes)
    if hit is not None:
        return hit, None, None, True
    (status, headers, ctype, body), response = _fetch_meta(
        ctx.fetcher, url, kind=kind, max_bytes=max_bytes)
    from .htmlcache import extract_features
    truncated = bool(getattr(response, "truncated", False)) or (
        response is None and bool(max_bytes)
        and len((body or "").encode("utf-8", errors="replace")) >= max_bytes)
    features = extract_features(
        url, status=status, headers=headers, content_type=ctype,
        body=body or "", max_bytes=max_bytes, truncated=truncated,
        final_url=str(getattr(response, "final_url", "") or ""),
        redirect_chain=tuple(getattr(response, "redirect_chain", ()) or ()))
    cache.put(features)
    return features, body, response, False


def _truncation_note(url: str, response, body: str, limit: int) -> str:
    """A partial-read note when the response was cut at its limit."""
    truncated = bool(getattr(response, "truncated", False))
    if not truncated and response is None and limit:
        truncated = len(body.encode("utf-8", errors="replace")) >= limit
    if not truncated:
        return ""
    read = getattr(response, "bytes", None)
    if read is None:
        read = len(body.encode("utf-8", errors="replace"))
    cap = getattr(response, "max_bytes", 0) or limit
    return (f"{url}: response truncated at {cap}-byte read limit "
            f"({read} bytes read) - partial, recorded not silent")


class CrawlStage:
    """katana when it is installed, a bounded built-in crawl when it is not.

    Either way the URLs land in the same three buckets, so the JS and API stages
    do not care which produced them. `tool_paths` records the difference.

    Before any crawl, per host, in risk order (see `risk.risk_order`):
    robots.txt + sitemap.xml are fetched and parsed, historical URLs are
    collected from Wayback, and the root response's security headers are
    checked. All three are deterministic and bounded (Wayback by
    `Budgets.max_wayback_urls_per_host`); their URLs enter the inventory
    with `source="robots" | "sitemap" | "wayback"` and feed API detection
    exactly like crawled URLs — a historical API path is a lead, not a
    proof it is live.
    """

    name = PipelineStage.CRAWL
    touches_target = True
    outputs = ArtifactKind.URLS

    def run(self, ctx: StageContext) -> Artifact:
        state = ctx.state
        # Risk-prioritised order: highest-risk hosts first, so a limited
        # crawl budget is spent on the most valuable hosts first. The
        # order is deterministic (risk total desc, host name tie-break)
        # and is recorded in the notes so the report can say why host A
        # was crawled before host B.
        from .risk import risk_order

        order = risk_order(state)
        auth_headers = self._auth_headers(ctx)
        plans = plan_run(list(state.hosts.values()), state.profile, state.budgets,
                         scope_only=state.scope.scope_only, order=order,
                         extra_headers=auth_headers or None)
        collected: list[str] = []
        notes: list[str] = []
        if order:
            notes.append("crawl order (risk-prioritised): " + ", ".join(order))
        if auth_headers:
            from .discovery import mask_auth_headers

            notes.append(
                "authenticated crawl: auth headers configured ("
                + ", ".join(f"{k}={v}" for k, v in mask_auth_headers(auth_headers).items())
                + "); values never stored in run.db"
            )
        if state.scope.scope_only:
            notes.append("scope-only mode: katana -fs fqdn, apex host only")
        external = False
        # Stage-boundary validation: crawl consumes ONLY hosts liveness
        # proved alive (or challenged, for the bounded browser attempt).
        # Everything else is named and excluded, never fed to katana.
        crawlable = [plan.host for plan in plans if not plan.skip]
        excluded = [plan for plan in plans if plan.skip]
        summary = (f"{len(crawlable)} hosts crawled "
                   f"({', '.join(crawlable) if crawlable else 'none'}); "
                   f"{len(excluded)} excluded as not proven alive")
        notes.append(f"crawl input validation: {summary}")
        if excluded:
            notes.append("excluded from crawl: " + ", ".join(
                f"{plan.host} ({plan.reason})" for plan in excluded))
            console = getattr(ctx, "console", None)
            if console is not None:
                console.warn(f"[crawl] {len(excluded)} hosts excluded as not "
                             "proven alive - katana only runs on proven hosts")
        if not crawlable:
            notes.append("crawl input empty: no proven-alive host, katana not run")
        # Duplicate-content hosts (www vs apex serving the identical
        # site): crawling both is crawling the same site twice - the
        # operator's main complaint. Same body hash (or a redirect
        # into the other host) = same content: crawl the canonical
        # host once, record the duplicate, keep its host record and
        # any distinct seeded/pre-crawl results already collected.
        duplicate_of: dict[str, str] = {}
        by_hash: dict[str, str] = {}
        for name in sorted(crawlable, key=lambda h: (h.count("."), len(h), h)):
            host = state.hosts.get(name)
            fp = host.http if host else None
            if fp is None:
                continue
            target = ""
            for hop in (fp.redirect_chain or []) + ([fp.url] if fp.url else []):
                from urllib.parse import urlsplit as _sp
                hop_host = (_sp(hop).hostname or "").lower()
                if hop_host and hop_host != name and hop_host in crawlable:
                    target = hop_host
            if fp.status_code in (301, 302, 307, 308) and target:
                duplicate_of[name] = target
                continue
            if fp.body_sha256:
                if fp.body_sha256 in by_hash:
                    duplicate_of[name] = by_hash[fp.body_sha256]
                else:
                    by_hash[fp.body_sha256] = name
        state.duplicate_hosts.update(duplicate_of)
        for dup, canon in duplicate_of.items():
            notes.append(
                f"{dup}: identical content to {canon} (same body hash/"
                "redirect) - recorded as duplicate, not re-crawled; "
                "distinct results kept")
            console = getattr(ctx, "console", None)
            if console is not None:
                console.warn(f"[crawl] {dup} duplicates {canon} - "
                             "crawling it once only")
        # Pre-crawl discovery only for crawlable hosts, in risk order:
        # robots/sitemap/Wayback/header fetches to dead hosts are the
        # same unvalidated-input bug one step earlier.
        self._pre_crawl(ctx, [h for h in order if h in set(crawlable) and h not in duplicate_of], notes)
        # Human judgement, encoded: visit the pages a researcher would
        # open by name (admin/auth/settings/wallet...) so their JS
        # bundles - where auth/wallet/admin API endpoints live - are
        # harvested even when katana dies on the homepage crawl.
        self._seed_known_pages(ctx, [h for h in order if h in set(crawlable) and h not in duplicate_of], notes)
        # Parallel host crawling (bounded): katana per host is the
        # long pole - 20 hosts sequentially took 968s on the live
        # pepper.com run while each host's own rate limit (20 rps,
        # -c 10) sat mostly idle waiting on that one site. Normal
        # katana now runs for up to CRAWL_HOST_WORKERS hosts at once;
        # per-host rate/concurrency flags are unchanged, so no single
        # host is hit harder. Headless plans stay sequential in the
        # loop below (browser, cap accounting), and ingest/state
        # mutation stays sequential in plan order - only the tool
        # execution overlaps. Rows are flattened dicts; holding a
        # few hosts' rows is the same memory the sequential loop
        # already held for one large host.
        _prefetched: dict[str, tuple] = {}
        _to_crawl = [
            plan for plan in plans
            if not plan.skip and plan.mode != "headless"
            and plan.host not in duplicate_of
            and plan.host not in (state.crawl_completed_hosts or [])]
        # Aggregate katana rate (v1.17): the total crawl rate is
        # divided among the workers that will actually run in
        # parallel (duplicates/completed excluded), bounded by the
        # per-host ceiling. Challenged hosts keep their sequential
        # -rl 1 and reserve 1 rps each in the aggregate. Single
        # alive host: -rl 20, exactly the old default command.
        if _to_crawl:
            _workers = min(CRAWL_HOST_WORKERS, len(_to_crawl))
            _alive_plans = [
                plan for plan in _to_crawl
                if (state.hosts.get(plan.host) is not None
                    and state.hosts[plan.host].state is AssetState.ALIVE)]
            _bounded_plans = [plan for plan in _to_crawl
                              if plan not in _alive_plans]
            _alive_workers = min(_workers, len(_alive_plans)) or 1
            _reserved = min(_workers, len(_bounded_plans))
            _rate = katana_rate_for_workers(
                state.budgets, _alive_workers, reserved_rps=_reserved)
            if _alive_plans:
                plans = [
                    with_katana_rate(plan, _rate)
                    if plan in _alive_plans else plan
                    for plan in plans]
                _to_crawl = [
                    with_katana_rate(plan, _rate)
                    if plan in _alive_plans else plan
                    for plan in _to_crawl]
                _aggregate = _alive_workers * _rate + _reserved
                notes.insert(0, (
                    f"katana aggregate rate: {_alive_workers} parallel "
                    f"worker(s) x -rl {_rate} = {_aggregate} rps "
                    f"aggregate (total crawl cap "
                    f"{state.budgets.crawl_total_rps:g} rps, per-host "
                    f"ceiling {state.budgets.crawl_rps_per_host:g} rps"
                    + (f", plus {_reserved} challenged host(s) at -rl 1"
                       if _reserved else "")
                    + "); governed HTTP fetches keep global_rps, "
                      "nmap/other tools have their own limits"))
            _wall = ""
            try:
                _wall = ctx.budget.wall_clock_warning("crawl")
            except Exception:
                _wall = ""
            if _wall:
                notes.insert(0, _wall)
        if len(_to_crawl) > 1:
            from concurrent.futures import ThreadPoolExecutor

            def _crawl_one(plan):
                plan_notes: list[str] = []
                try:
                    return plan.host, self._rows_from_tool(
                        ctx, plan, plan_notes), plan_notes, None
                except BaseException as exc:  # re-raised in plan order
                    return plan.host, None, plan_notes, exc

            _workers = min(CRAWL_HOST_WORKERS, len(_to_crawl))
            notes.append(
                f"crawl parallelism: {_workers} hosts at once "
                f"({len(_to_crawl)} normal katana crawls; aggregate "
                "rate divided among workers, per-host concurrency "
                "unchanged, headless sequential)")
            console = getattr(ctx, "console", None)
            if console is not None:
                console.set_heartbeat_detail(
                    f"katana crawling {_workers} hosts in parallel: "
                    + ", ".join(p.host for p in _to_crawl[:_workers])
                    + (" ..." if len(_to_crawl) > _workers else ""))
            with ThreadPoolExecutor(max_workers=_workers) as pool:
                for host_name, rows, plan_notes, exc in pool.map(
                        _crawl_one, _to_crawl):
                    _prefetched[host_name] = (rows, plan_notes, exc)
        headless_retries_used = 0
        for index, plan in enumerate(plans, 1):
            if plan.skip:
                notes.append(f"{plan.host}: not crawled ({plan.reason})")
                continue
            if plan.host in duplicate_of:
                continue  # identical content already crawled once
            # Per-host crawl checkpoint (reconFTW marker idea): a host
            # whose crawl finished, was ingested and saved is not
            # re-crawled when the stage resumes after a crash. Its
            # URLs are already in state; re-crawling would only spend
            # the budget again and risk the same freeze twice.
            if plan.host in (state.crawl_completed_hosts or []):
                notes.append(
                    f"{plan.host}: crawl already completed in this run "
                    "(per-host checkpoint), not re-crawled")
                collected.extend(
                    url for url, page in state.pages.items()
                    if page.host == plan.host and url not in collected)
                external = True
                continue
            console = getattr(ctx, "console", None)
            if console is not None:
                console.progress("crawl", index, len(plans), f"hosts crawled ({plan.host})")
            if plan.mode == "headless":
                from .challenge import blocked_label

                _host = state.hosts.get(plan.host)
                _provider = (_host.challenge.provider
                             if _host is not None and _host.challenge
                             else "other")
                console = getattr(ctx, "console", None)
                if console is not None:
                    console.warn(
                        f"[crawl] {plan.host}: {blocked_label(_provider)} - "
                        "one headless katana attempt (-hl -no-sandbox, "
                        "run-wide cap applies)")
                notes.append(
                    f"{plan.host}: {blocked_label(_provider)} - headless "
                    "katana attempt (-hl -no-sandbox -jc, 1 per host, "
                    "run-wide cap)")
            # ONE katana invocation per unique host. A host that
            # already produced rows is never re-crawled: the old
            # lighter-retry + builtin-augment on truncation crawled
            # the same 16k-URL site twice (16616 + 12099 rows).
            # Truncated partial rows are kept, counted and saved;
            # only a host with almost nothing (<10 rows) gets the
            # bounded builtin augment to fill gaps.
            if plan.host in _prefetched:
                rows, _plan_notes, _exc = _prefetched.pop(plan.host)
                notes.extend(_plan_notes)
                if _exc is not None:
                    raise _exc
            else:
                rows = self._rows_from_tool(ctx, plan, notes)
            # Headless ONLY when there is a block and normal katana
            # cannot crawl (operator condition - never default, never
            # preventive): every normal row is a block status, or a
            # WAF-record host produced zero rows. A normal crawl that
            # returns usable rows never invokes headless.
            _host_rec = state.hosts.get(plan.host)
            _blocked_rows = bool(rows) and (
                rows.all_blocked if isinstance(rows, _CrawlRows)
                else all(int(r.get("status") or 0) in (403, 429, 503)
                         for r in rows))
            _zero_on_waf = (rows == [] and _host_rec is not None
                            and _host_rec.challenge is not None)
            if plan.mode != "headless" and plan.headless_fallback and \
                    (_blocked_rows or _zero_on_waf):
                from .challenge import blocked_label

                _provider = (_host_rec.challenge.provider
                             if _host_rec is not None
                             and _host_rec.challenge else "other")
                if headless_retries_used < \
                        state.profile.max_headless_attempts:
                    headless_retries_used += 1
                    from .crawl import CrawlPlan
                    from .toolargs import katana_headless_args

                    retry_plan = CrawlPlan(
                        plan.host, "headless", plan.phase,
                        state.profile.headless_page_cap,
                        tuple(katana_headless_args(
                            page_cap=state.profile.headless_page_cap,
                            rate=1, extra_headers=auth_headers or None)),
                        "normal katana blocked; headless retry")
                    notes.append(
                        f"{plan.host}: normal katana cannot crawl "
                        f"({blocked_label(_provider)}; "
                        + (f"only block statuses "
                           f"{sorted({int(r.get('status') or 0) for r in rows})}"
                           if _blocked_rows else "zero rows")
                        + ") - retrying once with headless katana "
                        "(-hl -no-sandbox -jc)")
                    console = getattr(ctx, "console", None)
                    if console is not None:
                        console.warn(
                            f"[crawl] {plan.host}: "
                            f"{blocked_label(_provider)} - normal katana "
                            "cannot crawl, headless retry "
                            "(-hl -no-sandbox)")
                    retry_rows = self._rows_from_tool(ctx, retry_plan, notes)
                    if _host_rec is not None and _host_rec.challenge is not None:
                        _host_rec.challenge.attempts += 1
                        if retry_rows:
                            from .state import ChallengeResolution

                            _host_rec.challenge.resolution = \
                                ChallengeResolution.HEADLESS
                        ctx.store.upsert_host(_host_rec)
                    if retry_rows:
                        external = True
                        notes.append(
                            f"{plan.host}: headless katana produced "
                            f"{len(retry_rows)} row(s) - WAF block "
                            "cleared for crawl")
                        rows = (rows.extend_with(retry_rows, getattr(ctx, "workdir", None) or ".", plan.host)
                                if isinstance(rows, _CrawlRows)
                                else list(rows or []) + list(retry_rows))
                    else:
                        notes.append(
                            f"{plan.host}: headless katana produced no "
                            f"usable rows - host remains "
                            f"{blocked_label(_provider)}, reported "
                            "honestly, not crawled further")
                        if _host_rec is not None and \
                                _host_rec.challenge is not None:
                            # Blocked host: no builtin crawl into WAF.
                            continue
                else:
                    notes.append(
                        f"{plan.host}: normal katana blocked "
                        f"({blocked_label(_provider)}) but the run-wide "
                        "headless cap is spent - host remains blocked")
                    if _host_rec is not None and \
                            _host_rec.challenge is not None:
                        continue
            elif plan.mode != "headless" and rows and \
                    _host_rec is not None and _host_rec.challenge is not None:
                notes.append(
                    f"{plan.host}: normal katana crawled despite the WAF "
                    "signal - headless not needed, not invoked")
            if plan.mode == "headless":
                # Record the attempt on the challenge record; failure
                # is honest blocked, never a builtin crawl into the WAF.
                _host = state.hosts.get(plan.host)
                if _host is not None and _host.challenge is not None:
                    _host.challenge.attempts += 1
                    if rows:
                        from .state import ChallengeResolution

                        _host.challenge.resolution = \
                            ChallengeResolution.HEADLESS
                    ctx.store.upsert_host(_host)
                if rows:
                    external = True
                    notes.append(
                        f"{plan.host}: headless katana produced "
                        f"{len(rows)} row(s) - WAF block cleared for crawl")
                else:
                    from .challenge import blocked_label

                    _provider = (_host.challenge.provider
                                 if _host is not None and _host.challenge
                                 else "other")
                    notes.append(
                        f"{plan.host}: headless katana (-hl -no-sandbox) "
                        f"produced no usable rows - host remains "
                        f"{blocked_label(_provider)}; no builtin fallback "
                        "into the WAF, coverage incomplete for this host")
                    console = getattr(ctx, "console", None)
                    if console is not None:
                        console.warn(
                            f"[crawl] {plan.host}: still "
                            f"{blocked_label(_provider)} after headless "
                            "attempt - recorded, moving on")
                    continue
            if plan.mode != "headless" and rows is not None and len(rows) < 10:
                extra = self._rows_builtin(ctx, plan, notes)
                if extra:
                    notes.append(
                        f"{plan.host}: builtin crawl augmented katana "
                        f"({len(rows)} katana row(s) + {len(extra)} builtin row(s))")
                    rows = (rows.extend_with(extra, getattr(ctx, "workdir", None) or ".", plan.host)
                            if isinstance(rows, _CrawlRows)
                            else list(rows) + extra)
            if rows is None:
                # None means katana produced nothing (missing binary,
                # failed/killed with zero rows): bounded builtin
                # fallback on this proven-alive host only, so JS/API
                # stages still get homepage + linked assets. Partial
                # katana rows are returned as rows, never discarded.
                rows = self._rows_builtin(ctx, plan, notes)
            else:
                external = True
            if not rows:
                continue
            self._ingest(ctx, plan, rows, notes, collected)
            # Checkpoint AFTER ingest: mark + save, so a crash on the
            # next host resumes after this one.
            if plan.host not in state.crawl_completed_hosts:
                state.crawl_completed_hosts.append(plan.host)
            try:
                ctx.store.save(state)
            except Exception:
                pass  # checkpoint is best-effort; ingest already wrote rows
        state.tool_paths[PipelineStage.CRAWL.value] = (
            ToolPath.EXTERNAL.value if external else ToolPath.BUILTIN.value
        )
        if not external:
            notes.append("katana is not installed: the crawl used the built-in bounded crawler")
        summary = (f"{len(collected)} URLs kept from {len(crawlable)} "
                   f"hosts crawled; {len(excluded)} excluded as not proven alive")
        return Artifact.of(ArtifactKind.URLS, PipelineStage.CRAWL, collected,
                           notes, summary=summary)

    # -- pre-crawl discovery -------------------------------------------- #

    @staticmethod
    def _auth_headers(ctx: StageContext) -> dict[str, str]:
        """Auth headers from config only (`config.json`, ToolConfig.auth)."""
        config = getattr(ctx, "tool_config", None)
        if config is None:
            return {}
        auth = getattr(config, "auth", None)
        if auth is None:
            return {}
        headers = getattr(auth, "headers", None)
        return dict(headers()) if callable(headers) else {}

    def _pre_crawl(self, ctx: StageContext, order: list[str], notes: list[str]) -> None:
        """robots + sitemap + Wayback + security headers, per answering host."""
        from .discovery import (
            check_security_headers,
            dedup_urls,
            parse_cdx,
            parse_robots,
            parse_sitemap,
            parse_tool_url_list,
            wayback_cdx_url,
        )
        from .state import SecurityHeaderCheck

        state = ctx.state
        if ctx.fetcher is None:
            return
        for host_name in order:
            host = state.hosts.get(host_name)
            if host is None or host.http is None:
                continue
            seed = host.http.url or f"https://{host_name}"
            scheme = seed.split("://", 1)[0] if "://" in seed else "https"
            base = f"{scheme}://{host_name}"
            # Security headers: one GET of the seed URL, headers only.
            # The body is not needed; the check is on the header names.
            try:
                # Through the shared HTML cache: this homepage read
                # is reused by JS harvest / API form reads instead
                # of being downloaded again per stage.
                _features, _body, _resp, _hit = _fetch_html(
                    ctx, seed, kind="page", max_bytes=50_000)
                status, headers = _features.status, _features.headers
                issue = check_security_headers(headers, host=host_name, url=seed)
                # Replace, never duplicate, on a resumed stage.
                state.header_checks = [
                    c for c in state.header_checks
                    if not (c.host == host_name and c.url == seed)]
                state.header_checks.append(SecurityHeaderCheck(
                    host=host_name, url=seed,
                    missing_headers=issue.missing_headers,
                    insecure_cookies=issue.insecure_cookies,
                    present_headers=issue.present_headers,
                    weak_headers=issue.weak_headers,
                    cookie_checks=issue.cookie_checks,
                    csp_directives=issue.csp_directives,
                ))
                from .checks import record_header_checks

                record_header_checks(state, ctx.store, issue)
                if not issue.clean:
                    notes.append(
                        f"{host_name}: security headers: missing "
                        f"{', '.join(issue.missing_headers) or 'none'}"
                        + (f"; weak: {'; '.join(issue.weak_headers[:3])}" if issue.weak_headers else "")
                        + (f"; insecure cookies: {len(issue.insecure_cookies)}" if issue.insecure_cookies else "")
                    )
            except BudgetExhausted:
                raise
            except Exception:
                pass  # a failed header check is not a failed crawl
            # Exposed well-known files: small fixed list, read-only GET
            # with no config credentials, on this proven-alive in-scope
            # host only. Signature required for a confirmed finding;
            # the body is never stored. Tied to the crawl stage, so a
            # checkpoint skip of crawl skips these probes too.
            self._exposed_file_checks(ctx, host_name, base, notes)
            # robots.txt + sitemap.xml, before the crawl.
            discovered: list[tuple[str, str]] = []  # (url, source)
            for path, source in (("/robots.txt", "robots"), ("/sitemap.xml", "sitemap")):
                try:
                    status, _h, _c, body = _fetch(
                        ctx.fetcher, f"{base}{path}", kind="page", max_bytes=2_000_000
                    )
                except BudgetExhausted:
                    raise
                except Exception:
                    continue
                if status >= 400 or not body:
                    continue
                if source == "robots":
                    parsed = parse_robots(body, base_url=base + "/")
                    for url in parsed.urls:
                        discovered.append((url, "robots"))
                    for sitemap_url in parsed.sitemaps:
                        discovered.extend(self._fetch_sitemap(ctx, sitemap_url))
                else:
                    # Sitemap <loc> entries are often root-relative: resolve
                    # them against the host before they enter the inventory.
                    for url in parse_sitemap(body):
                        discovered.append((resolve_url(base + "/", url), "sitemap"))
            # Wayback: waybackurls / gau when installed, else the CDX API.
            # Both are passive (no request to the target itself); the CDX
            # query goes through the governed fetcher and the scope gate
            # may refuse it, which is recorded, not retried.
            wayback = self._wayback_urls(ctx, host_name, notes)
            for url in wayback:
                discovered.append((url, "wayback"))
            if discovered:
                if len(discovered) > 5000:
                    notes.append(
                        f"{host_name}: pre-crawl discovery {len(discovered)} URLs "
                        "(ingested in chunks, none truncated)")
                _repaired = [repair_url(url) for url, _s in discovered]
                _corrupt = sum(1 for _u, bad in _repaired if bad)
                if _corrupt:
                    notes.append(
                        f"{host_name}: {_corrupt} corrupt nested URL(s) "
                        "repaired to origin-root asset path (not counted "
                        "as distinct URLs)")
                    discovered = [(u, src) for (u, _bad), (_o, src)
                                  in zip(_repaired, discovered)]
                urls = dedup_urls(
                    [url for url, _s in discovered],
                    existing=set(state.pages),
                )
                by_source = {url: src for url, src in discovered}
                added = self._ingest_discovered(ctx, host_name, urls, by_source, notes)
                if added:
                    notes.append(
                        f"{host_name}: {added} pre-crawl URL(s) from robots/sitemap/wayback "
                        f"({len([u for u in urls if by_source.get(u) == 'wayback'])} wayback)"
                    )

    #: Pages a human opens by name. Their bundles carry the auth /
    #: wallet / admin API surface the homepage bundle never mentions.
    SEED_PATHS = (
        "/admin", "/admin/login", "/login", "/auth", "/auth/login",
        "/settings", "/settings/payment", "/wallet", "/account", "/me",
        "/dashboard", "/profile", "/register", "/signup",
        "/api-docs", "/swagger", "/.well-known/security.txt",
    )
    _LOCALES = {"ar", "en", "fr", "de", "es", "tr", "ur", "fa", "pt",
                "it", "nl", "ru", "zh", "ja", "ko", "hi", "id", "ms"}
    SEED_WORDS = {"admin", "auth", "login", "settings", "wallet",
                  "account", "dashboard", "profile", "kyc", "commission",
                  "commissions", "payment", "otp"}

    def _exposed_file_checks(self, ctx: StageContext, host_name: str,
                             base: str, notes: list[str]) -> None:
        from .checks import EXPOSED_FILE_PATHS, record_exposed_file_result

        state = ctx.state
        checked = exposed = 0
        for path in EXPOSED_FILE_PATHS:
            url = base + path
            if ctx.gate is not None and not ctx.gate.check(url).allowed:
                continue
            try:
                (status, headers, ctype, body), response = _fetch_noauth(
                    ctx.fetcher, url, max_bytes=65_536)
            except BudgetExhausted:
                raise
            except Exception:
                continue
            checked += 1
            declared = (headers or {}).get("content-length", "")
            size = int(declared) if str(declared).isdigit() else \
                int(getattr(response, "bytes", 0) or 0)
            before = len([c for c in state.security_checks
                          if c.kind == "exposed_file"])
            record_exposed_file_result(
                state, ctx.store, host=host_name, url=url, path=path,
                status=status, body=body, content_type=ctype, size=size,
                final_url=str(getattr(response, "final_url", "") or ""))
            exposed += len([c for c in state.security_checks
                            if c.kind == "exposed_file"]) - before
        if checked:
            notes.append(
                f"{host_name}: exposed-file checks {checked} path(s) "
                f"({', '.join(EXPOSED_FILE_PATHS)}), {exposed} exposed "
                "with content signature")

    def _seed_known_pages(self, ctx: StageContext, order: list[str],
                          notes: list[str]) -> None:
        """Fetch seeded app pages on proven-alive hosts; harvest JS.

        Scope-checked, recorded as source="seeded", bounded per host.
        Locale prefixes (/ar/, /en/) are used only when the site
        itself uses them (seen in collected pages). Seed-like URLs
        already discovered in sitemap/JS are visited too. A 404 seed
        is not ingested as a page; a 401/403 login page with bundles
        is - that is exactly where auth endpoints hide.
        """
        from urllib.parse import urlsplit as _split

        from .simplecrawl import extract_links

        state = ctx.state
        if ctx.fetcher is None:
            return
        for host_name in order:
            host = state.hosts.get(host_name)
            if host is None or host.http is None:
                continue
            seed = host.http.url or f"https://{host_name}"
            scheme = seed.split("://", 1)[0] if "://" in seed else "https"
            base = f"{scheme}://{host_name}"
            locales = {
                _split(p.url).path.split("/")[1]
                for p in state.pages.values() if p.host == host_name
                and len(_split(p.url).path.split("/")) > 2
                and _split(p.url).path.split("/")[1] in self._LOCALES
            }
            # hreflang alternates on the homepage name every locale the
            # site itself declares (/ar, /en, /fr...): multiply seeds.
            try:
                _features, _home, _resp, _hit = _fetch_html(
                    ctx, seed, kind="probe", max_bytes=300_000)
                for loc in _features.hreflang_locales:
                    if loc in self._LOCALES:
                        locales.add(loc)
            except Exception:
                pass
            locales = sorted(locales)
            urls: list[str] = [base + path for path in self.SEED_PATHS]
            # Locale variants only for the app/auth core paths: the
            # full wordlist x every locale at 2 rps/host would add
            # minutes per host for mostly-404 guesses.
            locale_paths = ("/admin/login", "/auth/login", "/login",
                            "/settings", "/account", "/wallet",
                            "/dashboard", "/register")
            for loc in locales:
                urls.extend(base + f"/{loc}" + path for path in locale_paths)
            # Discovered seed-like URLs (sitemap/robots/JS mentions).
            for page in list(state.pages.values()):
                if page.host != host_name:
                    continue
                segments = {seg.lower() for seg in _split(page.url).path.split("/") if seg}
                if segments & self.SEED_WORDS and page.url not in urls:
                    urls.append(page.url)
            visited = found = bundles = 0
            for url in urls[:90]:
                if url in state.pages and state.pages[url].source == "seeded":
                    continue
                if ctx.gate is not None and not ctx.gate.check(url).allowed:
                    continue
                try:
                    # probe, not page: the bounded seed wordlist is its
                    # own cap; it must not eat the crawl page budget.
                    # Cached features are reused by JS/API stages.
                    _features, body, _resp, _hit = _fetch_html(
                        ctx, url, kind="probe", max_bytes=500_000)
                    status, ctype = _features.status, _features.content_type
                except BudgetExhausted:
                    notes.append(f"{host_name}: seeded-page budget reached")
                    break
                except Exception:
                    continue
                visited += 1
                # Admin surface classification on the response already
                # collected (status/title/login form/redirect/dictionary).
                # On a cache hit the extracted features carry the same
                # evidence; the body itself is not retained.
                try:
                    from .checks import check_admin_page_features

                    check_admin_page_features(
                        state, ctx.store, host=host_name, url=url,
                        status=status, title=_features.title,
                        login_form=_features.has_password_input,
                        admin_signals=_features.admin_signals,
                        final_url=_features.final_url,
                        redirect_chain=_features.redirect_chain,
                        auth_sent=_auth_configured(ctx))
                except Exception:
                    pass  # a check must never kill the crawl
                if status in (404, 410) or not _features.body_bytes:
                    continue
                scripts = [link for link in _features.links
                           if is_js_url(link)]
                if status >= 400 and status not in (401, 403) and not scripts:
                    continue
                found += 1
                if url not in state.pages:
                    state.pages[url] = page_record(
                        url, host=host_name, phase=CrawlPhase.SHALLOW,
                        status_code=status, content_type=ctype,
                        source="seeded", discovered_from="seeded")
                    ctx.store.upsert_page(state.pages[url])
                for link in scripts:
                    if link in state.js_assets:
                        continue
                    if ctx.gate is not None and not ctx.gate.check(link).allowed:
                        continue
                    state.js_assets[link] = js_record(link, host=host_name)
                    ctx.store.upsert_js_asset(state.js_assets[link])
                    bundles += 1
            if visited:
                notes.append(
                    f"{host_name}: seeded {visited} known page(s) "
                    f"(admin/auth/settings/wallet/...), {found} answered, "
                    f"{bundles} new JS bundle(s) harvested")

    def _fetch_sitemap(self, ctx: StageContext, url: str, _depth: int = 0) -> list[tuple[str, str]]:
        """Fetch one sitemap URL (from a robots.txt Sitemap line) and parse it."""
        from .discovery import parse_sitemap

        try:
            status, _h, _c, body = _fetch(ctx.fetcher, url, kind="page", max_bytes=2_000_000)
        except Exception:
            return []
        if status >= 400 or not body:
            return []
        base = url.rsplit("/", 1)[0] + "/"
        out: list[tuple[str, str]] = []
        for u in parse_sitemap(body):
            absolute = resolve_url(base, u)
            if _depth < 2 and absolute.lower().split("?")[0].endswith(".xml") and absolute != url:
                # Sitemap index: katana -kf followed these; pre-crawl
                # must too, or whole sections vanish with -kf off.
                out.extend(self._fetch_sitemap(ctx, absolute, _depth + 1))
            else:
                out.append((absolute, "sitemap"))
        return out

    def _wayback_urls(self, ctx: StageContext, host: str, notes: list[str]) -> list[str]:
        """Historical URLs for one host, capped by the wayback budget."""
        from .discovery import dedup_urls, parse_cdx, parse_tool_url_list, wayback_cdx_url

        limit = ctx.state.budgets.max_wayback_urls_per_host
        urls: list[str] = []
        missing = []
        for tool in ("waybackurls", "gau"):
            try:
                result = ctx.tools.run([tool, host], host=host, timeout_s=120.0)
            except Exception:
                continue
            if getattr(result, "exit_code", 1) != 0:
                if getattr(result, "exit_code", 1) == 127:
                    missing.append(tool)
                continue
            from .recon import read_stdout_text

            text = read_stdout_text(getattr(result, "stdout_path", None))
            urls = parse_tool_url_list(text)[: limit * 2]
            if urls:
                break
        if missing and not getattr(self, "_wayback_missing_warned", False):
            self._wayback_missing_warned = True
            notes.append(
                f"{'/'.join(missing)} not installed: historical URLs via "
                "Wayback CDX only (warned once, not per host)")
        if not urls and ctx.fetcher is not None:
            try:
                status, _h, _c, body = _fetch(
                    ctx.fetcher, wayback_cdx_url(host, limit=limit),
                    kind="passive", max_bytes=500_000,
                )
                if status == 200 and body:
                    urls = parse_cdx(body)
            except BudgetExhausted:
                raise
            except Exception as exc:
                notes.append(f"{host}: wayback unavailable ({type(exc).__name__})")
        if not urls:
            return []
        # The wayback budget is a per-host URL cap, charged here.
        kept: list[str] = []
        for url in dedup_urls(urls):
            try:
                ctx.budget.take_wayback(host)
            except BudgetExhausted:
                notes.append(f"{host}: wayback capped at {limit} URLs")
                break
            kept.append(url)
        return kept

    def _ingest_discovered(
        self, ctx: StageContext, host: str, urls: list[str],
        by_source: dict[str, str], notes: list[str],
    ) -> int:
        """Pre-crawl URLs into the inventory, bucketed like crawl output."""
        state = ctx.state
        split = split_urls(urls, host=host.split(":")[0], gate=ctx.gate)
        if split.corrupt_repaired:
            notes.append(
                f"{host}: {split.corrupt_repaired} corrupt nested URL(s) "
                "repaired to origin-root asset path (not counted as "
                "distinct URLs)")
        for url in split.other_hosts:
            from urllib.parse import urlsplit as _split

            name = (_split(url).hostname or "").lower().rstrip(".")
            if name and name not in state.discovered_names:
                state.discovered_names.append(name)
        added = 0
        for url in split.pages + split.api:
            source = by_source.get(url, "robots")
            state.pages[url] = page_record(
                url, host=host, phase=CrawlPhase.SHALLOW, source=source,
                discovered_from=source,
            )
            ctx.store.upsert_page(state.pages[url])
            added += 1
        for url in split.js:
            if url not in state.js_assets:
                state.js_assets[url] = js_record(url, host=host)
                ctx.store.upsert_js_asset(state.js_assets[url])
                added += 1
        for url in split.files:
            if url not in state.files:
                record = file_record(url, host=host, source=by_source.get(url, "robots"))
                state.files[url] = record
                ctx.store.upsert_file(record)
                added += 1
        return added

    # -- sources -------------------------------------------------------- #

    def _rows_from_tool(self, ctx: StageContext, plan, notes: list[str],
                        light: bool = False) -> list[dict] | None:
        console = getattr(ctx, "console", None)

        def warn(message: str) -> None:
            if console is not None:
                console.warn(message)

        try:
            # The seed is the URL liveness actually reached, scheme and port
            # included. Hardcoding https made every plain-HTTP host fail the TLS
            # handshake, so katana returned the seed and nothing else: no pages,
            # no bundles, and the whole JS/secret path stayed empty.
            record = ctx.state.hosts.get(plan.host)
            # Seed the FINAL destination liveness resolved to, not a
            # bare redirector URL katana then fails on.
            seed = (
                (record.http.final_url or record.http.url)
                if record is not None and record.http is not None
                and (record.http.final_url or record.http.url)
                else f"https://{plan.host}"
            )
            from .toolpaths import binary_for

            binary = binary_for(ctx, "katana")
            if not binary:
                if light:
                    return None  # already noted on the first attempt
                notes.append(f"{plan.host}: katana did not run (not found), "
                             "falling back to the built-in crawl")
                warn(f"[crawl] katana did not run for {plan.host} - builtin "
                     "crawl fallback. Check PATH / run zer0x doctor")
                return None
            row_cap = KATANA_MAX_ROWS
            byte_cap = KATANA_MAX_OUTPUT_BYTES
            run_kwargs = {}
            try:
                import inspect

                if "max_output_bytes" in inspect.signature(ctx.tools.run).parameters:
                    run_kwargs["max_output_bytes"] = byte_cap
            except (TypeError, ValueError):
                pass
            args = list(plan.args)
            seeds = [seed]
            if light:
                # -d 2, drop xhr extraction (memory), chunked seeds:
                # homepage + seeded pages + sitemap URLs, max 50.
                # -jc stays: JS crawling is always on (operator rule).
                if "-d" in args:
                    args[args.index("-d") + 1] = "2"
                args = [a for a in args if a != "-xhr-extraction"]
                if "-jc" not in args:
                    args.append("-jc")
                chunk = [p.url for p in ctx.state.pages.values()
                         if p.host == plan.host
                         and p.source in {"seeded", "sitemap", "robots"}]
                seeds = [seed] + [u for u in chunk if u != seed][:49]
            argv = [binary, *args]
            for one_seed in seeds:
                argv += ["-u", one_seed]
            _rl = args[args.index("-rl") + 1] if "-rl" in args else "?"
            _c = args[args.index("-c") + 1] if "-c" in args else "?"
            if plan.mode == "headless":
                # Headless collects links slower (real browser, c1):
                # say so live, impose NO time limit, and preserve
                # links incrementally as katana emits them so a slow
                # or interrupted crawl never loses what it found.
                notes.append(
                    f"{plan.host}: headless katana is slower at "
                    "collecting links (browser, concurrency 1) - no "
                    "time limit; links preserved incrementally to "
                    f"crawl-urls-{plan.host}.txt as they arrive")
                if console is not None:
                    console.set_heartbeat_detail(
                        f"headless katana {plan.host} (slower, browser) "
                        "- 0 links preserved so far, no time limit")
                    console.progress(
                        "crawl", 0, 1,
                        f"headless katana crawling {plan.host} "
                        "(slower, browser, concurrency 1, no time limit)")
                _preserve = {"offset": 0, "seen": set(), "tail": ""}

                def _progress(out_path, _bytes, elapsed_s):
                    try:
                        with open(out_path, "rb") as handle:
                            handle.seek(_preserve["offset"])
                            chunk = handle.read()
                            _preserve["offset"] = handle.tell()
                    except OSError:
                        return
                    text = _preserve["tail"] + chunk.decode(
                        "utf-8", "replace")
                    lines = text.split("\n")
                    _preserve["tail"] = lines.pop()
                    new_urls = []
                    for line in lines:
                        line = line.strip()
                        if not line.startswith("{"):
                            continue
                        try:
                            url = katana_row(json.loads(line))["url"]
                        except Exception:
                            continue
                        if url and url not in _preserve["seen"]:
                            _preserve["seen"].add(url)
                            new_urls.append(url)
                    if new_urls:
                        try:
                            list_path = (Path(ctx.workdir)
                                         / f"crawl-urls-{plan.host}.txt")
                            list_path.parent.mkdir(parents=True,
                                                   exist_ok=True)
                            with list_path.open("a", encoding="utf-8") as fh:
                                fh.write("\n".join(new_urls) + "\n")
                        except OSError:
                            pass
                    if console is not None:
                        console.set_heartbeat_detail(
                            f"headless katana {plan.host} (slower, "
                            f"browser) - {len(_preserve['seen'])} links "
                            f"preserved so far, {elapsed_s:.0f}s elapsed, "
                            "no time limit")

                try:
                    import inspect

                    if "progress_callback" in inspect.signature(
                            ctx.tools.run).parameters:
                        run_kwargs["progress_callback"] = _progress
                except (TypeError, ValueError):
                    pass
            elif console is not None:
                console.set_heartbeat_detail(
                    f"katana {plan.host} at {_rl} rps, concurrency {_c}")
                console.progress("crawl", 0, 1,
                                 f"katana crawling {plan.host} "
                                 f"({_rl} rps, concurrency {_c})")
            result = ctx.tools.run(
                argv,
                host=plan.host,
                timeout_s=CRAWL_TIMEOUT_S,
                **run_kwargs,
            )
        except BudgetExhausted:
            raise
        except Exception as exc:
            notes.append(f"{plan.host}: crawl failed ({type(exc).__name__}: {exc}) - "
                         "bounded builtin fallback")
            warn(f"[crawl] katana failed for {plan.host} ({type(exc).__name__}) - "
                 "builtin fallback")
            return None
        try:  # peak child RSS, so an OOM kill is measurable, not guessed
            import resource
            rss_mb = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024
            notes.append(f"{plan.host}: katana peak child RSS ~{rss_mb:.0f} MiB"
                         + (" (lighter retry)" if light else ""))
        except Exception:
            pass
        rows = _CrawlRows.write(getattr(ctx, "workdir", None) or ".", plan.host,
                iter_katana_rows(result.stdout_path, max_records=row_cap))
        row_truncated = bool(row_cap) and len(rows) >= row_cap
        # Stream-parsed; now truncate the raw output so a large crawl
        # cannot fill the disk. Parsed rows are what the state keeps.
        try:
            if result.stdout_path:
                Path(result.stdout_path).write_text("", encoding="utf-8")
        except OSError:
            pass
        truncated = bool(getattr(result, "truncated", False)) or row_truncated
        if truncated or result.exit_code in (124, 125):
            reason = ("output cap" if result.exit_code == 125 or row_truncated
                      else "timeout")
            notes.append(
                f"{plan.host}: crawl truncated at {len(rows)} URLs ({reason} cap); "
                "results are partial, not a complete crawl")
            warn(f"[crawl] {plan.host}: crawl truncated at {len(rows)} URLs "
                 f"({reason} cap) - partial results")
            return rows
        if result.exit_code != 0:
            # Exit -9 is SIGKILL (usually the kernel OOM killer on a
            # large site), not our cap (125) or timeout (124). Whatever
            # katana printed before the kill is real evidence: keep
            # every row, record truncated with the count, never
            # discard partial output. Only a host with zero rows
            # falls back (bounded builtin, proven-alive hosts only).
            if rows:
                notes.append(
                    f"{plan.host}: katana exited {result.exit_code} "
                    f"({'killed, likely OOM' if result.exit_code == -9 else 'failed'}); "
                    f"kept {len(rows)} URLs from partial output, crawl truncated")
                warn(f"[crawl] katana exited {result.exit_code} for {plan.host} - "
                     f"kept {len(rows)} partial URLs, moving on")
                return rows
            notes.append(f"{plan.host}: katana exited {result.exit_code} with no output - "
                         "bounded builtin fallback")
            warn(f"[crawl] katana exited {result.exit_code} for {plan.host} "
                 "with no output - builtin fallback")
            return None
        return rows
        return rows

    def _rows_builtin(self, ctx: StageContext, plan, notes: list[str]) -> list[dict]:
        if ctx.fetcher is None:
            notes.append(f"{plan.host}: no fetcher, nothing to crawl with")
            return []
        host = ctx.state.hosts.get(plan.host)
        start = host.http.url if host is not None and host.http else f"http://{plan.host}"
        seeded = [p.url for p in ctx.state.pages.values()
                  if p.host == plan.host and p.source == "seeded"]
        def _builtin_fetch(url):
            # Shared HTML cache: builtin-crawled pages are reused by
            # JS/API stages; a hit replays the extracted links as a
            # minimal link document (same links, no re-download).
            features, body, _resp, hit = _fetch_html(
                ctx, url, kind="page", max_bytes=500_000)
            if body is None:
                from html import escape as _escape
                body = "".join(
                    f'<a href="{_escape(link, quote=True)}">x</a>'
                    for link in features.links)
            return (features.status, features.headers,
                    features.content_type, body)

        try:
            rows = simple_crawl(
                [start, *seeded],
                _builtin_fetch,
                gate=ctx.gate,
                # Streaming BFS, one page in memory at a time: the cap
                # is a resource bound, and ingest/budget accounting
                # records anything not kept. A large site must not
                # stop at the shallow 25-page plan cap when katana died.
                max_pages=(plan.page_cap if plan.page_cap > 0 else 100_000),
                max_depth=3,
                host=plan.host.split(":")[0],
            )
        except BudgetExhausted:
            raise
        except Exception as exc:
            notes.append(f"{plan.host}: built-in crawl failed ({type(exc).__name__})")
            return []
        if rows:
            notes.append(f"{plan.host}: {len(rows)} URL(s) from the built-in crawler")
        return rows

    # -- one ingest path for both sources ------------------------------- #

    def _ingest(self, ctx: StageContext, plan, rows, notes: list[str],
                collected: list[str]) -> None:
        """Ingest crawl rows incrementally, deduping as they arrive.

        Memory is bounded by the bucket caps, not by crawl size: rows
        are consumed one at a time, only kept URLs enter state/SQLite,
        and every row is accounted for - kept, duplicate, out of
        scope, or truncated by a named cap with its count in the
        notes. No time limit is involved; a large site is processed
        for as long as it takes, within resource bounds.
        """
        from urllib.parse import urlsplit

        state = ctx.state
        host_name = plan.host.split(":")[0].lower().rstrip(".")
        # No coverage caps by default (page_cap 0 = unlimited): the
        # old 25/150-page budget truncated a working crawl at a few
        # hundred URLs. Rows are ingested in chunks below so memory
        # stays bounded without losing results; an explicit positive
        # page_cap (config) still bounds analysis and is reported.
        bucket_cap = max(1000, plan.page_cap * 40) if plan.page_cap > 0 else 0
        caps = {"pages": plan.page_cap, "js": bucket_cap,
                "files": bucket_cap, "api": bucket_cap}
        kept = {name: 0 for name in caps}
        truncated = {name: 0 for name in caps}
        collected_seen = set(collected)
        total = duplicates = out_of_scope = other_hosts = 0
        page_budget_hit = False

        def keep(url: str) -> None:
            if url not in collected_seen:
                collected_seen.add(url)
                collected.append(url)

        # Prioritise before caps: API > JS > files > seeded > rest,
        # exact-duplicate rule unchanged. Rows spill to a temp SQLite
        # table in batches of 2000 and are read back in priority
        # order, so ingest memory does not grow with crawl size
        # (state itself still holds the kept records). Corrupt
        # nested URLs are repaired at this boundary and counted.
        import sqlite3
        import tempfile
        _corrupt_rows = 0
        _tmp = tempfile.NamedTemporaryFile(
            prefix="zer0x-crawl-", suffix=".db", delete=False)
        _tmp.close()
        _db = sqlite3.connect(_tmp.name)
        _db.execute("CREATE TABLE rows (rank INT, section TEXT, "
                    "depth INT, url TEXT, body TEXT)")
        _db.execute("CREATE TABLE seen (url TEXT PRIMARY KEY)")
        def _rank(row, url):
            if looks_like_api(url):
                return 0
            if is_js_url(url):
                return 1
            if is_file_url(url):
                return 2
            if row.get("source") in {"seeded", "sitemap", "robots"}:
                return 3
            return 4
        _batch = []
        _row_count = 0
        for _row in rows:
            _u = (_row.get("url") or "").strip()
            if _u and "://" in _u:
                _fixed, _bad = repair_url(_u)
                if _bad:
                    _corrupt_rows += 1
                    _row = {**_row, "url": _fixed}
                    _u = _fixed
            _path = urlsplit(_u).path
            _section = _path.split("/")[1] if len(_path.split("/")) > 1 else ""
            _batch.append((_rank(_row, _u), _section,
                           int(_row.get("depth", 0) or 0), _u,
                           json.dumps(_row)))
            _row_count += 1
            if len(_batch) >= 2000:
                _db.executemany("INSERT INTO rows VALUES (?,?,?,?,?)", _batch)
                _db.commit()
                _batch = []
        if _batch:
            _db.executemany("INSERT INTO rows VALUES (?,?,?,?,?)", _batch)
            _db.commit()
        if isinstance(rows, _CrawlRows):
            rows.cleanup()
        if _corrupt_rows:
            notes.append(
                f"{plan.host}: {_corrupt_rows} corrupt nested URL(s) "
                "repaired to origin-root asset path (not counted as "
                "distinct URLs)")
        if _row_count > 2000:
            notes.append(
                f"{plan.host}: ingesting {_row_count} crawl rows in "
                "SQLite batches of 2000 (streaming, no page budget "
                "truncation)")
        _list_path = Path(getattr(ctx, "workdir", None) or ".") / f"crawl-urls-{plan.host}.txt"
        _all_count = 0
        _list_handle = None
        try:
            _list_path.parent.mkdir(parents=True, exist_ok=True)
            _list_handle = open(_list_path, "w", encoding="utf-8")
        except Exception:
            _list_handle = None
        console = getattr(ctx, "console", None)
        _cursor = _db.execute(
            "SELECT r.body FROM rows r JOIN "
            "(SELECT section, COUNT(*) c FROM rows GROUP BY section) s "
            "ON s.section = r.section "
            "ORDER BY r.rank, s.c, r.depth, r.url")
        for _i, (_body,) in enumerate(_cursor, 1):
            row = json.loads(_body)
            if console is not None and _i % 2000 == 0:
                console.progress("crawl", _i, _row_count,
                                 f"URLs ingested ({plan.host})")
            total += 1
            url = (row.get("url") or "").strip()
            if not url or "://" not in url:
                continue
            _cur = _db.execute(
                "INSERT OR IGNORE INTO seen VALUES (?)", (url,))
            if _cur.rowcount == 0:
                duplicates += 1
                continue
            _all_count += 1
            if _list_handle is not None:
                _list_handle.write(url + "\n")
            if ctx.gate is not None and not ctx.gate.check(url).allowed:
                out_of_scope += 1
                continue
            netloc = (urlsplit(url).hostname or "").lower().rstrip(".")
            if netloc != host_name and not netloc.endswith("." + host_name):
                if netloc and ctx.gate is not None and ctx.gate.check(url).allowed:
                    other_hosts += 1
                    # Delta candidate: recorded, never crawled inline
                    # and never trusted - it re-enters at resolution +
                    # liveness in the one bounded delta pass.
                    if netloc not in state.discovered_names:
                        state.discovered_names.append(netloc)
                else:
                    out_of_scope += 1
                continue
            buckets = []
            _ctype = (row.get("content_type") or "").lower()
            if is_js_url(url) or "javascript" in _ctype or "ecmascript" in _ctype:
                # JS by URL suffix OR content-type: bundles served
                # without a .js suffix were bucketed as pages, so
                # js_analysis saw zero bundles from a real crawl.
                buckets = ["js", "files"]
            elif is_file_url(url):
                buckets = ["files"]
            elif looks_like_api(url):
                buckets = ["api"]
            else:
                buckets = ["pages"]
            for bucket in buckets:
                if (caps[bucket] > 0 and kept[bucket] >= caps[bucket]) or (
                        bucket == "pages" and page_budget_hit):
                    truncated[bucket] += 1
                    continue
                if bucket == "pages":
                    try:
                        ctx.budget.take_page(plan.host, plan.phase)
                    except BudgetExhausted:
                        page_budget_hit = True
                        truncated[bucket] += 1
                        continue
                    state.pages[url] = page_record(
                        url, host=plan.host, phase=plan.phase,
                        status_code=row.get("status", 0),
                        content_type=row.get("content_type", ""),
                        depth=row.get("depth", 0),
                        source=row.get("source") or ("builtin" if "discovered_from" in row else "katana"),
                        discovered_from=row.get("discovered_from", ""),
                    )
                    ctx.store.upsert_page(state.pages[url])
                elif bucket == "js":
                    asset = js_record(url, host=plan.host)
                    state.js_assets[url] = asset
                    ctx.store.upsert_js_asset(asset)
                elif bucket == "files":
                    record = file_record(
                        url, host=plan.host,
                        content_type=row.get("content_type", ""),
                        status_code=row.get("status", 0),
                        source=row.get("source") or "katana",
                    )
                    state.files[url] = record
                    ctx.store.upsert_file(record)
                else:  # api
                    state.pages[url] = page_record(
                        url, host=plan.host, phase=plan.phase,
                        status_code=row.get("status", 0),
                        content_type=row.get("content_type", ""),
                        depth=row.get("depth", 0), source="katana",
                    )
                    ctx.store.upsert_page(state.pages[url])
                kept[bucket] += 1
                keep(url)
        if out_of_scope:
            notes.append(f"{plan.host}: {out_of_scope} URLs refused by the scope gate")
        if duplicates:
            # Exact duplicates only. Similar URLs (different parameter
            # value, path segment or query) are different endpoints
            # and are all kept - never shape/similarity-deduped.
            notes.append(
                f"{plan.host}: {duplicates} exact duplicate URL(s) removed "
                f"of {total} rows; similar URLs all kept")
        if other_hosts:
            notes.append(f"{plan.host}: {other_hosts} URLs on other in-scope hosts "
                         "(names recorded for the delta pass)")
        if page_budget_hit:
            notes.append(f"{plan.host}: page budget reached, crawl truncated")
        if _list_handle is not None:
            _list_handle.close()
            notes.append(
                f"{plan.host}: {_all_count} exact-deduped crawl URL(s) "
                f"saved to {_list_path.name} (caps limit analysis, "
                "no URL is lost)")
        _db.close()
        try:
            Path(_tmp.name).unlink(missing_ok=True)
        except OSError:
            pass
        if any(truncated.values()):
            notes.append(
                f"{plan.host}: crawl truncated by resource caps: "
                + ", ".join(f"{name} kept {kept[name]}/{caps[name]}, "
                            f"{truncated[name]} not kept"
                            for name in caps if truncated[name])
                + f" ({total} rows, {duplicates} duplicates)")


class _JsPrefetchFetcher:
    """Lookahead parallel fetcher for the JS stage.

    The stage loop itself stays sequential and deterministic (apply
    in sorted asset order, same findings), but bundle fetches - and
    each bundle's source-map fetch, submitted as soon as its bundle
    lands - run JS_FETCH_WORKERS at a time through the same governed
    fetcher (scope gate + per-host rate limiter unchanged). Only a
    bounded window of bodies is ever in memory: the next bundle is
    submitted as the previous one is consumed. Before this, every
    bundle and every source map was a serial request: 200 bundles
    meant 420 sequential fetches, and on the live pepper.com run
    js_analysis sat past 1000s looking hung.
    """

    def __init__(self, inner, bundle_urls, *, max_bytes,
                 skip_map_urls=(), on_bundle_done=None):
        from concurrent.futures import ThreadPoolExecutor

        self._inner = inner
        self._queue = list(dict.fromkeys(bundle_urls))
        self._max_bytes = max_bytes
        self._skip_maps = set(skip_map_urls)
        self._on_bundle_done = on_bundle_done
        self._pool = ThreadPoolExecutor(max_workers=JS_FETCH_WORKERS)
        self._futures: dict[tuple, object] = {}
        self._next = 0
        self._submitted_bundles = 0
        self.bundles_done = 0
        self._stopped = False
        # Preserve attributes stages read off the fetcher (auth).
        self.auth_headers = getattr(inner, "auth_headers", None)
        for _ in range(min(JS_FETCH_WORKERS, len(self._queue))):
            self._submit_next_bundle()

    def _submit_next_bundle(self):
        if self._stopped or self._next >= len(self._queue):
            return
        url = self._queue[self._next]
        self._next += 1
        self._submitted_bundles += 1
        key = ("script", url, self._max_bytes, True)
        if key not in self._futures:
            future = self._pool.submit(self._fetch_bundle, url)
            self._futures[key] = future

    def _fetch_bundle(self, url):
        if self._stopped:
            raise BudgetExhausted("js prefetch stopped")
        try:
            result = _fetch_meta(self._inner, url, kind="script",
                                 max_bytes=self._max_bytes)
        except BudgetExhausted:
            # No more target traffic once the budget is spent, even
            # from already-queued prefetch futures.
            self._stopped = True
            raise
        self.bundles_done += 1
        if self._on_bundle_done is not None:
            try:
                self._on_bundle_done(self.bundles_done, len(self._queue))
            except Exception:
                pass
        # Source map for this bundle: submit now, in parallel with
        # the stage analysing this bundle, instead of serially
        # after the analysis. Same no-auth read the stage would do.
        try:
            body = result[0][3]
            status = result[0][0]
            if status < 400 and body:
                from .checks import source_map_url

                map_url, _declared = source_map_url(url, body)
                # Declared maps are always probed and prefetched in
                # parallel. Conventional (undeclared) .map probes
                # are decided by the stage sequentially, deduplicated
                # per unique bundle content+filename (v1.17), so the
                # prefetcher must not fire them ahead of that decision.
                if _declared and map_url and map_url != "data:" \
                        and not self._stopped \
                        and map_url not in self._skip_maps:
                    key = ("probe", map_url, 2_000_000, False)
                    if key not in self._futures:
                        self._futures[key] = self._pool.submit(
                            _fetch_noauth, self._inner, map_url,
                            max_bytes=2_000_000)
        except Exception:
            pass  # map prefetch is an optimisation, never a failure
        return result

    def fetch_response(self, url, *, kind="probe", max_bytes=None,
                       timeout_s=None, auth=True, extra_headers=None,
                       method="GET"):
        if method.upper() != "GET":
            raise ValueError("js prefetch fetcher only sends GET")
        key = (kind, url, max_bytes or 0, bool(auth))
        # Bundle keys were registered with the stage's exact limit.
        if kind == "script" and key not in self._futures:
            key = ("script", url, self._max_bytes, True)
        future = self._futures.pop(key, None)
        if future is not None:
            try:
                (status, headers, ctype, body), response = future.result()
            finally:
                if kind == "script":
                    self._submit_next_bundle()
            return _PrefetchedResponse(status, headers, ctype, body,
                                       response)
        if not auth:
            (status, headers, ctype, body), response = _fetch_noauth(
                self._inner, url, max_bytes=max_bytes or 0)
        else:
            (status, headers, ctype, body), response = _fetch_meta(
                self._inner, url, kind=kind, max_bytes=max_bytes or 0)
        return _PrefetchedResponse(status, headers, ctype, body, response)

    def close(self):
        self._stopped = True
        self._pool.shutdown(wait=False, cancel_futures=True)


class _PrefetchedResponse:
    """Response shim: tuple + truncation metadata, like http.Response."""

    def __init__(self, status, headers, content_type, body, inner):
        self.status_code = status
        self.headers = headers or {}
        self.content_type = content_type or ""
        self.body = body or ""
        self.truncated = bool(getattr(inner, "truncated", False))
        self.bytes = int(getattr(inner, "bytes", 0) or 0) or len(
            self.body.encode("utf-8", errors="replace"))
        self.max_bytes = int(getattr(inner, "max_bytes", 0) or 0)

    def as_tuple(self):
        return (self.status_code, self.headers, self.content_type,
                self.body)


def _analyse_bundle(cache: dict, body: str, *, url: str, host: str,
                    endpoint_host: str, scheme: str,
                    candidate_limit: int) -> tuple[dict, bool]:
    """Deterministic bundle analysis, cached by content hash.

    The same bundle served from many hosts (shared vendor chunks
    across 20 subdomains) was regex-scanned end to end every time.
    Identical bytes + identical filename (filename versions are
    evidence) analyse once; a hit is deep-copied and re-attributed
    to this bundle's own host/file, so per-host secrets, endpoints,
    weaknesses, versions and candidates are exactly what a fresh
    scan would have produced. Returns (analysis, cache_hit).
    """
    import copy as _copy

    from .normalize import endpoint_key as _endpoint_key
    from .state import new_id as _new_id

    digest = hashlib.sha256(
        body.encode("utf-8", errors="replace")).hexdigest()
    key = (digest, url.rsplit("/", 1)[-1])
    cached = cache.get(key)
    if cached is None:
        analysis = {
            "host": host, "endpoint_host": endpoint_host,
            "secrets": scan_bundle(body, url=url, host=host),
            "endpoints": from_js(body, host=endpoint_host, file=url,
                                 scheme=scheme),
            "routes": extract_js_routes(body),
            "backend": extract_backend_info(body),
            "weaknesses": find_weaknesses(body, host=host, file=url),
            "review": find_js_review_candidates(body, host=host,
                                                file=url),
            "versions": extract_versions(body, url=url),
            "version_candidates": version_candidates(
                body, host=host, file=url, known=set()),
            "candidates": find_candidates(
                body, host=host, file=url,
                limit=max(candidate_limit, 1)),
        }
        cache[key] = analysis
        return analysis, False

    analysis = _copy.deepcopy(cached)
    for secret in analysis["secrets"]:
        secret.id = _new_id("sec")
        secret.host = host
        secret.file = url
    for endpoint in analysis["endpoints"]:
        # Relative endpoints were keyed to the first bundle's host;
        # re-key them to this host. Absolute external endpoints keep
        # their real host - only the evidence ref moves.
        if endpoint.host == cached["endpoint_host"] \
                and endpoint.origin == "in_scope":
            endpoint.host = endpoint_host
            endpoint.raw_urls = [
                f"{scheme}://{endpoint_host}"
                + (urlsplit(u).path or "/")
                + (f"?{urlsplit(u).query}" if urlsplit(u).query else "")
                for u in endpoint.raw_urls]
            endpoint.key = _endpoint_key(
                endpoint.raw_urls[0] if endpoint.raw_urls else "",
                endpoint.method)
        endpoint.source_refs = [
            url + (ref[ref.index("#"):] if "#" in ref else "")
            for ref in endpoint.source_refs]
        for indicator in endpoint.indicators:
            if "#" in indicator.ref:
                indicator.ref = url + indicator.ref[
                    indicator.ref.index("#"):]
            indicator.id = _new_id("ind")
    for weakness in analysis["weaknesses"]:
        weakness.id = _new_id("jsw")
        weakness.host = host
        weakness.file = url
    for candidate in analysis["review"]:
        candidate.id = _new_id("jsr")
        candidate.host = host
        candidate.file = url
    for candidate in analysis["version_candidates"]:
        candidate.id = _new_id("ver")
        candidate.host = host
        candidate.file = url
    for candidate in analysis["candidates"]:
        candidate.id = _new_id("cand")
        candidate.host = host
        candidate.file = url
    for version in analysis["versions"]:
        if version.evidence_ref.startswith("http"):
            version.evidence_ref = url
    analysis["host"] = host
    analysis["endpoint_host"] = endpoint_host
    return analysis, True


class JsAnalysisStage:
    name = PipelineStage.JS_ANALYSIS
    touches_target = True
    outputs = ArtifactKind.SECRETS

    @staticmethod
    def _repair_corrupt_state(ctx: StageContext, notes: list[str]) -> None:
        """Sweep already-collected URLs for corrupt nested paths.

        Ingest repairs new rows, but a resumed/older state can still
        hold ``/ar/ads/static/chunks/static/chunks/x.js`` rows. Rekey
        them to the origin-root asset URL (merging duplicates), drop
        the corrupt DB row, and record the count - a corrupt URL is
        never fetched, inventoried, or counted as a real URL.
        """
        state = ctx.state
        repaired = 0
        for table, upsert in (
                (state.pages, ctx.store.upsert_page),
                (state.js_assets, ctx.store.upsert_js_asset),
                (state.files, ctx.store.upsert_file)):
            for url in list(table):
                fixed, bad = repair_url(url)
                if not bad:
                    continue
                repaired += 1
                record = table.pop(url)
                try:
                    ctx.store.delete_url_rows(url)
                except Exception:
                    pass
                if fixed not in table:
                    record.url = fixed
                    table[fixed] = record
                    upsert(record)
        if repaired:
            notes.append(
                f"corrupt URL repair: {repaired} nested URL(s) in "
                "collected state repaired to origin-root asset path "
                "(not counted as distinct URLs)")

    @staticmethod
    def _harvest_js(ctx: StageContext, notes: list[str]) -> None:
        """JS bundles must not be zero just because katana died.

        Harvest script URLs deterministically from each proven-alive
        host's homepage plus a bounded set of already-collected
        pages (robots/sitemap/partial crawl). Exact duplicates only
        are dropped; every distinct bundle URL is kept.
        """
        state = ctx.state
        added = 0
        _cache_hits_before = _html_cache(ctx).hits
        # Collect first, fetch in parallel, apply in the original
        # order. The sequential version refetched seed+seeded pages
        # host by host (and every collected page when katana found
        # no JS) - a silent serial loop inside js_analysis that
        # looked like a hang on the live run. Exact-duplicate page
        # URLs are fetched once.
        jobs: list[tuple[str, str]] = []
        for host in sorted(state.hosts.values(), key=lambda h: h.host):
            if host.state not in (AssetState.ALIVE, AssetState.CHALLENGED):
                continue
            seed = ((host.http.final_url or host.http.url)
                    if host.http and (host.http.final_url or host.http.url)
                    else f"https://{host.host}/")
            host_pages = [p for p in state.pages.values()
                          if p.host == host.host and p.url != seed]
            host_pages.sort(key=lambda p: (p.source != "seeded", p.url))
            if any(a.host == host.host for a in state.js_assets.values()):
                # Katana already delivered this host's JS (-jc rows
                # bucketed by suffix/content-type). Re-fetching every
                # crawled page body at the governed rate was the 97s
                # js_analysis on the live run, for bundles already
                # known. Seed + seeded pages only; the full harvest
                # below is the katana-died fallback.
                host_pages = [p for p in host_pages if p.source == "seeded"]
            pages = [seed] + [p.url for p in host_pages]
            jobs.extend((host.host, page_url) for page_url in pages)
        console = getattr(ctx, "console", None)
        if jobs and console is not None:
            console.progress(
                "js_analysis", 0, len(jobs),
                f"harvesting JS links from {len(jobs)} page(s) "
                f"({JS_FETCH_WORKERS} parallel fetches)")
            console.set_heartbeat_detail(
                f"js harvest: 0/{len(jobs)} pages fetched")
        fetched: dict[str, tuple] = {}
        unique_urls = list(dict.fromkeys(url for _h, url in jobs))

        def _harvest_fetch(page_url):
            try:
                # Shared HTML cache: pages crawl already read (seed/
                # seeded/homepage/builtin) are not downloaded again;
                # extracted links are reused. Misses fetch once and
                # populate the cache for the API stage.
                features, _body, _resp, _hit = _fetch_html(
                    ctx, page_url, kind="probe", max_bytes=500_000)
                return page_url, features, None
            except BaseException as exc:
                return page_url, None, exc

        if unique_urls:
            from concurrent.futures import ThreadPoolExecutor

            done = 0
            # Chunked so page bodies in memory stay bounded.
            for start in range(0, len(unique_urls), 32):
                chunk = unique_urls[start:start + 32]
                with ThreadPoolExecutor(
                        max_workers=min(JS_FETCH_WORKERS,
                                        len(chunk))) as pool:
                    for page_url, result, exc in pool.map(
                            _harvest_fetch, chunk):
                        fetched[page_url] = (result, exc)
                        done += 1
                if console is not None:
                    console.progress(
                        "js_analysis", done, len(unique_urls),
                        "harvest pages fetched")
                    console.set_heartbeat_detail(
                        f"js harvest: {done}/{len(unique_urls)} "
                        "pages fetched")
        for host_name, page_url in jobs:
            result, exc = fetched.get(page_url, (None, None))
            if exc is not None:
                if isinstance(exc, BudgetExhausted):
                    raise exc
                continue
            if result is None:
                continue
            if result.status >= 400 or not result.body_bytes:
                continue
            for link in result.links:
                if not is_js_url(link) or link in state.js_assets:
                    continue
                if ctx.gate is not None and not ctx.gate.check(link).allowed:
                    continue
                state.js_assets[link] = js_record(link, host=host_name)
                ctx.store.upsert_js_asset(state.js_assets[link])
                added += 1
        if added:
            notes.append(f"js harvest: {added} bundle(s) collected from "
                         "homepages/collected pages (independent of katana)")
        _cache_hits = _html_cache(ctx).hits - _cache_hits_before
        if _cache_hits:
            notes.append(
                f"html cache: js harvest reused {_cache_hits} page(s) "
                "already fetched by crawl (no re-download)")

    def run(self, ctx: StageContext) -> Artifact:
        state = ctx.state
        notes: list[str] = []
        endpoints: list[Endpoint] = []
        found_secrets = []
        if ctx.fetcher is None:
            return Artifact.of(ArtifactKind.SECRETS, PipelineStage.JS_ANALYSIS, [],
                               ["no fetcher configured: JS was not read"])
        self._repair_corrupt_state(ctx, notes)
        self._harvest_js(ctx, notes)
        per_host: dict[str, int] = {}
        # Boundary validation: only bundles actually collected from a
        # proven host are fetched. A stale/wrong asset row must not
        # send the stage to a dead or out-of-scope URL.
        skipped_assets = 0
        # After-crawl duplicate filter (operator requirement): a
        # duplicate host's bundle with the same path as the canonical
        # host's is the same file - analysed once, counted once.
        # A bundle path only on the duplicate host is distinct and kept.
        _canon_paths = {
            (a.host, urlsplit(u).path)
            for u, a in state.js_assets.items()}
        _dup_bundles = 0
        # Parallel lookahead fetching (see _JsPrefetchFetcher): only
        # bundles the loop below will actually fetch are registered,
        # in the loop's own order. Analysis/apply stays sequential.
        _eligible_urls = []
        for _u, _a in sorted(state.js_assets.items()):
            _canon = state.duplicate_hosts.get(_a.host)
            if _canon and (_canon, urlsplit(_u).path) in _canon_paths:
                continue
            if _a.fetched:
                continue
            _owner = state.hosts.get(_a.host)
            if _owner is not None and _owner.state not in (
                    AssetState.ALIVE, AssetState.CHALLENGED):
                continue
            if ctx.gate is not None and not ctx.gate.check(_u).allowed:
                continue
            _eligible_urls.append(_u)
        _console = getattr(ctx, "console", None)
        _total_bundles = len(_eligible_urls)
        if _console is not None and _total_bundles:
            _console.progress(
                "js_analysis", 0, _total_bundles,
                f"JS bundles to read ({JS_FETCH_WORKERS} parallel "
                "fetches, analysis in order)")
            _console.set_heartbeat_detail(
                f"js_analysis: 0/{_total_bundles} bundles fetched, "
                f"0/{_total_bundles} analysed")

        def _bundle_done(done_count, total_count):
            if _console is not None:
                _console.set_heartbeat_detail(
                    f"js_analysis: {done_count}/{total_count} bundles "
                    f"fetched, {sum(per_host.values())}/{total_count} "
                    "analysed")

        _real_fetcher = ctx.fetcher
        _prefetcher = _JsPrefetchFetcher(
            _real_fetcher, _eligible_urls,
            max_bytes=state.profile.js_max_bytes,
            skip_map_urls={
                c.target for c in state.security_checks
                if c.kind in ("source_map_exposed", "source_map_absent")},
            on_bundle_done=_bundle_done)
        ctx.fetcher = _prefetcher
        _analysis_cache: dict[tuple, dict] = {}
        _cache_hits = 0
        _processed = 0
        # Conventional .map dedup (v1.17): (bundle sha256, filename)
        # -> (first bundle url, first map url). Declared maps bypass
        # this entirely and are always probed.
        _conventional_maps: dict[tuple, tuple] = {}
        _map_deduped = 0
        for url, asset in sorted(state.js_assets.items()):
            _canon = state.duplicate_hosts.get(asset.host)
            if _canon and (_canon, urlsplit(url).path) in _canon_paths:
                _dup_bundles += 1
                asset.fetched = True
                asset.error = f"duplicate of {_canon} bundle, analysed once"
                ctx.store.upsert_js_asset(asset)
                continue
            if asset.fetched:
                continue
            owner = state.hosts.get(asset.host)
            if owner is not None and owner.state not in (
                    AssetState.ALIVE, AssetState.CHALLENGED):
                skipped_assets += 1
                continue
            if ctx.gate is not None and not ctx.gate.check(url).allowed:
                skipped_assets += 1
                continue
            # No bundle cap: EVERY bundle is read. The old code broke out of
            # the loop when the per-host cap was hit, so bundles after the
            # cap were never even attempted — a silent loss, not a limit.
            # The caps that remain are on the AI adjudication queue
            # (candidates), never on reading the file itself.
            try:
                (status, _headers, content_type, body), _response = _fetch_meta(
                    ctx.fetcher, url, kind="script", max_bytes=state.profile.js_max_bytes
                )
            except Exception as exc:
                asset.error = f"{type(exc).__name__}: {exc}"
                ctx.store.upsert_js_asset(asset)
                notes.append(f"{url}: fetch failed ({asset.error})")
                continue
            asset.fetched = True
            asset.max_bytes = state.profile.js_max_bytes
            asset.truncated = bool(getattr(_response, "truncated", False)) or (
                _response is None
                and len(body.encode("utf-8", errors="replace")) >= state.profile.js_max_bytes)
            asset.bytes = len(body.encode("utf-8", errors="replace"))
            asset.sha256 = hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest()
            ctx.store.upsert_js_asset(asset)
            per_host[asset.host] = per_host.get(asset.host, 0) + 1
            _processed += 1
            if _console is not None and _total_bundles:
                _console.progress(
                    "js_analysis", _processed, _total_bundles,
                    f"JS bundles analysed ({asset.host})")
                _console.set_heartbeat_detail(
                    f"js_analysis: {_prefetcher.bundles_done}/"
                    f"{_total_bundles} bundles fetched, "
                    f"{_processed}/{_total_bundles} analysed, "
                    f"{len(found_secrets)} secrets, "
                    f"{len(endpoints)} endpoints so far")
            if status >= 400 or not body:
                notes.append(f"{url}: status {status}, nothing to scan")
                continue
            _analysis, _hit = _analyse_bundle(
                _analysis_cache, body, url=url, host=asset.host,
                # Duplicate host (same content as canonical): its
                # endpoints are the canonical host's, counted once -
                # while genuinely different hosts keep distinct
                # endpoint identity.
                endpoint_host=state.duplicate_hosts.get(
                    asset.host, asset.host),
                scheme=urlsplit(url).scheme or "https",
                candidate_limit=state.profile.max_js_candidates_per_host)
            if _hit:
                _cache_hits += 1
            found_secrets.extend(_analysis["secrets"])
            endpoints.extend(_analysis["endpoints"])
            if asset.truncated:
                notes.append(
                    f"{url}: bundle truncated at the {state.profile.js_max_bytes}-byte "
                    f"read limit ({asset.bytes} bytes read) - JS analysis is "
                    "partial for this bundle, recorded not silent")
            # Page routes that exist only inside JS (what -jsl/jsluice
            # surfaced for katana): record them as pages so dropping
            # -jsl for memory does not lose JS-only sections.
            owner_host = state.hosts.get(asset.host)
            scheme = "https"
            if owner_host is not None and owner_host.http and owner_host.http.url:
                scheme = owner_host.http.url.split("://", 1)[0]
            for route in _analysis["routes"]:
                route_url = f"{scheme}://{asset.host}{route}"
                if route_url in state.pages:
                    continue
                if ctx.gate is not None and not ctx.gate.check(route_url).allowed:
                    continue
                state.pages[route_url] = page_record(
                    route_url, host=asset.host, phase=CrawlPhase.SHALLOW,
                    source="js_route", discovered_from=url)
                ctx.store.upsert_page(state.pages[route_url])

            # Deterministic security checks on this bundle: admin
            # dictionary disclosure, auth error / OTP policy signals,
            # and the source-map availability of this discovered
            # bundle (read-only GET, no config credentials).
            try:
                from .checks import (
                    check_admin_dictionary,
                    record_js_auth_otp_signals,
                    record_source_map_deduped,
                    record_source_map_result,
                    source_map_url,
                )

                check_admin_dictionary(
                    state, ctx.store, host=asset.host, source=url,
                    text=body, auth_sent=_auth_configured(ctx))
                record_js_auth_otp_signals(
                    state, ctx.store, host=asset.host, source=url,
                    text=body)
                map_url, declared = source_map_url(url, body)
                already = any(
                    c.kind in ("source_map_exposed", "source_map_absent")
                    and c.target == map_url
                    for c in state.security_checks)
                if map_url == "data:":
                    record_source_map_result(
                        state, ctx.store, host=asset.host,
                        bundle_url=url, map_url=map_url, declared=True,
                        status=200, body="")
                elif not declared and (
                        asset.sha256,
                        url.rsplit("/", 1)[-1].split("?", 1)[0],
                    ) in _conventional_maps:
                    # Identical bundle content+filename already got
                    # its conventional .map probe: no second request,
                    # and this copy is recorded not_checked, never
                    # inferred absent/exposed.
                    _first_bundle, _first_map = _conventional_maps[(
                        asset.sha256,
                        url.rsplit("/", 1)[-1].split("?", 1)[0])]
                    if _first_map != map_url:
                        _map_deduped += 1
                        record_source_map_deduped(
                            state, ctx.store, host=asset.host,
                            bundle_url=url, map_url=map_url,
                            first_bundle_url=_first_bundle,
                            first_map_url=_first_map)
                elif not already and (
                        ctx.gate is None
                        or ctx.gate.check(map_url).allowed):
                    if not declared:
                        _conventional_maps[(
                            asset.sha256,
                            url.rsplit("/", 1)[-1].split("?", 1)[0],
                        )] = (url, map_url)
                    try:
                        (m_status, m_headers, _m_ctype, m_body), m_resp = \
                            _fetch_noauth(ctx.fetcher, map_url,
                                          max_bytes=2_000_000)
                        declared_len = (m_headers or {}).get(
                            "content-length", "")
                        m_size = int(declared_len) \
                            if str(declared_len).isdigit() else int(
                                getattr(m_resp, "bytes", 0) or 0)
                        record_source_map_result(
                            state, ctx.store, host=asset.host,
                            bundle_url=url, map_url=map_url,
                            declared=declared, status=m_status,
                            body=m_body, size=m_size)
                    except BudgetExhausted:
                        raise
                    except Exception:
                        pass  # inconclusive map probe: no invented result
            except BudgetExhausted:
                raise
            except Exception:
                pass  # a check must never kill JS analysis

            # Backend surface + replayable weaknesses: deterministic, every file.
            backend = _analysis["backend"]
            asset.api_bases = backend["api_bases"]
            asset.backend_hosts = backend["backend_hosts"]
            asset.websocket_urls = backend["websocket_urls"]
            ctx.store.upsert_js_asset(asset)
            seen_weak = {(w.kind, w.file.rsplit("/", 1)[-1], w.evidence[:120])
                         for w in state.js_weaknesses}
            for weakness in _analysis["weaknesses"]:
                weak_key = (weakness.kind, weakness.file.rsplit("/", 1)[-1],
                            weakness.evidence[:120])
                if weak_key in seen_weak:
                    continue
                seen_weak.add(weak_key)
                state.js_weaknesses.append(weakness)
                ctx.store.add_js_weakness(weakness)

            # Bounded JS logic review candidates (v1.12): redacted
            # snippets around auth/dynamic/validation logic, exact
            # duplicates dropped, hard total cap. The model sees at
            # most 8 of these in one call (ai.QUOTAS); the rest are
            # recorded unreviewed, never silently asked about later.
            if len(state.js_review_candidates) < MAX_JS_REVIEW_TOTAL:
                seen_snippets = {
                    (c.host, c.file, c.snippet[:160])
                    for c in state.js_review_candidates}
                for candidate in _analysis["review"]:
                    key = (candidate.host, candidate.file,
                           candidate.snippet[:160])
                    if key in seen_snippets:
                        continue
                    seen_snippets.add(key)
                    state.js_review_candidates.append(candidate)
                    if len(state.js_review_candidates) >= MAX_JS_REVIEW_TOTAL:
                        break

            # versions: deterministic first, then only the leftovers become candidates
            versions = _analysis["versions"]
            host = state.hosts.get(asset.host)
            if host is not None:
                known = {(v.name, v.version) for v in host.versions}
                for version in versions:
                    if (version.name, version.version) not in known:
                        host.versions.append(version)
                known_names = {v.name for v in host.versions}
                for candidate in _analysis["version_candidates"]:
                    if candidate.component in known_names:
                        continue
                    if len(state.version_candidates) < MAX_CANDIDATES_TOTAL:
                        state.version_candidates.append(candidate)

            # secret candidates: deterministic selection, the AI only adjudicates
            per_host_candidates = sum(1 for c in state.js_candidates if c.host == asset.host)
            room = min(
                state.profile.max_js_candidates_per_host - per_host_candidates,
                MAX_CANDIDATES_TOTAL - len(state.js_candidates),
            )
            if room > 0:
                state.js_candidates.extend(_analysis["candidates"][:room])
        _prefetcher.close()
        ctx.fetcher = _real_fetcher
        if _cache_hits:
            notes.append(
                f"js content dedup: {_cache_hits} bundle(s) had "
                "identical content (same sha256) to an earlier bundle "
                "and reused its analysis, re-attributed to their own "
                "host/file - analysed once, counted per host")
        if _console is not None and _total_bundles:
            _console.progress(
                "js_analysis", _total_bundles, _total_bundles,
                "JS bundles analysed")
        _seen_secrets = {(x.kind, x.value)
                         for x in state.secrets}
        for secret in found_secrets:
            _k = (secret.kind, secret.value)
            if _k in _seen_secrets:
                continue  # same secret via duplicate host: counted once
            _seen_secrets.add(_k)
            ctx.store.add_secret(secret)
            state.secrets.append(secret)
        merged = merge(endpoints)
        for endpoint in merged:
            state.endpoints[endpoint.key] = endpoint
            ctx.store.upsert_endpoint(endpoint)
        if _dup_bundles:
            notes.append(
                f"js duplicate filter: {_dup_bundles} bundle(s) on "
                "duplicate hosts merged with canonical host, analysed once")
        if _map_deduped:
            notes.append(
                f"source maps: {_map_deduped} conventional .map "
                "probe(s) deduplicated per identical bundle "
                "content+filename (recorded not_checked; declared "
                "sourceMappingURL maps always probed)")
        if skipped_assets:
            notes.append(f"js input validation: {skipped_assets} bundle(s) "
                         "skipped (host not proven alive or out of scope)")
        if not state.js_assets:
            notes.append("js input empty: no bundles collected by crawl, nothing read")
        if found_secrets:
            notes.append(f"{len(found_secrets)} secret-shaped strings in JS")
        if state.version_candidates:
            # Versions the deterministic extraction could not find are
            # recorded as unknown (state.version_candidates) and never
            # guessed: no model is asked, and no version is invented.
            notes.append(
                f"{len(state.version_candidates)} component version(s) unknown "
                "(recorded as unknown, never guessed)"
            )
        if state.js_weaknesses:
            notes.append(f"{len(state.js_weaknesses)} JS weakness pattern(s) recorded with evidence")
        # No per-host bundle cap (the deprecated max_js_per_host
        # setting is ignored with a load-time warning): every
        # collected bundle above was read.
        if state.js_review_candidates:
            notes.append(
                f"{len(state.js_review_candidates)} JS logic review "
                "candidate(s) recorded (redacted snippets; at most 8 "
                "asked about in one AI call)")
        if getattr(ctx, "single_shot", False):
            if state.js_review_candidates:
                notes.append(
                    "AI deferred (single-shot mode): JS logic review "
                    "will be asked once, after correlate")
        else:
            from .actions import DecisionKind
            from .decide import run_decisions

            outcome = run_decisions(
                ctx, [DecisionKind.JS_LOGIC_REVIEW], stage="js_analysis")
            if outcome.calls or outcome.applied:
                notes.append(outcome.summary())
        _read = sum(per_host.values())
        notes.append(
            f"js input: {len(state.js_assets)} bundle(s) collected, "
            f"{_read} read, {len(found_secrets)} secret(s), "
            f"{len(merged)} endpoint(s) from JS")
        return Artifact.of(
            ArtifactKind.SECRETS, PipelineStage.JS_ANALYSIS, found_secrets,
            notes,
            summary=(f"{_read} JS bundles read, {len(found_secrets)} "
                     f"secrets, {len(merged)} endpoints"))


class ApiDiscoveryStage:
    name = PipelineStage.API_DISCOVERY
    touches_target = True
    outputs = ArtifactKind.ENDPOINTS

    @staticmethod
    def _probe_auth_sent(ctx: StageContext) -> bool:
        """Will the probe request carry config auth? (Point 8.)

        The governed client's own auth set is ground truth when present;
        otherwise the config the client was built from decides. This is
        the auth *context* - it never by itself proves a requirement."""
        fetcher = getattr(ctx, "fetcher", None)
        headers = getattr(fetcher, "auth_headers", None)
        if isinstance(headers, dict):
            return bool(headers)
        return bool(CrawlStage._auth_headers(ctx))

    # -- Kiterunner ----------------------------------------------------- #

    def _api_bases(self, state) -> list[str]:
        """Distinct API bases to scan: crawl API URLs, endpoint URLs,
        and JS bundle bases — all discovered, never supplied."""
        urls: list[str] = []
        urls.extend(page.url for page in state.pages.values())
        for endpoint in state.endpoints.values():
            urls.extend(endpoint.raw_urls)
        for asset in state.js_assets.values():
            urls.extend(asset.api_bases)
        # The API is never supplied as input: bases come only from what the
        # crawl (and the JS bundles) already discovered.
        return api_bases_from_urls(urls)

    def _kiterunner_scan(self, ctx: StageContext, base: str, notes: list[str]) -> list[Endpoint]:
        """One `kr scan` of one API base, or [] with a note saying why not.

        The gate is checked before the binary runs: Kiterunner is off
        unless the run's budget allows it (`max_kiterunner_requests > 0`)
        and a wordlist is configured, and the scan's whole estimate
        (wordlist lines x methods) must fit in the remaining budget.
        The estimate is charged in full before running, so the cap is a
        request cap in fact, not just in the note.
        """
        state = ctx.state
        if state.budgets.max_kiterunner_requests <= 0:
            return []
        wordlist = ctx.kiterunner_wordlist() if hasattr(ctx, "kiterunner_wordlist") else ""
        if not wordlist:
            notes.append(f"kiterunner skipped for {base}: no wordlist configured (config.json)")
            return []
        wordlist_path = Path(wordlist)
        if not wordlist_path.exists():
            notes.append(f"kiterunner skipped for {base}: wordlist not found at {wordlist}")
            return []
        config = getattr(ctx, "tool_config", None)
        settings = getattr(config, "kiterunner", None) if config is not None else None
        methods = list(getattr(settings, "methods", None) or ["GET"])
        rate = int(getattr(settings, "rate", 50) or 50)
        try:
            with wordlist_path.open(encoding="utf-8", errors="replace") as handle:
                lines = sum(1 for _ in handle)
        except OSError as exc:
            notes.append(f"kiterunner skipped for {base}: cannot read wordlist ({exc})")
            return []
        estimate = max(1, lines * max(1, len(methods)))
        if estimate > ctx.budget.kiterunner_remaining():
            notes.append(
                f"kiterunner skipped for {base}: {estimate} estimated requests "
                f"exceed the remaining cap ({ctx.budget.kiterunner_remaining()})"
            )
            return []
        try:
            ctx.budget.take_kiterunner(estimate)
        except BudgetExhausted as exc:
            notes.append(f"kiterunner skipped for {base}: {exc}")
            return []
        host = base.split("://", 1)[-1].split("/", 1)[0]
        try:
            from .toolpaths import binary_for

            kr_binary = binary_for(ctx, "kr")
            if not kr_binary:
                notes.append(f"{base}: kiterunner binary not found, skipped")
                return []
            kr_argv = kiterunner_args(base, wordlist, rate=rate, methods=methods)
            kr_argv[0] = kr_binary
            # No hard time limit (operator rule): kr runs as long as
            # it is working. Only a stall - no output and no CPU
            # progress for 10 minutes - stops it, partial kept.
            try:
                result = ctx.tools.run(
                    kr_argv, host=host, timeout_s=CRAWL_TIMEOUT_S,
                    stall_timeout_s=600.0)
            except TypeError:
                result = ctx.tools.run(
                    kr_argv, host=host, timeout_s=CRAWL_TIMEOUT_S)
        except BudgetExhausted:
            raise
        except Exception as exc:
            notes.append(f"{base}: kiterunner failed ({type(exc).__name__}: {exc})")
            return []
        if result.exit_code != 0 and not getattr(result, "stdout_path", None):
            notes.append(f"{base}: kiterunner exited {result.exit_code}, no endpoints from it")
            return []
        from .recon import read_stdout_text

        text = read_stdout_text(getattr(result, "stdout_path", None))
        found = parse_kiterunner_output(text)
        if result.exit_code != 0:
            notes.append(
                f"{base}: kiterunner stopped ({getattr(result, 'note', '') or result.exit_code}); "
                f"kept {len(found)} endpoint(s) from partial output")
        if found:
            notes.append(f"{base}: kiterunner found {len(found)} endpoint(s) ({estimate} requests charged)")
        return found

    def run(self, ctx: StageContext) -> Artifact:
        state = ctx.state
        notes: list[str] = []
        collected: list[Endpoint] = list(state.endpoints.values())

        # Every discovered API base, classified one way: in-scope bases
        # may be worked on; external/unknown bases are documented only.
        bases = self._api_bases(state)
        if bases:
            by_class: dict[str, list[str]] = {}
            for base in bases:
                by_class.setdefault(classify_api_base(
                    base, state.scope.allowed_domains,
                    scope_only=bool(state.scope.scope_only),
                    apex_host=state.scope.apex_host), []).append(base)
            notes.append(
                "api bases classified: " + ", ".join(
                    f"{len(v)} {k}" for k, v in sorted(by_class.items()))
                + ("; external/unknown bases documented only, never "
                   "actively probed/scanned"
                   if any(k != "in_scope" for k in by_class) else ""))

        # 1. what the crawl/pre-crawl already saw: API-shaped paths are
        #    endpoint candidates even when katana died before recording
        #    a content type (sitemap/robots/partial rows have none).
        for page in state.pages.values():
            if ("json" not in (page.content_type or "")
                    and not looks_like_api(page.url)):
                continue
            observed = from_observation(
                host=page.host, url=page.url, method="GET",
                status_code=page.status_code, content_type=page.content_type,
            )
            if observed:
                collected.append(observed)

        # 2. HTML forms on crawled pages. Every collected page is
        #    read (max_form_pages_per_host=0 default; an explicit
        #    positive cap is the operator's choice, recorded by the
        #    selection itself) - the saving is reuse, not a cap:
        #    pages crawl/JS already fetched come from the shared
        #    HTML cache as extracted forms/links/config signals,
        #    with no re-download and no page-budget charge.
        html_forms: list[tuple[list, str, str]] = []
        html_spec_hosts: set[str] = set()
        discovered_spec_urls: dict[str, list[str]] = {}
        if ctx.fetcher is not None:
            per_host: dict[str, int] = {}
            form_pages = []
            for page in sorted(state.pages.values(),
                               key=lambda p: (p.source != "seeded", p.url)):
                if page.content_type and "html" not in page.content_type:
                    continue
                if (state.profile.max_form_pages_per_host > 0
                        and per_host.get(page.host, 0)
                        >= state.profile.max_form_pages_per_host):
                    continue
                per_host[page.host] = per_host.get(page.host, 0) + 1
                form_pages.append(page)
            # Parallel fetch, sequential apply in page order.
            from concurrent.futures import ThreadPoolExecutor

            _cache_hits_before = _html_cache(ctx).hits

            def _form_fetch(page):
                try:
                    features, _body, _resp, _hit = _fetch_html(
                        ctx, page.url, kind="page", max_bytes=500_000)
                    return page, features, ""
                except BudgetExhausted:
                    return page, None, "budget"
                except Exception:
                    return page, None, "error"

            fetched: dict[str, tuple] = {}
            if form_pages:
                with ThreadPoolExecutor(
                        max_workers=min(10, len(form_pages))) as pool:
                    for page, features, error in pool.map(
                            _form_fetch, form_pages):
                        fetched[page.url] = (features, error)
            budget_hit = False
            for page in form_pages:
                features, error = fetched.get(page.url, (None, "error"))
                if error == "budget":
                    budget_hit = True
                    continue
                if error or features is None or features.status >= 400 \
                        or not features.body_bytes:
                    continue
                if features.has_form:
                    html_forms.append((features.forms, page.host, page.url))
                if features.spec_signal:
                    html_spec_hosts.add(page.host.split(":")[0].lower())
                for spec_url in features.spec_urls:
                    host_key = (urlsplit(spec_url).hostname or "").lower()
                    if host_key:
                        discovered_spec_urls.setdefault(
                            host_key, [])
                        if spec_url not in discovered_spec_urls[host_key]:
                            discovered_spec_urls[host_key].append(spec_url)
                collected.extend(from_forms(
                    features.forms, host=page.host, page_url=page.url))
            if budget_hit:
                notes.append("page budget reached while looking for forms")
            _cache_hits = _html_cache(ctx).hits - _cache_hits_before
            if _cache_hits:
                notes.append(
                    f"html cache: api form read reused {_cache_hits} "
                    "page(s) already fetched by crawl/js (no "
                    "re-download); every collected form page still read")

        # 3. Each API host's own spec document. Separate spec budget
        #    (v1.17): spec attempts are charged to max_spec_probes,
        #    never to the endpoint-probe budget, so discovering no
        #    spec anywhere cannot starve probing of endpoints that
        #    were actually discovered. Order: discovered spec URLs
        #    + the 3 common paths for every host first; the remaining
        #    paths only for hosts with an HTML/JS spec signal.
        spec_found: dict[str, str] = {}
        spec_docs: list[tuple[dict, str, str]] = []
        if ctx.fetcher is not None:
            # Boundary validation: spec probes only to hosts proven
            # answering, plus endpoint hosts actually discovered in
            # crawl/JS. Probing every enumerated name (NXDOMAIN,
            # filtered, wildcard) is unvalidated input downstream.
            answering = {h.host for h in state.hosts.values()
                         if h.state in (AssetState.ALIVE, AssetState.HTTP_ERROR,
                                        AssetState.CHALLENGED)}
            api_hosts = sorted({e.host for e in collected} | answering)
            excluded_hosts = sorted(set(state.hosts) - answering
                                    - {e.host for e in collected})
            if excluded_hosts:
                notes.append(
                    f"api input validation: spec discovery skipped "
                    f"{len(excluded_hosts)} non-answering hosts "
                    f"({', '.join(excluded_hosts[:8])})")
            # Uniform API scope classification (phase-1 audit, point 4):
            # external/unknown API hosts are documented from what was
            # already collected, never actively probed - in every mode,
            # not only scope-only.
            documented_only = [h for h in api_hosts
                               if _api_scope_class(h, state) != "in_scope"]
            if documented_only:
                notes.append(
                    "api scope: spec discovery skipped for "
                    f"{len(documented_only)} external/unknown API host(s) "
                    f"({', '.join(documented_only[:8])}) - documented only, "
                    "never actively probed")
            api_hosts = [h for h in api_hosts
                         if _api_scope_class(h, state) == "in_scope"]
            cap = state.budgets.max_api_hosts
            if len(api_hosts) > cap:
                notes.append(
                    f"spec discovery capped at {cap} hosts: "
                    f"{len(api_hosts) - cap} host(s) deferred, not asked "
                    "for a spec (discovered endpoints on them are kept)")
                api_hosts = api_hosts[:cap]

            # HTML/JS spec signal per host: cached HTML config
            # signals, form-page signals, discovered spec links,
            # crawled page URLs, endpoint URLs/refs from JS, and JS
            # backend bases naming a spec.
            from .htmlcache import has_spec_signal
            signal_hosts: set[str] = set(html_spec_hosts)
            signal_hosts |= _html_cache(ctx).spec_signal_hosts()
            signal_hosts |= set(discovered_spec_urls)
            for page in state.pages.values():
                if has_spec_signal(page.url):
                    signal_hosts.add(page.host.split(":")[0].lower())
            for endpoint in collected:
                refs = list(endpoint.raw_urls) + list(endpoint.source_refs)
                if any(has_spec_signal(ref) for ref in refs):
                    signal_hosts.add(endpoint.host.split(":")[0].lower())
            for asset in state.js_assets.values():
                if any(has_spec_signal(base)
                       for base in (asset.api_bases or [])):
                    signal_hosts.add(asset.host.split(":")[0].lower())

            per_host_limit = max(0, state.profile.max_spec_probes_per_host)
            spec_cap = max(0, int(state.budgets.max_spec_probes))
            attempts: dict[str, int] = {}
            tried: dict[str, set[str]] = {}
            spec_attempts = 0
            deferred: list[str] = []

            def _try_spec(host: str, spec_url: str) -> bool:
                """One spec attempt; True when a spec was found."""
                nonlocal spec_attempts
                if host in spec_found:
                    return True
                if spec_url in tried.setdefault(host, set()):
                    return False
                if attempts.get(host, 0) >= per_host_limit:
                    return False
                # Separate budget, enforced locally as well as in
                # the governed client, so test doubles that do not
                # charge still cannot exceed the spec cap.
                budget_left = spec_cap - spec_attempts
                try:
                    budget_left = min(
                        budget_left, ctx.budget.spec_probes_remaining())
                except Exception:
                    pass
                if budget_left <= 0:
                    deferred.append(f"{host} {spec_url}")
                    return False
                tried[host].add(spec_url)
                attempts[host] = attempts.get(host, 0) + 1
                spec_attempts += 1
                try:
                    (status, _headers, ctype, body), _resp = _fetch_meta(
                        ctx.fetcher, spec_url, kind="spec",
                        max_bytes=1_000_000)
                except BudgetExhausted:
                    deferred.append(f"{host} {spec_url}")
                    return False
                except Exception:
                    return False
                trunc_note = _truncation_note(spec_url, _resp, body, 1_000_000)
                if trunc_note:
                    notes.append(trunc_note + " (spec document partial)")
                if status >= 400 or "json" not in ctype.lower():
                    return False
                try:
                    doc = json.loads(body[:1_000_000])
                except ValueError:
                    if trunc_note:
                        notes.append(
                            f"{spec_url}: spec did not parse - the "
                            "truncated read is the likely cause, recorded")
                    return False
                if not isinstance(doc, dict) or "paths" not in doc:
                    return False
                spec_endpoints = from_openapi(doc, host=host, spec_url=spec_url)
                spec_docs.append((doc, host, spec_url))
                if spec_endpoints:
                    collected.extend(spec_endpoints)
                    spec_found[host] = spec_url
                    notes.append(
                        f"{host}: spec at {spec_url} with "
                        f"{len(spec_endpoints)} operations")
                    return True
                return False

            if per_host_limit > 0 and api_hosts:
                # Pass 1: discovered spec URLs, then 3 common paths.
                for host in api_hosts:
                    base = f"{_scheme_for(state, host)}://{host}"
                    # At most 3 discovered spec URLs before the
                    # common paths, so a page full of spec links
                    # cannot crowd out the common locations; the
                    # rest are tried in the signal pass below.
                    candidates = list(discovered_spec_urls.get(
                        host.split(":")[0].lower(), []))[:3]
                    for url in spec_probe_urls(
                            base, limit=len(COMMON_SPEC_PATHS),
                            paths=COMMON_SPEC_PATHS):
                        if url not in candidates:
                            candidates.append(url)
                    for spec_url in candidates:
                        if _try_spec(host, spec_url):
                            break
                # Pass 2: remaining paths, signalled hosts only.
                signalled = [
                    h for h in api_hosts
                    if h not in spec_found
                    and h.split(":")[0].lower() in signal_hosts]
                for host in signalled:
                    base = f"{_scheme_for(state, host)}://{host}"
                    extra = list(discovered_spec_urls.get(
                        host.split(":")[0].lower(), []))[3:]
                    extra += spec_probe_urls(
                        base, limit=len(SIGNAL_SPEC_PATHS),
                        paths=SIGNAL_SPEC_PATHS)
                    for spec_url in extra:
                        if _try_spec(host, spec_url):
                            break
                notes.append(
                    f"spec discovery: {spec_attempts} spec attempt(s) "
                    f"on the separate spec budget (cap {spec_cap}); "
                    f"{len(signalled)} host(s) had an HTML/JS spec "
                    "signal for the non-common paths; endpoint-probe "
                    f"budget untouched by spec discovery "
                    f"({state.budgets.max_api_probes} probes reserved "
                    "for discovered endpoints)")
                if deferred:
                    notes.append(
                        "spec discovery deferred by spec budget: "
                        f"{len(deferred)} attempt(s) not made "
                        f"({', '.join(deferred[:8])}"
                        + (", ..." if len(deferred) > 8 else "")
                        + "); discovered endpoints are kept and keep "
                          "their full endpoint-probe budget")

        # 3b. Kiterunner: for each distinct API base the crawl found, scan
        #     it and extract endpoints. This is the katana -> API path ->
        #     Kiterunner step:
        #     a base only exists because the crawl (or a JS bundle) saw it.
        #     Off by default: no budget, no wordlist, no scan.
        if ctx.tools is not None:
            for base in self._api_bases(state):
                base_class = classify_api_base(
                    base, state.scope.allowed_domains,
                    scope_only=bool(state.scope.scope_only),
                    apex_host=state.scope.apex_host)
                if base_class != "in_scope":
                    notes.append(
                        f"kiterunner skipped for {base}: API base is "
                        f"{base_class} - documented only, never scanned")
                    continue
                collected.extend(self._kiterunner_scan(ctx, base, notes))

        # Duplicate hosts (identical content to a canonical host): their
        # endpoints are the canonical host's, counted once.  Genuinely
        # different hosts keep distinct scheme+host+port identity.
        if state.duplicate_hosts:
            from urllib.parse import urlunsplit

            for endpoint in collected:
                canonical = state.duplicate_hosts.get(endpoint.host)
                if not canonical:
                    continue
                endpoint.host = canonical
                rewritten = []
                for raw in endpoint.raw_urls:
                    parts = urlsplit(raw)
                    if parts.hostname:
                        netloc = canonical
                        if parts.port and ":" not in canonical.rsplit("]", 1)[-1]:
                            netloc = f"{canonical}:{parts.port}"
                        raw = urlunsplit((parts.scheme, netloc, parts.path,
                                          parts.query, parts.fragment))
                    rewritten.append(raw)
                endpoint.raw_urls = rewritten
        # 4. one read-only probe per endpoint, only when the operator asked for it
        # Point 8: probe execution, auth context and auth evidence are
        # recorded separately, from what actually happened - never from
        # config. A 2xx that carried config auth is authenticated_success,
        # not "public"; active_tested below counts real probes only.
        merged = merge(collected)
        probe_observations: list[tuple] = []
        if state.profile.api_active and ctx.fetcher is not None:
            auth_sent = self._probe_auth_sent(ctx)
            probed = 0
            failed = 0
            budget_hit = False
            for endpoint in merged:
                if budget_hit:
                    endpoint.probe_status = "not_probed_budget"
                    endpoint.notes.append(
                        "not probed: probe budget reached before this endpoint")
                    continue
                endpoint_class = _api_scope_class(endpoint.host, state)
                if endpoint_class != "in_scope":
                    endpoint.origin = endpoint_class
                    endpoint.probe_status = "not_probed_external"
                    endpoint.notes.append(
                        f"not probed: API host is {endpoint_class} - "
                        "documented only, never actively probed")
                    continue
                plan = probe_plan(
                    endpoint,
                    base_url=f"{_scheme_for(state, endpoint.host)}://{endpoint.host}",
                    methods=state.profile.api_probe_methods,
                )
                if plan is None:
                    endpoint.probe_status = "not_probed_no_concrete_url"
                    endpoint.notes.append(
                        "not probed: dynamic candidate, write method or "
                        "no concrete URL"
                        if endpoint.dynamic_candidate else
                        "not probed: write method or no concrete URL")
                    continue
                # An explicit port in the known URL pins its scheme:
                # rewriting http://host:37593 to https broke every
                # fixture/local probe (and the failure was then masked
                # by spec-declared auth). Only scheme-less-port URLs
                # take the scheme that answered for the host.
                if not urlsplit(plan.url).port:
                    plan = type(plan)(
                        _with_scheme(plan.url, _scheme_for(state, endpoint.host)),
                        plan.method, plan.reason)
                try:
                    (status, headers, ctype, body), _resp = _fetch_meta(
                        ctx.fetcher, plan.url, kind="api", max_bytes=200_000,
                        method=plan.method,
                    )
                except BudgetExhausted:
                    budget_hit = True
                    endpoint.probe_status = "not_probed_budget"
                    endpoint.notes.append(
                        "not probed: probe budget reached before this endpoint")
                    notes.append("probe budget reached, remaining endpoints documented only")
                    continue
                except Exception as exc:
                    failed += 1
                    endpoint.probe_status = "failed"
                    endpoint.auth_context = (
                        "authenticated" if auth_sent else "unauthenticated")
                    endpoint.auth_evidence = "unknown"
                    endpoint.notes.append(f"probe failed: {type(exc).__name__}")
                    continue
                trunc_note = _truncation_note(plan.url, _resp, body, 200_000)
                if trunc_note:
                    endpoint.notes.append(trunc_note)
                chain = tuple(getattr(_resp, "redirect_chain", ()) or ())
                effective_auth_sent: bool | None = auth_sent
                if auth_sent and any(
                        (hop or {}).get("auth_stripped") for hop in chain):
                    # Auth was stripped mid-chain: the final answer is
                    # neither clean authenticated nor unauthenticated
                    # evidence for this endpoint.
                    effective_auth_sent = None
                    endpoint.notes.append(
                        "auth stripped on a redirect hop: auth evidence "
                        "for the final response is unknown")
                declared = endpoint.auth
                evidence, shape, methods = classify_probe(
                    status_code=status, headers=headers, content_type=ctype,
                    body=body, auth_sent=effective_auth_sent,
                    redirect_chain=chain,
                )
                endpoint.probe_status = "probed"
                endpoint.auth_evidence = evidence
                endpoint.auth_context = shape["auth_context"]
                endpoint.auth = auth_requirement(evidence, declared)
                if declared and declared != endpoint.auth:
                    endpoint.response_shape.setdefault("spec_auth", declared)
                endpoint.response_shape.update(shape)
                if methods:
                    endpoint.response_shape["methods"] = ",".join(methods)
                endpoint.indicators.append(
                    Indicator(klass=IndicatorClass.HTTP, name="probe", value=str(status), ref=plan.url)
                )
                # Rate-limit signals come from this response already
                # collected - no burst, no extra probe. Public means
                # unauthenticated success, nothing weaker.
                probe_observations.append((
                    endpoint.host, endpoint.key, status, headers,
                    evidence == "unauthenticated_success"))
                probed += 1
            notes.append(
                f"api probes actually executed: {probed} of {len(merged)} "
                f"endpoint(s) probed read-only"
                + (f", {failed} probe(s) failed" if failed else "")
                + ("; auth headers were sent (config), so a 2xx is "
                   "authenticated_success, not public"
                   if auth_sent else
                   "; no auth headers sent, so a 2xx is "
                   "unauthenticated_success"))
        elif merged:
            reason = ("api_active disabled" if not state.profile.api_active
                      else "no fetcher")
            for endpoint in merged:
                if endpoint.probe_status == "not_probed":
                    endpoint.probe_status = "not_probed_disabled"
                    endpoint.notes.append(f"not probed: {reason}")
            notes.append(
                f"api probes actually executed: 0 of {len(merged)} "
                f"endpoint(s) - {reason}, documented only")

        merged = merge(merged)
        for endpoint in merged:
            # One classification rule for every endpoint, whatever source
            # found it (JS, form, spec, Kiterunner, observation).
            endpoint.origin = _api_scope_class(endpoint.host, state)
            endpoint.surface_labels = deterministic_endpoint_labels(endpoint)
        # No-drop: EVERY merged endpoint goes into state.endpoints. The
        # per-host cap bounds only the surface's key list (what the report
        # prints per host), never what is kept — the old code dropped the
        # rest from state entirely.
        for endpoint in merged:
            state.endpoints[endpoint.key] = endpoint
            ctx.store.upsert_endpoint(endpoint)
        by_host: dict[str, list[Endpoint]] = {}
        for endpoint in merged:
            by_host.setdefault(endpoint.host, []).append(endpoint)
        for host, endpoints in by_host.items():
            capped = endpoints[: state.budgets.max_api_endpoints_per_host]
            if len(endpoints) > len(capped):
                notes.append(
                    f"{host}: {len(endpoints)} endpoints in state, "
                    f"surface lists the first {len(capped)} (cap {state.budgets.max_api_endpoints_per_host})"
                )
            # Point 8: active_tested from execution, not config - a host
            # whose endpoints were all write-method/external/budget-cut
            # was not actively tested, whatever api_active says.
            probed_count = sum(1 for e in endpoints
                               if e.probe_status == "probed")
            scheme_names = sorted({
                part.split("=", 1)[0]
                for e in endpoints
                for part in (e.response_shape.get("security_schemes", "")
                             .split(",") if e.response_shape.get(
                                 "security_schemes") else [])
                if part})
            surface = ApiSurface(
                host=host,
                base_url=f"{_scheme_for(state, host)}://{host}",
                origin=_api_scope_class(host, state),
                spec_url=spec_found.get(host, ""),
                auth_schemes=scheme_names or sorted(
                    {e.auth for e in capped if e.auth and e.auth != "unknown"}),
                endpoint_keys=[e.key for e in capped],
                active_tested=probed_count > 0,
                probed_endpoints=probed_count,
                total_endpoints=len(endpoints),
                evidence=Confidence.CONFIRMED if any(e.confidence is Confidence.CONFIRMED for e in capped) else Confidence.INFERRED,
                notes=[f"{probed_count} of {len(endpoints)} endpoint(s) "
                       "actually probed"
                       + ("" if probed_count else
                          " - documented only, no probe executed")],
            )
            state.api_surfaces[host] = surface
            ctx.store.upsert_api_surface(surface)

        # Deterministic auth/OTP/rate-limit checks from the inventory
        # and the probe responses already collected. No credential
        # guessing, no account probing, no OTP request, no burst.
        try:
            from .checks import (
                finalise_auth_otp_checks,
                finalise_rate_limit_checks,
            )

            spec_texts = {}
            for doc, spec_host, _spec_url in spec_docs:
                try:
                    spec_texts[spec_host] = json.dumps(doc)[:500_000]
                except (TypeError, ValueError):
                    continue
            finalise_auth_otp_checks(
                state, ctx.store, list(state.endpoints.values()),
                spec_texts=spec_texts)
            if probe_observations:
                finalise_rate_limit_checks(
                    state, ctx.store, probe_observations)
            elif merged:
                finalise_rate_limit_checks(state, ctx.store, [
                    (e.host, e.key, 0, {}, False)
                    for e in merged[:1]])
            auth_checks = [c for c in state.security_checks
                           if c.kind in ("username_enumeration_surface",
                                         "otp_policy",
                                         "rate_limit_signal_absent",
                                         "rate_limit_controls")]
            if auth_checks:
                notes.append(
                    "deterministic checks: " + ", ".join(
                        f"{c.kind}={c.status}" for c in auth_checks[:8]))
        except Exception:
            pass  # a check must never kill API discovery

        # 5. Parameter inventory: every parameter from the endpoints, the
        #    forms, the specs and the crawled URLs — site and API separate.
        #    Rebuilt from the merged endpoints each run, so a re-run cannot
        #    leave stale rows behind.
        state.parameters = collect_parameters(
            endpoints=list(state.endpoints.values()),
            html_forms=html_forms,
            specs=spec_docs,
            urls=[p.url for p in state.pages.values()],
        )
        for parameter in state.parameters:
            ctx.store.add_parameter(parameter)
        split = {"site": 0, "api": 0}
        for parameter in state.parameters:
            split[parameter.origin] = split.get(parameter.origin, 0) + 1
        notes.append(
            f"parameter inventory: {len(state.parameters)} total "
            f"({split.get('site', 0)} site, {split.get('api', 0)} api)"
        )
        risky = [p for p in state.parameters
                 if p.risk_level in ("high", "medium")]
        if risky:
            notes.append(
                f"parameter risk: {len(risky)} high/medium "
                "classification(s) by deterministic name/context rules "
                "(classification only, no parameter was tested)")
        if getattr(ctx, "single_shot", False):
            notes.append(
                "AI deferred (single-shot mode): API surface + "
                "parameter risk review will be asked once, after correlate")
        else:
            from .actions import DecisionKind
            from .decide import run_decisions

            # One merged call at most: 10 endpoints + 10 parameters.
            outcome = run_decisions(
                ctx,
                [DecisionKind.API_SURFACE_REVIEW,
                 DecisionKind.PARAMETER_RISK],
                stage="api_discovery")
            if outcome.calls or outcome.applied:
                notes.append(outcome.summary())
            # Persist AI labels/risk written back onto endpoints/params.
            for endpoint in state.endpoints.values():
                ctx.store.upsert_endpoint(endpoint)
            for parameter in state.parameters:
                ctx.store.add_parameter(parameter)
        return Artifact.of(
            ArtifactKind.ENDPOINTS, PipelineStage.API_DISCOVERY, merged,
            notes,
            summary=(f"{len(merged)} endpoints, {len(state.pages)} pages, "
                     f"{len(state.parameters)} parameters"))
