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

from .apidetect import (
    api_bases_from_urls,
    classify_probe,
    extract_form_params,
    from_html,
    from_js,
    from_observation,
    from_openapi,
    merge,
    parse_kiterunner_output,
    probe_plan,
    spec_probe_urls,
)
from .crawl import js_record, page_record, plan_run, split_urls
from .inventory import collect_parameters, file_record, parameters_from_html
from .simplecrawl import crawl as simple_crawl
from .toolargs import kiterunner_args
from .jsintel import (
    MAX_CANDIDATES_PER_HOST,
    MAX_CANDIDATES_TOTAL,
    extract_backend_info,
    extract_versions,
    find_candidates,
    find_weaknesses,
    version_candidates,
)
from .interfaces import Artifact, ArtifactKind, BudgetExhausted, StageContext
from .secrets import scan_bundle
from .state import (
    ApiSurface,
    CrawlPhase,
    ToolPath,
    Confidence,
    Endpoint,
    Indicator,
    IndicatorClass,
    PipelineStage,
)

CRAWL_TIMEOUT_S = 300.0  # per host; was 900s, one hung katana stalled the stage


def parse_katana_jsonl(path: str | Path) -> list[dict]:
    """katana -jsonl: one object per URL, with the request and the response."""
    records: list[dict] = []
    file = Path(path)
    if not file.exists():
        return records
    for line in file.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            records.append(json.loads(line))
        except ValueError:
            continue
    return records


def katana_row(record: dict) -> dict:
    """Flatten one katana record into the four facts the state keeps."""
    request = record.get("request") or {}
    response = record.get("response") or {}
    headers = response.get("headers") or {}
    content_type = headers.get("content_type") or headers.get("Content-Type") or ""
    url = request.get("endpoint") or request.get("url") or record.get("url") or ""
    return {
        "url": url,
        "status": int(response.get("status_code") or 0),
        "content_type": str(content_type).split(";")[0].strip(),
        "depth": int(record.get("depth") or 0),
    }


def _in_scope_host(host: str, state) -> bool:
    """Compare names, not `host:port` strings: a port is not a different site."""
    host = host.lower().rstrip(".").split(":")[0]
    for domain in state.scope.allowed_domains:
        domain = domain.lower().rstrip(".").split(":")[0]
        if host == domain or host.endswith("." + domain):
            return True
    return False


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
    """Prefer the intent-specific method on a governed client, fall back to get()."""
    method = getattr(fetcher, kind, None)
    if callable(method):
        try:
            return method(url)
        except TypeError:
            pass
    return fetcher.get(url, max_bytes=max_bytes)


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
        # Pre-crawl discovery, in the same risk order: robots, sitemap,
        # Wayback and the security-header check, before katana runs.
        self._pre_crawl(ctx, order, notes)
        for index, plan in enumerate(plans, 1):
            if plan.skip:
                notes.append(f"{plan.host}: not crawled ({plan.reason})")
                continue
            console = getattr(ctx, "console", None)
            if console is not None:
                console.progress("crawl", index, len(plans), f"hosts crawled ({plan.host})")
            rows = self._rows_from_tool(ctx, plan, notes)
            if rows is None:
                rows = self._rows_builtin(ctx, plan, notes)
            else:
                external = True
            if not rows:
                continue
            self._ingest(ctx, plan, rows, notes, collected)
        state.tool_paths[PipelineStage.CRAWL.value] = (
            ToolPath.EXTERNAL.value if external else ToolPath.BUILTIN.value
        )
        if not external:
            notes.append("katana is not installed: the crawl used the built-in bounded crawler")
        return Artifact.of(ArtifactKind.URLS, PipelineStage.CRAWL, collected, notes)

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
                status, headers, _ctype, _body = _fetch(ctx.fetcher, seed, kind="page", max_bytes=50_000)
                issue = check_security_headers(headers, host=host_name, url=seed)
                state.header_checks.append(SecurityHeaderCheck(
                    host=host_name, url=seed,
                    missing_headers=issue.missing_headers,
                    insecure_cookies=issue.insecure_cookies,
                ))
                if not issue.clean:
                    notes.append(
                        f"{host_name}: security headers: missing "
                        f"{', '.join(issue.missing_headers) or 'none'}"
                        + (f"; insecure cookies: {len(issue.insecure_cookies)}" if issue.insecure_cookies else "")
                    )
            except BudgetExhausted:
                raise
            except Exception:
                pass  # a failed header check is not a failed crawl
            # robots.txt + sitemap.xml, before the crawl.
            discovered: list[tuple[str, str]] = []  # (url, source)
            for path, source in (("/robots.txt", "robots"), ("/sitemap.xml", "sitemap")):
                try:
                    status, _h, _c, body = _fetch(
                        ctx.fetcher, f"{base}{path}", kind="page", max_bytes=200_000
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
                    from urllib.parse import urljoin as _urljoin

                    for url in parse_sitemap(body):
                        discovered.append((_urljoin(base + "/", url), "sitemap"))
            # Wayback: waybackurls / gau when installed, else the CDX API.
            # Both are passive (no request to the target itself); the CDX
            # query goes through the governed fetcher and the scope gate
            # may refuse it, which is recorded, not retried.
            wayback = self._wayback_urls(ctx, host_name, notes)
            for url in wayback:
                discovered.append((url, "wayback"))
            if discovered:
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

    def _fetch_sitemap(self, ctx: StageContext, url: str) -> list[tuple[str, str]]:
        """Fetch one sitemap URL (from a robots.txt Sitemap line) and parse it."""
        from urllib.parse import urljoin as _urljoin

        from .discovery import parse_sitemap

        try:
            status, _h, _c, body = _fetch(ctx.fetcher, url, kind="page", max_bytes=200_000)
        except Exception:
            return []
        if status >= 400 or not body:
            return []
        base = url.rsplit("/", 1)[0] + "/"
        return [(_urljoin(base, u), "sitemap") for u in parse_sitemap(body)]

    def _wayback_urls(self, ctx: StageContext, host: str, notes: list[str]) -> list[str]:
        """Historical URLs for one host, capped by the wayback budget."""
        from .discovery import dedup_urls, parse_cdx, parse_tool_url_list, wayback_cdx_url

        limit = ctx.state.budgets.max_wayback_urls_per_host
        urls: list[str] = []
        for tool in ("waybackurls", "gau"):
            try:
                result = ctx.tools.run([tool, host], host=host, timeout_s=120.0)
            except Exception:
                continue
            if getattr(result, "exit_code", 1) != 0:
                continue
            text = ""
            if getattr(result, "stdout_path", None):
                try:
                    text = Path(result.stdout_path).read_text(encoding="utf-8", errors="replace")
                except OSError:
                    text = ""
            urls = parse_tool_url_list(text)
            if urls:
                break
        if not urls and ctx.fetcher is not None:
            try:
                status, _h, _c, body = _fetch(
                    ctx.fetcher, wayback_cdx_url(host, limit=limit),
                    kind="page", max_bytes=500_000,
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

    def _rows_from_tool(self, ctx: StageContext, plan, notes: list[str]) -> list[dict] | None:
        try:
            # The seed is the URL liveness actually reached, scheme and port
            # included. Hardcoding https made every plain-HTTP host fail the TLS
            # handshake, so katana returned the seed and nothing else: no pages,
            # no bundles, and the whole JS/secret path stayed empty.
            record = ctx.state.hosts.get(plan.host)
            seed = (
                record.http.url
                if record is not None and record.http is not None and record.http.url
                else f"https://{plan.host}"
            )
            from .toolpaths import binary_for

            binary = binary_for(ctx, "katana")
            if not binary:
                return None
            result = ctx.tools.run(
                [binary, *plan.args, "-u", seed],
                host=plan.host,
                timeout_s=CRAWL_TIMEOUT_S,
            )
        except BudgetExhausted:
            raise
        except Exception as exc:
            notes.append(f"{plan.host}: crawl failed ({type(exc).__name__}: {exc})")
            return None
        if result.exit_code != 0:
            notes.append(f"{plan.host}: katana exited {result.exit_code}, falling back to the built-in crawl")
            return None
        rows = [katana_row(r) for r in parse_katana_jsonl(result.stdout_path)]
        return rows or None

    def _rows_builtin(self, ctx: StageContext, plan, notes: list[str]) -> list[dict]:
        if ctx.fetcher is None:
            notes.append(f"{plan.host}: no fetcher, nothing to crawl with")
            return []
        host = ctx.state.hosts.get(plan.host)
        start = host.http.url if host is not None and host.http else f"http://{plan.host}"
        try:
            rows = simple_crawl(
                [start],
                lambda url: _fetch(ctx.fetcher, url, kind="page", max_bytes=500_000),
                gate=ctx.gate,
                max_pages=plan.page_cap,
                max_depth=3 if plan.phase is CrawlPhase.DEEP else 2,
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

    def _ingest(self, ctx: StageContext, plan, rows: list[dict], notes: list[str], collected: list[str]) -> None:
        state = ctx.state
        split = split_urls([r["url"] for r in rows], host=plan.host.split(":")[0], gate=ctx.gate)
        by_url = {r["url"]: r for r in rows}
        if split.out_of_scope:
            notes.append(f"{plan.host}: {len(split.out_of_scope)} URLs refused by the scope gate")
        if split.other_hosts:
            notes.append(f"{plan.host}: {len(split.other_hosts)} URLs on other in-scope hosts")
        # The plan owns the page cap: a headless pass is capped at 20 pages
        # even when the host's crawl phase would allow 150.
        if len(split.pages) > plan.page_cap:
            notes.append(f"{plan.host}: {len(split.pages)} pages found, plan cap {plan.page_cap} kept")
        for url in split.pages[: plan.page_cap]:
            try:
                ctx.budget.take_page(plan.host, plan.phase)
            except BudgetExhausted:
                notes.append(f"{plan.host}: page budget reached, crawl truncated")
                break
            row = by_url.get(url, {})
            state.pages[url] = page_record(
                url,
                host=plan.host,
                phase=plan.phase,
                status_code=row.get("status", 0),
                content_type=row.get("content_type", ""),
                depth=row.get("depth", 0),
                source=row.get("source", "katana" if "discovered_from" not in row else "builtin"),
                discovered_from=row.get("discovered_from", ""),
            )
            ctx.store.upsert_page(state.pages[url])
            collected.append(url)
        js_taken = 0
        for url in split.js:
            asset = js_record(url, host=plan.host)
            state.js_assets[url] = asset
            ctx.store.upsert_js_asset(asset)
            js_taken += 1
            collected.append(url)
        # Files are their own bucket: recorded in state.files, never dropped
        # because the page cap was reached (the cap bounds pages, not files).
        for url in split.files:
            row = by_url.get(url, {})
            record = file_record(
                url, host=plan.host,
                content_type=row.get("content_type", ""),
                status_code=row.get("status", 0),
                source=row.get("source", "katana"),
            )
            state.files[url] = record
            ctx.store.upsert_file(record)
            if url not in collected:
                collected.append(url)
        for url in split.api:
            row = by_url.get(url, {})
            state.pages[url] = page_record(
                url, host=plan.host, phase=plan.phase,
                status_code=row.get("status", 0), content_type=row.get("content_type", ""),
                depth=row.get("depth", 0), source="katana",
            )
            ctx.store.upsert_page(state.pages[url])
            collected.append(url)


class JsAnalysisStage:
    name = PipelineStage.JS_ANALYSIS
    touches_target = True
    outputs = ArtifactKind.SECRETS

    def run(self, ctx: StageContext) -> Artifact:
        state = ctx.state
        notes: list[str] = []
        endpoints: list[Endpoint] = []
        found_secrets = []
        if ctx.fetcher is None:
            return Artifact.of(ArtifactKind.SECRETS, PipelineStage.JS_ANALYSIS, [],
                               ["no fetcher configured: JS was not read"])
        per_host: dict[str, int] = {}
        for url, asset in sorted(state.js_assets.items()):
            if asset.fetched:
                continue
            # No bundle cap: EVERY bundle is read. The old code broke out of
            # the loop when the per-host cap was hit, so bundles after the
            # cap were never even attempted — a silent loss, not a limit.
            # The caps that remain are on the AI adjudication queue
            # (candidates), never on reading the file itself.
            try:
                status, _headers, content_type, body = _fetch(
                    ctx.fetcher, url, kind="script", max_bytes=state.profile.js_max_bytes
                )
            except Exception as exc:
                asset.error = f"{type(exc).__name__}: {exc}"
                ctx.store.upsert_js_asset(asset)
                notes.append(f"{url}: fetch failed ({asset.error})")
                continue
            asset.fetched = True
            asset.bytes = len(body.encode("utf-8", errors="replace"))
            asset.sha256 = hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest()
            ctx.store.upsert_js_asset(asset)
            per_host[asset.host] = per_host.get(asset.host, 0) + 1
            if status >= 400 or not body:
                notes.append(f"{url}: status {status}, nothing to scan")
                continue
            found_secrets.extend(scan_bundle(body, url=url, host=asset.host))
            endpoints.extend(from_js(body, host=asset.host, file=url))

            # Backend surface + replayable weaknesses: deterministic, every file.
            backend = extract_backend_info(body)
            asset.api_bases = backend["api_bases"]
            asset.backend_hosts = backend["backend_hosts"]
            asset.websocket_urls = backend["websocket_urls"]
            ctx.store.upsert_js_asset(asset)
            seen_weak = {(w.file, w.kind, w.line) for w in state.js_weaknesses}
            for weakness in find_weaknesses(body, host=asset.host, file=url):
                if (weakness.file, weakness.kind, weakness.line) in seen_weak:
                    continue
                seen_weak.add((weakness.file, weakness.kind, weakness.line))
                state.js_weaknesses.append(weakness)
                ctx.store.add_js_weakness(weakness)

            # versions: deterministic first, then only the leftovers become candidates
            versions = extract_versions(body, url=url)
            host = state.hosts.get(asset.host)
            if host is not None:
                known = {(v.name, v.version) for v in host.versions}
                for version in versions:
                    if (version.name, version.version) not in known:
                        host.versions.append(version)
                known_names = {v.name for v in host.versions}
                for candidate in version_candidates(body, host=asset.host, file=url, known=known_names):
                    if len(state.version_candidates) < MAX_CANDIDATES_TOTAL:
                        state.version_candidates.append(candidate)

            # secret candidates: deterministic selection, the AI only adjudicates
            per_host_candidates = sum(1 for c in state.js_candidates if c.host == asset.host)
            room = min(
                state.profile.max_js_candidates_per_host - per_host_candidates,
                MAX_CANDIDATES_TOTAL - len(state.js_candidates),
            )
            if room > 0:
                state.js_candidates.extend(
                    find_candidates(body, host=asset.host, file=url, limit=room)
                )
        for secret in found_secrets:
            ctx.store.add_secret(secret)
            state.secrets.append(secret)
        merged = merge(endpoints)
        for endpoint in merged:
            state.endpoints[endpoint.key] = endpoint
            ctx.store.upsert_endpoint(endpoint)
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
        # The old per-host bundle cap is gone — every bundle is read — but
        # the setting still exists so an old profile loads, and the run says
        # when a host had more bundles than the old cap would have allowed.
        over_cap = {h: n for h, n in per_host.items() if n > state.profile.max_js_per_host}
        if over_cap:
            notes.append(
                "bundle cap retired: " + ", ".join(
                    f"{h} read {n} bundles (old cap {state.profile.max_js_per_host})"
                    for h, n in sorted(over_cap.items())
                )
            )
        return Artifact.of(ArtifactKind.SECRETS, PipelineStage.JS_ANALYSIS, found_secrets, notes)


class ApiDiscoveryStage:
    name = PipelineStage.API_DISCOVERY
    touches_target = True
    outputs = ArtifactKind.ENDPOINTS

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
            result = ctx.tools.run(
                kr_argv,
                host=host, timeout_s=CRAWL_TIMEOUT_S,
            )
        except BudgetExhausted:
            raise
        except Exception as exc:
            notes.append(f"{base}: kiterunner failed ({type(exc).__name__}: {exc})")
            return []
        if result.exit_code != 0:
            notes.append(f"{base}: kiterunner exited {result.exit_code}, no endpoints from it")
            return []
        text = Path(result.stdout_path).read_text(encoding="utf-8", errors="replace") if result.stdout_path else ""
        found = parse_kiterunner_output(text)
        if found:
            notes.append(f"{base}: kiterunner found {len(found)} endpoint(s) ({estimate} requests charged)")
        return found

    def run(self, ctx: StageContext) -> Artifact:
        state = ctx.state
        notes: list[str] = []
        collected: list[Endpoint] = list(state.endpoints.values())

        # 1. what the crawl already saw: a JSON response on an API-shaped path
        for page in state.pages.values():
            if "json" not in (page.content_type or "") and not page.url.split("?")[0].endswith(("/api", "/graphql")):
                continue
            observed = from_observation(
                host=page.host, url=page.url, method="GET",
                status_code=page.status_code, content_type=page.content_type,
            )
            if observed:
                collected.append(observed)

        # 2. HTML forms on crawled pages, a bounded number per host.
        #    The bodies are kept for the parameter inventory below.
        html_docs: list[tuple[str, str, str]] = []
        if ctx.fetcher is not None:
            per_host: dict[str, int] = {}
            for page in list(state.pages.values()):
                if page.content_type and "html" not in page.content_type:
                    continue
                if per_host.get(page.host, 0) >= state.profile.max_form_pages_per_host:
                    continue
                try:
                    status, _headers, _ctype, body = _fetch(
                        ctx.fetcher, page.url, kind="page", max_bytes=500_000
                    )
                except BudgetExhausted:
                    notes.append("page budget reached while looking for forms")
                    break
                except Exception:
                    continue
                per_host[page.host] = per_host.get(page.host, 0) + 1
                if status >= 400 or "<form" not in body.lower():
                    continue
                html_docs.append((body, page.host, page.url))
                collected.extend(from_html(body, host=page.host, page_url=page.url))

        # 3. each API host's own spec document: in-scope hosts and the external
        #    API hosts the run found, because an API on another domain is still
        #    in the job. A few GETs each, never a crawl of that site.
        spec_found: dict[str, str] = {}
        spec_docs: list[tuple[dict, str, str]] = []
        if ctx.fetcher is not None:
            api_hosts = sorted({e.host for e in collected} | set(state.hosts))
            if state.scope.scope_only:
                # Scope-only: external API hosts are not probed for a spec.
                # Only the apex (and, in API-only mode, the API host) is asked.
                api_hosts = [h for h in api_hosts if h == state.scope.apex_host
                             or _in_scope_host(h, state)]
                notes.append("scope-only mode: spec discovery skipped for external API hosts")
            cap = state.budgets.max_api_hosts
            if len(api_hosts) > cap:
                notes.append(
                    f"spec discovery capped at {cap} hosts: {len(api_hosts) - cap} host(s) not asked for a spec"
                )
                api_hosts = api_hosts[:cap]
            for host in api_hosts:
                for spec_url in spec_probe_urls(
                    f"{_scheme_for(state, host)}://{host}",
                    limit=state.profile.max_spec_probes_per_host,
                ):
                    try:
                        status, _headers, ctype, body = _fetch(
                            ctx.fetcher, spec_url, kind="api", max_bytes=1_000_000
                        )
                    except BudgetExhausted:
                        notes.append("probe budget reached during spec discovery")
                        break
                    except Exception:
                        continue
                    if status >= 400 or "json" not in ctype.lower():
                        continue
                    try:
                        doc = json.loads(body[:1_000_000])
                    except ValueError:
                        continue
                    if not isinstance(doc, dict) or "paths" not in doc:
                        continue
                    spec_endpoints = from_openapi(doc, host=host, spec_url=spec_url)
                    spec_docs.append((doc, host, spec_url))
                    if spec_endpoints:
                        collected.extend(spec_endpoints)
                        spec_found[host] = spec_url
                        notes.append(f"{host}: spec at {spec_url} with {len(spec_endpoints)} operations")
                        break

        # 3b. Kiterunner: for each distinct API base the crawl found, scan
        #     it and extract endpoints. This is the katana -> API path ->
        #     Kiterunner step:
        #     a base only exists because the crawl (or a JS bundle) saw it.
        #     Off by default: no budget, no wordlist, no scan.
        if ctx.tools is not None:
            for base in self._api_bases(state):
                if state.scope.scope_only:
                    base_host = base.split("://", 1)[-1].split("/", 1)[0].split(":")[0]
                    if base_host != state.scope.apex_host and not _in_scope_host(base_host, state):
                        notes.append(f"kiterunner skipped for {base}: outside scope-only apex")
                        continue
                collected.extend(self._kiterunner_scan(ctx, base, notes))

        # 4. one read-only probe per endpoint, only when the operator asked for it
        merged = merge(collected)
        if state.profile.api_active and ctx.fetcher is not None:
            probed = 0
            for endpoint in merged:
                plan = probe_plan(
                    endpoint,
                    base_url=f"{_scheme_for(state, endpoint.host)}://{endpoint.host}",
                    methods=state.profile.api_probe_methods,
                )
                if plan is None:
                    endpoint.notes.append("not probed: write method or no concrete URL")
                    continue
                plan = type(plan)(
                    _with_scheme(plan.url, _scheme_for(state, endpoint.host)), plan.method, plan.reason
                )
                try:
                    status, headers, ctype, body = _fetch(
                        ctx.fetcher, plan.url, kind="api", max_bytes=200_000
                    )
                except BudgetExhausted:
                    notes.append("probe budget reached, remaining endpoints documented only")
                    break
                except Exception as exc:
                    endpoint.notes.append(f"probe failed: {type(exc).__name__}")
                    continue
                auth, shape, methods = classify_probe(
                    status_code=status, headers=headers, content_type=ctype, body=body
                )
                endpoint.auth = auth
                endpoint.response_shape.update(shape)
                if methods:
                    endpoint.response_shape["methods"] = ",".join(methods)
                endpoint.indicators.append(
                    Indicator(klass=IndicatorClass.HTTP, name="probe", value=str(status), ref=plan.url)
                )
                probed += 1
            if probed:
                notes.append(f"{probed} endpoints probed read-only")

        merged = merge(merged)
        for endpoint in merged:
            if not _in_scope_host(endpoint.host, state):
                endpoint.origin = "external"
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
            surface = ApiSurface(
                host=host,
                base_url=f"{_scheme_for(state, host)}://{host}",
                origin="external" if all(e.origin == "external" for e in capped) else "in_scope",
                spec_url=spec_found.get(host, ""),
                auth_schemes=sorted({e.auth for e in capped if e.auth and e.auth != "unknown"}),
                endpoint_keys=[e.key for e in capped],
                active_tested=state.profile.api_active,
                evidence=Confidence.CONFIRMED if any(e.confidence is Confidence.CONFIRMED for e in capped) else Confidence.INFERRED,
            )
            state.api_surfaces[host] = surface
            ctx.store.upsert_api_surface(surface)

        # 5. Parameter inventory: every parameter from the endpoints, the
        #    forms, the specs and the crawled URLs — site and API separate.
        #    Rebuilt from the merged endpoints each run, so a re-run cannot
        #    leave stale rows behind.
        state.parameters = collect_parameters(
            endpoints=list(state.endpoints.values()),
            html_docs=html_docs,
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
        return Artifact.of(ArtifactKind.ENDPOINTS, PipelineStage.API_DISCOVERY, merged, notes)
