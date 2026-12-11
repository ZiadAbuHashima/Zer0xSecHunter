"""The flags we adopt from each tool, in one place, with the reason attached.

Every builder here exists because a specific tool already solved the problem
better than we would: CDN-aware port scanning, body/favicon hashing for
clustering, wildcard filtering, known-file crawling. We copy the convention,
not just the flag: JSONL in, typed records out, no text scraping.
"""

from __future__ import annotations

from .state import ScanProfile

#: naabu: only 80/443 are scanned for hosts behind a CDN or WAF.
CDN_PORTS = "80,443"


def subfinder_args(domain: str, *, all_sources: bool = False) -> list[str]:
    """`-all` is slow; it stays off unless the first pass came back thin."""
    args = ["-d", domain, "-silent", "-json"]
    if all_sources:
        args.append("-all")
    return args


def dnsx_args(*, wildcard_threshold: int = 5, resolvers: str | None = None) -> list[str]:
    """`-auto-wildcard -wt N` is the wildcard rule we would otherwise hand-roll:
    N random probes per zone, and names resolving to the wildcard set are filtered."""
    if wildcard_threshold < 1:
        raise ValueError("wildcard_threshold must be at least 1")
    args = [
        "-silent", "-json",
        "-a", "-cname", "-resp",
        "-auto-wildcard", "-wt", str(wildcard_threshold),
        "-t", "100",
    ]
    if resolvers:
        args += ["-r", resolvers]
    return args


def httpx_args(profile: ScanProfile, *, rate: float | None = None) -> list[str]:
    """One JSONL line per URL: status, title, tech, server, CDN, body hash, favicon hash.

    `-hash sha256` gives the independent body signal the wildcard and shared-infra
    rules need; `-favicon` gives the mmh3 cluster key. Both ride on the same request.
    """
    args = [
        "-silent", "-json",
        "-status-code", "-title", "-tech-detect", "-web-server",
        "-cdn", "-hash", "sha256", "-favicon", "-cname",
        "-threads", "50",
        "-timeout", str(max(1, int(profile.probe_timeout_s))),
    ]
    if rate:
        args += ["-rl", str(int(rate))]
    return args


def naabu_args(*, top_ports: int = 100, exclude_cdn: bool = True, rate: int = 1000) -> list[str]:
    """`-exclude-cdn` scans only 80/443 on CDN/WAF fronted hosts.

    That is the single cheapest time saving in the whole pipeline: it removes
    the hosts whose open ports belong to the edge, not to the target.
    """
    args = ["-silent", "-json", "-top-ports", str(top_ports), "-rate", str(rate), "-c", "25"]
    if exclude_cdn:
        args += ["-exclude-cdn", "-ports", CDN_PORTS]
    return args


def katana_args(
    *,
    depth: int = 3,
    rate: int = 2,
    field_scope: str = "rdn",
    known_files: bool = True,
    js_crawl: bool = True,
    concurrency: int = 2,
    extra_headers: dict[str, str] | None = None,
) -> list[str]:
    """`-fs rdn` keeps the crawl inside the root domain; `-kf all` pulls robots.txt,
    sitemap.xml and .well-known, which is where swagger often actually lives.

    katana requires depth >= 3 for `-kf` to be reliable, so that is enforced here
    rather than discovered later on a live target.

    JS handling is split for memory: `-jc` (endpoint parsing in JS) stays
    on, but `-jsl` (jsluice) is OFF - ProjectDiscovery documents it as
    memory intensive, and it OOM-killed katana (exit -9) on a large
    Next.js site even with bodies omitted. Our own JS stage reads every
    bundle streaming/bounded and extracts endpoints/secrets/backend, so
    coverage does not depend on jsluice. `-mrs` caps each response read
    at 4MiB (concurrency 1, so one response in RAM; 1MiB truncated
    large pages/bundles before JS parsing saw their tail) (verified katana flag) and `-retry 0` stops re-fetching.
    Known-files (`-kf`) is off in the pipeline plan: pre-crawl already
    ingests robots/sitemap, and katana re-crawling a 232-URL sitemap at
    depth 3 was part of the memory blow-up.
    `extra_headers` adds one `-H "Name: value"` per header (authenticated
    crawling, from config only — the values are passed to katana as
    arguments, so they are visible in the local process list while it runs).
    """
    if field_scope not in {"dn", "rdn", "fqdn"}:
        raise ValueError(f"unsupported field scope {field_scope!r}")
    if known_files and depth < 3:
        raise ValueError("katana -kf needs depth >= 3")
    args = [
        "-silent", "-jsonl",
        "-d", str(depth), "-fs", field_scope,
        "-rl", str(rate), "-c", str(concurrency), "-p", "1",
        # Per-request timeout (katana's own -timeout, as used in qa/):
        # a dead/hanging URL fails in 10s instead of stalling the
        # crawl. This is not a crawl time limit - the crawl still
        # takes as long as the site needs.
        "-timeout", "10",
        # Omit bodies/raw from JSONL: we keep only url/status/type/depth,
        # and full bodies made output (and katana RAM, with -jsl) explode
        # on a large site until the kernel OOM-killed katana (exit -9).
        "-ob", "-or",
        "-mrs", "4194304",
        "-retry", "0",
        "-xhr-extraction",
        "-jc",
    ]
    if known_files:
        args += ["-kf", "all"]
    for name, value in (extra_headers or {}).items():
        args += ["-H", f"{name}: {value}"]
    return args


def katana_headless_args(*, page_cap: int = 20, rate: int = 1,
                         extra_headers: dict[str, str] | None = None) -> list[str]:
    """One browser pass over a challenged host.

    `-headless` is katana's own hybrid mode (documented as experimental): it runs
    a real browser so the TLS and user-agent fingerprint look like a browser.
    `-filter-page-type captcha,error` makes a failed attempt visible instead of
    returning the challenge page as if it were content. No captcha solver is
    wired in: that flag exists in katana, and it hands the captcha to a paid
    third party, which is out of scope here.

    Budget, fixed: at most ONE headless attempt per host
    (`ScanProfile.headless_attempts_per_host = 1`) and at most
    `ScanProfile.max_headless_attempts = 5` in a whole run. A challenged
    host that the browser pass does not clear is classified and recorded
    (state CHALLENGED, challenge record kept) — never silently retried.
    The headless pass is JS-aware too (`-jsl -jc`), like every katana run.
    """
    if page_cap < 1:
        raise ValueError("page_cap must be at least 1")
    args = [
        "-silent", "-jsonl",
        "-headless", "-d", "2",
        "-rl", str(rate), "-c", "1", "-p", "1", "-timeout", "10",
        "-filter-page-type", "captcha,error",
        "-ob", "-or",
        "-mrs", "4194304",
        "-retry", "0",
        "-jc",
    ]
    for name, value in (extra_headers or {}).items():
        args += ["-H", f"{name}: {value}"]
    return args


def nmap_service_args(ports) -> list[str]:
    """Version detection on ports already known open — and only those.

    The port list is required, not optional: without `-p`, nmap scans its
    default top-1000 ports with `-sV` service probes, which on a VM or a
    filtered/CDN host is heavy enough to freeze the operator's Kali — even
    though naabu/tcp_scan already told us exactly which ports are open.
    The host is already known alive, so `-Pn` (no host-discovery probes),
    `--open` (report only open ports), a 60s `--host-timeout` and a
    `--max-parallelism` cap keep one host's fingerprinting bounded.
    No `--script vuln`: that sends probes, and this stage is
    fingerprinting, not testing.
    """
    clean = sorted({int(port) for port in ports})
    if not clean or any(port < 1 or port > 65535 for port in clean):
        raise ValueError("nmap_service_args needs the open ports to fingerprint")
    return [
        "-Pn", "--open",
        "-sV", "--version-light", "-T3", "--max-retries", "2",
        "--host-timeout", "60s", "--max-parallelism", "10",
        "-p", ",".join(str(port) for port in clean),
    ]


def kiterunner_args(
    target: str,
    wordlist: str,
    *,
    rate: int = 50,
    methods: list[str] | None = None,
) -> list[str]:
    """Kiterunner is bruteforce: an optional stage with a cap, never a default.

    The flags used here are the ones the tool actually owns: the wordlist, the
    delay between requests and JSON output. The request cap is enforced by this
    codebase's budget, not by kiterunner, because the tool counts connections per
    host rather than total requests, and a connection cap is not a request cap.
    """
    if not wordlist:
        raise ValueError("kiterunner needs a wordlist path")
    if rate <= 0:
        raise ValueError("kiterunner rate must be positive")
    delay_ms = max(1, int(1000 / rate))
    args = ["kr", "scan", target, "-w", wordlist, "-o", "json", "--delay", f"{delay_ms}ms", "-q"]
    for method in methods or ["GET"]:
        args += ["-m", method.upper()]
    return args
