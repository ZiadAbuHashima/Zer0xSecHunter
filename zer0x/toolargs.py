"""The flags we adopt from each tool, in one place, with the reason attached.

Every builder here exists because a specific tool already solved the problem
better than we would: CDN-aware port scanning, body/favicon hashing for
clustering, wildcard filtering, known-file crawling. We copy the convention,
not just the flag: JSONL in, typed records out, no text scraping.
"""

from __future__ import annotations

import re
import warnings
from dataclasses import dataclass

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
    N random probes per zone, and names resolving to the wildcard set are filtered.
    Both `-a` and `-aaaa` are asked: an IPv6-only address is a real asset,
    and collecting only A records silently lost it (phase-1 audit, point 3)."""
    if wildcard_threshold < 1:
        raise ValueError("wildcard_threshold must be at least 1")
    args = [
        "-silent", "-json",
        "-a", "-aaaa", "-cname", "-resp",
        "-auto-wildcard", "-wt", str(wildcard_threshold),
    ]
    if resolvers:
        args += ["-r", resolvers]
    return args


def httpx_args(profile: ScanProfile, *, rate: float | None = None) -> list[str]:
    """One JSONL line per URL: status, title, tech, server, CDN, body hash, favicon hash.

    `-hash sha256` gives the independent body signal the wildcard and shared-infra
    rules need; `-favicon` gives the mmh3 cluster key. Both ride on the same request.
    Verified against the official ProjectDiscovery httpx README
    (github.com/projectdiscovery/httpx): input is `-l <file>` of hosts
    (stdin also documented), `-location` displays the redirect target,
    `-content-length` the body size. Deliberately NOT used:
    `-follow-redirects` (httpx would follow external/out-of-scope
    redirects before the scope gate sees them - the governed builtin
    probe resolves redirects in-scope and records the final URL), and
    `-mc/-fc` status filtering (it would hide the 400/403 evidence
    liveness classification and the report need).
    """
    args = [
        "-silent", "-json",
        "-status-code", "-title", "-tech-detect", "-web-server",
        "-location", "-content-length",
        "-cdn", "-hash", "sha256", "-favicon", "-cname",
        "-threads", "50",
        "-timeout", str(max(1, int(profile.probe_timeout_s))),
    ]
    if rate:
        args += ["-rl", str(int(rate))]
    return args


def naabu_args(*, top_ports: int = 100, exclude_cdn: bool = True, rate: int = 1000) -> list[str]:
    """Full configured port set, with naabu's own CDN exclusion.

    Verified against naabu's documented flags: `-exclude-cdn` alone
    makes naabu check only 80/443 on CDN/WAF IPs; the explicit port
    flag is `-port`/`-p`, and there is no `-ports` flag. The old builder
    appended `-ports 80,443` to the one shared invocation - an invalid
    flag that, had it been `-p`, would have restricted *every* target
    to 80/443, CDN or not (phase-2 audit, point 9). Per-target
    selection lives in `naabu_args_for_target`.
    """
    args = ["-silent", "-json", "-top-ports", str(top_ports), "-rate", str(rate), "-c", "25"]
    if exclude_cdn:
        args.append("-exclude-cdn")
    return args


def naabu_args_for_target(
    *, cdn: bool, exclude_cdn: bool = True, top_ports: int = 100, rate: int = 1000,
) -> list[str]:
    """Arguments for one CDN-classification group of targets (point 9).

    CDN-fronted targets (when the operator's exclude_cdn_ports is on)
    get exactly 80/443 via the documented `-p` flag, plus
    `-exclude-cdn` so naabu's own CDN ranges agree. Non-CDN targets
    get the full configured `-top-ports` set with no port restriction
    and no `-exclude-cdn` - in the same run, via a separate invocation
    per group, so one group's restriction can never leak onto the
    other. With exclude_cdn off, every target gets the full set.
    """
    if cdn and exclude_cdn:
        return ["-silent", "-json", "-p", CDN_PORTS, "-exclude-cdn",
                "-rate", str(rate), "-c", "25"]
    return ["-silent", "-json", "-top-ports", str(top_ports),
            "-rate", str(rate), "-c", "25"]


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
    `-jc` (JavaScript crawling: links/endpoints inside JS) is ALWAYS
    on in every katana mode (operator rule); `js_crawl` is a
    deprecated compatibility parameter and cannot turn it off
    (passing False warns). `-jsl` stays
    removed (OOM). `extra_headers` adds one `-H "Name: value"` per header (authenticated
    crawling, from config only — the values are passed to katana as
    arguments, so they are visible in the local process list while it runs).
    """
    if not js_crawl:
        warnings.warn(
            "js_crawl=False is deprecated and ignored: katana -jc "
            "is always on", DeprecationWarning, stacklevel=2)
    if field_scope not in {"dn", "rdn", "fqdn"}:
        raise ValueError(f"unsupported field scope {field_scope!r}")
    if known_files and depth < 3:
        raise ValueError("katana -kf needs depth >= 3")
    # Close to plain manual katana (`katana -u <url> -jc`), which the
    # operator verified crawls fine: depth 3, -jc always. Excess
    # flags (-mrs response cap, -retry 0, -xhr-extraction, -p 1) are
    # gone - they only diverged from the working manual invocation.
    # Kept: -silent/-jsonl/-ob/-or (machine output without bodies in
    # RAM/disk), -fs scope, -rl/-c rate bounds, -timeout 10 per
    # request (not a crawl time limit).
    args = [
        "-silent", "-jsonl",
        "-d", str(depth), "-fs", field_scope,
        "-rl", str(rate), "-c", str(concurrency),
        "-timeout", "10",
        "-ob", "-or",
        "-jc",
    ]
    if known_files:
        args += ["-kf", "all"]
    for name, value in (extra_headers or {}).items():
        args += ["-H", f"{name}: {value}"]
    return args


def katana_headless_args(*, page_cap: int = 20, rate: int = 1,
                         extra_headers: dict[str, str] | None = None) -> list[str]:
    """One browser pass over a WAF/bot-blocked host.

    Flags verified against katana's documented HEADLESS set:
    `-hl`/`-headless` enables headless hybrid crawling and
    `-nos`/`-no-sandbox` starts Chrome with --no-sandbox (needed
    running as root, the operator's Kali setup). The operator's
    exact spelling `-hl -no-sandbox` is used. A real browser makes
    the TLS/user-agent fingerprint look like a browser, which is
    what gets past Akamai/Cloudflare bot protection that blocks the
    plain HTTP crawler. `-filter-page-type captcha,error` makes a
    failed attempt visible instead of returning the block page as
    content. No captcha solver is wired in (paid third party, out
    of scope).

    Bounds: concurrency 1, rate 1, depth 3 like the normal crawl,
    `-fs fqdn` exact-host scope, page-cap ingest, row/output caps,
    no crawl time limit. Budget: at most ONE headless attempt per
    host and `ScanProfile.max_headless_attempts` (5) per run. A host
    the browser pass does not clear stays recorded as blocked -
    never silently retried, never builtin-crawled into the WAF.
    `-jc` (JS crawling) is always on, like every katana mode here;
    `-jsl` stays off (OOM).
    """
    if page_cap < 0:
        raise ValueError("page_cap must be at least 0 (0 = no cap)")
    args = [
        "-silent", "-jsonl",
        "-hl", "-no-sandbox",
        "-d", "3", "-fs", "fqdn",
        "-rl", str(rate), "-c", "1", "-timeout", "10",
        "-filter-page-type", "captcha,error",
        "-ob", "-or",
        "-jc",
    ]
    for name, value in (extra_headers or {}).items():
        args += ["-H", f"{name}: {value}"]
    return args


#: nmap profiles (phase-4 audit, point 16). ``safe`` is the historical
#: default and must stay byte-identical when no config is present.
#: ``service`` fingerprints harder (version-intensity 7 instead of
#: --version-light); ``vuln_opt_in`` additionally runs nmap's ``vuln``
#: script category - probes, not just fingerprinting, so it is opt-in
#: by name and never a default. OS detection (-O) is added to the two
#: non-safe profiles only when raw sockets are actually usable
#: (root / non-Windows): unprivileged ``nmap -O`` refuses to run.
NMAP_PROFILES = ("safe", "service", "vuln_opt_in")

#: Extra args are an ALLOWLIST, not a denylist (point 16). The command
#: is an argv list (no shell), so config cannot inject shell syntax -
#: but it could still redirect output to arbitrary files (-oN/-oX),
#: run arbitrary NSE scripts (--script <path>), read target lists
#: (-iL), widen the port set past the ports already found open (-p /
#: --top-ports), spoof/decoy/proxy the source, or add positional
#: targets outside scope. None of that is fingerprinting tuning, so
#: none of it is allowed. What IS allowed: version-detection depth,
#: timing/rate/retry tuning, DNS-off, IPv6, OS-detection toggles and
#: verbosity - each with its value validated.
_NMAP_EXTRA_NO_VALUE = {
    "-sV", "--version-light", "--version-all", "--open", "-Pn", "-n",
    "-6", "-O", "--osscan-limit", "--osscan-guess", "-v", "--reason",
}
_NMAP_EXTRA_DURATION = {
    "--host-timeout", "--scan-delay", "--max-scan-delay",
    "--max-rtt-timeout", "--min-rtt-timeout", "--initial-rtt-timeout",
}
_NMAP_EXTRA_INT = {  # flag -> (min, max)
    "--version-intensity": (0, 9),
    "--max-retries": (0, 10),
    "--max-parallelism": (1, 100),
    "--min-parallelism": (1, 100),
    "--min-rate": (1, 100000),
    "--max-rate": (1, 100000),
}
#: Named in the error so the operator sees WHY, not just "no".
_NMAP_EXTRA_DANGEROUS = (
    ("-o", "output redirection: the stage owns the -oX file"),
    ("--script", "script execution: use nmap_profile=vuln_opt_in for the vuln category"),
    ("-sC", "default scripts are script execution"),
    ("-A", "-A implies scripts/OS/traceroute"),
    ("-iL", "input target lists can leave scope"),
    ("-iR", "random targets leave scope"),
    ("--exclude", "target exclusion is scope, decided by the pipeline"),
    ("--resume", "resuming a foreign scan file"),
    ("-p", "the port set is decided by the pipeline (discovery top-ports or open ports)"),
    ("--top-ports", "the port set is decided by the pipeline (discovery top-ports or open ports)"),
    ("--port-ratio", "the port set is decided by the pipeline (discovery top-ports or open ports)"),
    ("-F", "the port set is decided by the pipeline (discovery top-ports or open ports)"),
    ("--stylesheet", "file paths are not tuning"),
    ("--webxml", "file paths are not tuning"),
    ("--datadir", "file paths are not tuning"),
    ("--servicedb", "file paths are not tuning"),
    ("--versiondb", "file paths are not tuning"),
    ("-D", "decoys spoof the source"),
    ("-S", "source spoofing"),
    ("-e", "interface selection"),
    ("-b", "FTP bounce scanning"),
    ("--proxies", "proxying changes the vantage point"),
    ("--dns-servers", "DNS redirection"),
    ("--spoof-mac", "source spoofing"),
    ("-f", "packet fragmentation is evasion"),
    ("--mtu", "packet fragmentation is evasion"),
    ("--data", "payload crafting is not fingerprinting"),
    ("--ip-options", "packet crafting is not fingerprinting"),
    ("--source-port", "source-port spoofing"),
    ("-g", "source-port spoofing"),
    ("--badsum", "packet crafting is not fingerprinting"),
    ("--scanflags", "custom scan flags are not fingerprinting"),
    ("-s", "scan type is decided by the profile (only -sV is allowed)"),
)
_DURATION_RE = re.compile(r"^(\d+(?:\.\d+)?)(ms|s|m|h)?$")


def validate_nmap_profile(profile: str) -> str:
    name = str(profile or "safe").strip()
    if name not in NMAP_PROFILES:
        raise ValueError(
            f"unknown nmap_profile {profile!r}: "
            f"use one of {', '.join(NMAP_PROFILES)}")
    return name


def validate_nmap_extra_args(extra_args) -> list[str]:
    """Allowlist-validate operator extra args; clear error, no partial use."""
    args = list(extra_args or [])
    if len(args) > 32:
        raise ValueError("nmap extra_args: at most 32 arguments")
    out: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if not isinstance(arg, str) or not arg.strip() or \
                any(ord(c) < 32 for c in arg):
            raise ValueError(f"nmap extra arg {arg!r} is not a valid argument")
        arg = arg.strip()
        flag, eq, inline = arg.partition("=")
        if flag in _NMAP_EXTRA_NO_VALUE and not eq:
            out.append(arg); i += 1; continue
        if re.fullmatch(r"-T[0-5]", arg):
            out.append(arg); i += 1; continue
        if arg == "-T" and i + 1 < len(args) and str(args[i + 1]) in "012345":
            out += [arg, str(args[i + 1])]; i += 2; continue
        if flag in _NMAP_EXTRA_DURATION or flag in _NMAP_EXTRA_INT:
            value = inline if eq else (str(args[i + 1]) if i + 1 < len(args) else "")
            if not value:
                raise ValueError(f"nmap extra arg {flag} needs a value")
            if flag in _NMAP_EXTRA_DURATION:
                match = _DURATION_RE.match(value)
                if not match or float(match.group(1)) <= 0:
                    raise ValueError(
                        f"nmap extra arg {flag} value {value!r} is not a "
                        "positive duration (e.g. 60s, 5m)")
            else:
                lo, hi = _NMAP_EXTRA_INT[flag]
                if not value.isdigit() or not lo <= int(value) <= hi:
                    raise ValueError(
                        f"nmap extra arg {flag} value {value!r} must be "
                        f"an integer {lo}-{hi}")
            out.append(arg if eq else flag)
            if not eq:
                out.append(value); i += 1
            i += 1; continue
        for prefix, reason in _NMAP_EXTRA_DANGEROUS:
            if arg == prefix or arg.startswith(prefix):
                raise ValueError(
                    f"nmap extra arg {arg!r} is not allowed: {reason}. "
                    "Extra args are an allowlist (version depth, timing/"
                    "rate/retry tuning, -n, -6, -O, -v); see README")
        if not arg.startswith("-"):
            raise ValueError(
                f"nmap extra arg {arg!r} is not allowed: positional "
                "targets come from scope, never from config")
        raise ValueError(
            f"nmap extra arg {arg!r} is not allowed: not in the "
            "allowlist (version depth, timing/rate/retry tuning, "
            "-n, -6, -O, -v); see README")
    return out


#: Default discovery port set: the famous top-1000, exactly what a
#: plain ``nmap <ip>`` scans. Config ``nmap.top_ports`` overrides it.
NMAP_DEFAULT_TOP_PORTS = 1000
#: Host-timeout ceilings. Discovery over 1000 ports at -T3 with
#: --max-retries 2 and --max-parallelism 10 does not reliably finish
#: in 60s against a filtered host (retransmissions dominate), and a
#: host-timeout expiry silently truncates coverage - so discovery
#: gets 300s. Fingerprinting a handful of known-open ports keeps
#: 60s. These are ceilings, not targets: nmap exits as soon as the
#: scan is done, and extra_args can override either value.
NMAP_DISCOVERY_HOST_TIMEOUT = "300s"
NMAP_FINGERPRINT_HOST_TIMEOUT = "60s"


def _nmap_profile_args(profile: str, *, can_use_raw_sockets: bool = False,
                       host_timeout: str = NMAP_FINGERPRINT_HOST_TIMEOUT) -> list[str]:
    """Profile flags, without the port list.

    No ``-Pn``: host discovery runs the way plain ``nmap <ip>`` does
    (operator's call, v1.13.1). ``-Pn`` stays available as an explicit
    extra_arg, and the executor's AI remedy can still add it on retry
    when discovery probes are filtered.
    """
    common_tail = ["-T3", "--max-retries", "2",
                   "--host-timeout", host_timeout, "--max-parallelism", "10"]
    if profile == "safe":
        return ["--open", "-sV", "--version-light", *common_tail]
    if profile == "service":
        args = ["--open", "-sV", "--version-intensity", "7", *common_tail]
    else:  # vuln_opt_in
        args = ["--open", "-sV", "--version-light",
                "--script", "vuln", *common_tail]
    if can_use_raw_sockets:
        args += ["-O", "--osscan-limit"]
    return args


def nmap_executor_timeout_s(args: list[str]) -> float:
    """Executor ceiling for one nmap call: its --host-timeout + 30s.

    The last --host-timeout in the argv wins (extra_args are appended
    after the profile flags), so a configured longer host-timeout is
    never cut short by a shorter executor ceiling. Falls back to the
    discovery ceiling + margin when no parseable value is present.
    """
    seconds = None
    for i, arg in enumerate(args):
        value = None
        if arg == "--host-timeout" and i + 1 < len(args):
            value = str(args[i + 1])
        elif arg.startswith("--host-timeout="):
            value = arg.split("=", 1)[1]
        if value:
            match = _DURATION_RE.match(value)
            if match:
                factor = {"ms": 0.001, "s": 1.0, "m": 60.0, "h": 3600.0}
                seconds = float(match.group(1)) * factor[match.group(2) or "s"]
    if seconds is None:
        seconds = 300.0
    return seconds + 30.0


@dataclass(frozen=True)
class NmapResolution:
    """The resolved nmap settings actually used, for notes/manifest."""
    args: list[str]
    profile: str
    extra_args: tuple[str, ...]
    source: str

    def describe(self) -> str:
        extra = " ".join(self.extra_args) if self.extra_args else "(none)"
        return (f"nmap settings: profile={self.profile} "
                f"extra_args={extra} source={self.source}")


def _config_value(config, *names):
    for name in names:
        if isinstance(config, dict) and config.get(name) is not None:
            return config[name]
        if config is not None and not isinstance(config, dict) and \
                getattr(config, name, None) is not None:
            return getattr(config, name)
    return None


def resolve_nmap_args(ports=None, *, state_profile=None, config=None,
                      can_use_raw_sockets: bool = False,
                      top_ports: int | None = None) -> NmapResolution:
    """Resolve config/state nmap settings into the actual command args.

    Precedence: config.json ``nmap`` section (when a field is set)
    over the saved state profile over the ``safe`` default. Extra
    args are appended after the profile flags (so a timing extra
    overrides the profile's) and before ``-p`` (which extra args can
    never widen - ``-p`` is not allowlisted). With no config and a
    default state profile, discovery is the plain-``nmap <ip>`` port
    set (--top-ports 1000, host discovery on, no -Pn) with -sV
    service versions; fingerprinting known-open ports keeps the
    shorter host-timeout.
    """
    clean = sorted({int(port) for port in (ports or [])})
    if clean and any(port < 1 or port > 65535 for port in clean):
        raise ValueError("nmap ports out of range")
    if not clean and top_ports is None:
        # Discovery mode (nmap primary): top_ports from config/state,
        # defaulting to the plain-nmap top-1000 set.
        cfg_top = _config_value(config, "top_ports")
        top_ports = int(cfg_top or getattr(
            state_profile, "nmap_top_ports", NMAP_DEFAULT_TOP_PORTS)
            or NMAP_DEFAULT_TOP_PORTS)
    if top_ports is not None and not 1 <= int(top_ports) <= 65535:
        raise ValueError("nmap top_ports must be 1-65535")
    profile = getattr(state_profile, "nmap_profile", None) or "safe"
    extra = getattr(state_profile, "nmap_extra_args", None) or []
    source = "state profile" if (profile != "safe" or extra) else "default"
    cfg_profile = _config_value(config, "profile", "nmap_profile")
    cfg_extra = _config_value(config, "extra_args", "nmap_extra_args")
    if cfg_profile is not None or cfg_extra is not None:
        source = "config.json nmap"
    if cfg_profile is not None:
        profile = cfg_profile
    if cfg_extra is not None:
        extra = cfg_extra
    profile = validate_nmap_profile(profile)
    extra = validate_nmap_extra_args(extra)
    port_args = (["-p", ",".join(str(port) for port in clean)] if clean
                 else ["--top-ports", str(int(top_ports))])
    # Known-open ports (incl. the CDN 80,443 set) fingerprint fast;
    # top-ports discovery needs the longer ceiling (see constants).
    host_timeout = (NMAP_FINGERPRINT_HOST_TIMEOUT if clean
                    else NMAP_DISCOVERY_HOST_TIMEOUT)
    args = [*_nmap_profile_args(profile,
                                can_use_raw_sockets=can_use_raw_sockets,
                                host_timeout=host_timeout),
            *extra, *port_args]
    return NmapResolution(args=args, profile=profile,
                          extra_args=tuple(extra), source=source)


def nmap_service_args(ports, *, profile: str = "safe", extra_args=None,
                      can_use_raw_sockets: bool = False) -> list[str]:
    """Version detection on ports already known open — and only those.

    The port list is required, not optional: without `-p`, this call
    would re-run top-ports discovery even though naabu/tcp_scan
    already told us exactly which ports are open. `--open` (report
    only open ports), a 60s `--host-timeout` and a
    `--max-parallelism` cap keep one host's fingerprinting bounded.
    No `-Pn` by default (v1.13.1, operator's call); it remains an
    explicit extra_arg / executor-remedy option.
    ``profile``/``extra_args`` come from config/state via
    ``resolve_nmap_args`` (point 16); the defaults are unchanged, and
    no profile but the explicitly named ``vuln_opt_in`` runs scripts.
    """
    if not ports:
        raise ValueError("nmap_service_args needs the open ports to fingerprint")
    class _P:  # minimal state-profile shape for the resolver
        nmap_profile = profile
        nmap_extra_args = list(extra_args or [])
    return resolve_nmap_args(
        ports, state_profile=_P(),
        can_use_raw_sockets=can_use_raw_sockets).args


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
    # Verified against the official Kiterunner README
    # (github.com/assetnote/kiterunner): `kr scan <input> -w routes.kite`
    # replays a compiled .kite (ogl) wordlist with each route's own
    # method; a plain .txt wordlist is `kr brute <input> -w list.txt`.
    # There is NO `-m` flag - the old builder appended `-m GET`, which
    # made kr exit with an unknown-flag error on every run. Forcing a
    # method is `--force-method`, and only when the operator asked for
    # exactly one non-GET method (forcing GET would destroy the route
    # schemas that are the point of scan mode).
    mode = "scan" if wordlist.lower().endswith(".kite") else "brute"
    args = ["kr", mode, target, "-w", wordlist, "-o", "json",
            "--delay", f"{delay_ms}ms", "-q"]
    wanted = [m.upper() for m in (methods or ["GET"])]
    if wanted != ["GET"]:
        if len(wanted) != 1:
            raise ValueError(
                "kiterunner supports one forced method (--force-method); "
                f"got {wanted}")
        args += ["--force-method", wanted[0]]
    return args
