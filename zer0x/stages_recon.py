"""Stages one to six: scope, enumeration, wildcard, resolution, liveness, ports.

Each one follows the same shape: ask the tool, parse the machine output, write
typed state, record which path produced the evidence. When the binary is not
installed, the stage falls back to the standard-library path in `recon.py`
instead of failing the run, and says so in `state.tool_paths`.

The wildcard stage is not optional and not last: his document makes it the
mandatory first check, because a zone with a wildcard record makes every guessed
name look alive. A host that only resolves because of the wildcard is recorded
as `wildcard_suspect` and needs an independent signal before it is treated as
live.
"""

from __future__ import annotations

import inspect
import ipaddress
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from .interfaces import Artifact, ArtifactKind, BudgetExhausted, StageContext
from .recon import (
    fingerprint_from_response,
    parse_dnsx_jsonl,
    parse_httpx_jsonl,
    parse_naabu_jsonl,
    parse_nmap_xml,
    parse_subfinder_jsonl,
    product_versions,
    readable_file,
    resolve_name,
    tcp_scan,
    wildcard_baseline,
)
from .state import (
    AssetState,
    ComponentVersion,
    Confidence,
    Host,
    HttpFingerprint,
    PipelineStage,
    PortFinding,
    ToolPath,
    VersionSource,
)
from .console import console_of
from .toolargs import dnsx_args, httpx_args, naabu_args, nmap_service_args, subfinder_args
from .toolpaths import binary_for, logical_name

#: Per-tool ceilings. The old blanket 900s meant one hung tool could stall
#: a stage for 15 minutes (and the executor would retry the hang).
TOOL_TIMEOUTS_S = {
    "subfinder": 300.0, "dnsx": 180.0, "httpx": 180.0,
    "naabu": 300.0, "nmap": 300.0,
}
TIMEOUT_S = 300.0


def _run_tool(ctx: StageContext, argv: list[str], *, host: str, timeout_s: float | None = None):
    """Run one tool through the executor, or report that it is not installed."""
    if timeout_s is None:
        timeout_s = TOOL_TIMEOUTS_S.get(logical_name(argv[0]) if argv else "", TIMEOUT_S)
    runner = getattr(ctx, "executor", None)
    if runner is None:
        return ctx.tools.run(argv, host=host, timeout_s=timeout_s)
    return runner.run(argv, host=host, timeout_s=timeout_s)


def _progress(ctx: StageContext, stage: str, done: int, total: int, label: str) -> None:
    console = console_of(ctx)
    if console is not None:
        console.progress(stage, done, total, label)


def _open_or_probe(address: str, port: int, state) -> tuple[int, ...]:
    from .recon import tcp_open

    return (port,) if tcp_open(address, port, timeout_s=state.profile.tcp_timeout_s) else ()


def _usable(result) -> bool:
    """A tool that ran. A missing binary returns 127, and that is the fallback signal."""
    return getattr(result, "exit_code", 1) == 0


def _write_targets(ctx: StageContext, name: str, hosts: list[str]) -> Path:
    """A tool that reads a list gets a file: the runner protocol has no stdin."""
    path = ctx.workdir / f"{name}-targets.txt"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(hosts) + "\n", encoding="utf-8")
    return path


def _probe(ctx: StageContext, url: str, *, max_bytes: int = 400_000,
           timeout_s: float | None = None):
    """One governed GET for a liveness or fingerprint question.

    Liveness probes get the short probe timeout (5s), not the 15s crawl
    timeout: a dead host must fail fast. Fetchers that do not accept a
    timeout (test fakes) are called the old way.
    """
    fetcher = ctx.fetcher
    if fetcher is None:
        raise RuntimeError("no fetcher configured")
    if timeout_s is None:
        timeout_s = getattr(ctx.state.profile, "probe_timeout_s", 5.0)
    method = getattr(fetcher, "probe", None) or fetcher.get
    try:
        params = inspect.signature(method).parameters
    except (TypeError, ValueError):
        params = {}
    if "timeout_s" in params or any(
            p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return method(url, max_bytes=max_bytes, timeout_s=timeout_s)
    return method(url, max_bytes=max_bytes)


class ScopeStage:
    """Validates the run before a single packet leaves: permission, scope, budgets."""

    name = PipelineStage.SCOPE
    touches_target = False
    outputs = ArtifactKind.SCOPE

    def run(self, ctx: StageContext) -> Artifact:
        state = ctx.state
        notes: list[str] = []
        apex = state.scope.apex
        decision = ctx.gate.check(apex)
        if not decision.allowed:
            raise PermissionError(f"apex {apex} is refused by the scope gate: {decision.reason}")
        if state.authorization.expires_on is None:
            notes.append("no expiry date recorded for this run")
        if state.scope.fixture_mode:
            notes.append("fixture mode: loopback target, no external enumeration")
        if apex not in state.hosts:
            host = Host(host=apex, sources=["scope"], state=AssetState.DISCOVERED)
            state.hosts[apex] = host
            ctx.store.upsert_host(host)
        ctx.store.append_event("scope_checked", host=apex, reason=decision.reason)
        state.tool_paths[PipelineStage.SCOPE.value] = ToolPath.NONE.value
        return Artifact.of(ArtifactKind.SCOPE, PipelineStage.SCOPE, [apex], notes)


class EnumerateStage:
    """subfinder when installed, crt.sh otherwise, apex always."""

    name = PipelineStage.ENUMERATE
    touches_target = False
    outputs = ArtifactKind.HOSTS

    def run(self, ctx: StageContext) -> Artifact:
        state = ctx.state
        notes: list[str] = []
        apex = state.scope.apex
        found: dict[str, set[str]] = {apex: {"scope"}}

        used_external = False
        if state.scope.fixture_mode:
            notes.append("fixture mode: no external subdomain sources were queried")
        elif state.scope.scope_only:
            notes.append("scope-only mode: no subdomain enumeration (subfinder/crt.sh skipped)")
        else:
            binary = binary_for(ctx, "subfinder")
            result = (_run_tool(ctx, [binary, *subfinder_args(apex)], host=apex)
                      if binary else None)
            if result is None:
                notes.append("subfinder not found (verified): enumeration used crt.sh and the apex only")
            elif _usable(result) and readable_file(getattr(result, "stdout_path", None)):
                for name, source in parse_subfinder_jsonl(result.stdout_path):
                    found.setdefault(name, set()).add(f"subfinder:{source}")
                used_external = True
            else:
                # Never parse a stub/empty stdout_path: Path("") is
                # Path("."), and reading it crashed the whole run with
                # IsADirectoryError. Fall back to crt.sh + apex.
                notes.append(
                    "subfinder did not run (exit "
                    f"{getattr(result, 'exit_code', '?')}): enumeration used crt.sh and the apex only"
                )

        if ctx.fetcher is not None and not state.scope.fixture_mode and not state.scope.scope_only:
            try:
                status, _headers, _ctype, body = _probe(
                    ctx, f"https://crt.sh/?q=%25.{apex}&output=json",
                    max_bytes=2_000_000, timeout_s=30.0,
                )
                if status == 200 and body.strip().startswith("["):
                    import json

                    for row in json.loads(body):
                        for name in str(row.get("name_value") or "").splitlines():
                            clean = name.strip().lower().lstrip("*.").rstrip(".")
                            if clean.endswith(apex):
                                found.setdefault(clean, set()).add("crt.sh")
                    used_external = True
            except Exception as exc:  # crt.sh is slow and often rate limited
                notes.append(f"crt.sh unavailable ({type(exc).__name__}); names from other sources only")

        kept = 0
        for name in sorted(found):
            if kept >= state.scope.max_hosts:
                notes.append(f"host cap {state.scope.max_hosts} reached: {len(found) - kept} names dropped")
                break
            decision = ctx.gate.check(name)
            if not decision.allowed:
                notes.append(f"{name}: refused by the scope gate ({decision.reason})")
                continue
            kept += 1
            host = state.hosts.get(name)
            if host is None:
                host = Host(host=name, sources=sorted(found[name]), state=AssetState.DISCOVERED)
                state.hosts[name] = host
            else:
                host.sources = sorted(set(host.sources) | found[name])
            ctx.store.upsert_host(host)

        state.tool_paths[PipelineStage.ENUMERATE.value] = (
            ToolPath.EXTERNAL.value if used_external else ToolPath.BUILTIN.value
        )
        return Artifact.of(ArtifactKind.HOSTS, PipelineStage.ENUMERATE, list(state.hosts.values()), notes)


class WildcardStage:
    """The mandatory baseline: what does a name that cannot exist resolve to?"""

    name = PipelineStage.WILDCARD
    touches_target = False
    outputs = ArtifactKind.HOSTS

    def run(self, ctx: StageContext) -> Artifact:
        state = ctx.state
        notes: list[str] = []
        apex = state.scope.apex
        wildcard_ips: set[str] = set()

        dnsx_result = None
        dnsx_binary = binary_for(ctx, "dnsx")
        if not state.scope.fixture_mode and dnsx_binary:
            target_file = _write_targets(ctx, "dnsx", sorted(state.hosts))
            dnsx_result = _run_tool(
                ctx,
                [dnsx_binary, *dnsx_args(wildcard_threshold=state.profile.wildcard_threshold), "-l", str(target_file)],
                host=apex,
            )
        if dnsx_result is not None and _usable(dnsx_result):
            rows = parse_dnsx_jsonl(dnsx_result.stdout_path)
            for name, row in rows.items():
                host = state.hosts.get(name)
                if host is None:
                    continue
                if row.get("wildcard"):
                    wildcard_ips.update(row.get("a", []))
                host.ips = row.get("a", [])
                host.cnames = row.get("cname", [])
            state.tool_paths[PipelineStage.WILDCARD.value] = ToolPath.EXTERNAL.value
        else:
            if not state.scope.fixture_mode:
                wildcard_ips = wildcard_baseline(apex, probes=state.profile.wildcard_threshold)
            names = list(state.hosts)
            def _resolve(name: str):
                started = time.monotonic()
                if name == apex and state.scope.fixture_mode:
                    return name, ["127.0.0.1"], 0.0
                return name, resolve_name(name)[0], time.monotonic() - started
            timings: dict[str, float] = {}
            with ThreadPoolExecutor(max_workers=min(20, max(1, len(names)))) as pool:
                futures = [pool.submit(_resolve, name) for name in names]
                for done, future in enumerate(as_completed(futures), 1):
                    name, ips, seconds = future.result()
                    state.hosts[name].ips = ips
                    timings[name] = seconds
                    _progress(ctx, "wildcard", done, len(names),
                              f"names resolved ({name} {seconds:.1f}s)")
            if timings:
                slowest = max(timings, key=timings.get)
                notes.append(f"dns resolve: {len(names)} names in parallel, "
                             f"slowest {slowest} {timings[slowest]:.1f}s")
            state.tool_paths[PipelineStage.WILDCARD.value] = ToolPath.BUILTIN.value
            notes.append(
                "dnsx did not run: the wildcard baseline used "
                f"{state.profile.wildcard_threshold} random labels via getaddrinfo"
            )

        if wildcard_ips:
            notes.append(f"wildcard zone: {len(wildcard_ips)} address(es) answer for a name that cannot exist")

        resolved = 0
        for name, host in list(state.hosts.items()):
            if host.state is not AssetState.DISCOVERED:
                continue
            if not host.ips:
                ctx.set_state(name, AssetState.NXDOMAIN, reason="no A/AAAA record")
                continue
            resolved += 1
            only_wildcard = wildcard_ips and set(host.ips) <= wildcard_ips
            if only_wildcard and name != apex:
                ctx.set_state(
                    name,
                    AssetState.WILDCARD_SUSPECT,
                    reason="resolves only to the wildcard address set",
                    evidence=",".join(sorted(host.ips)),
                )
                continue
            ctx.set_state(
                name, AssetState.RESOLVED, reason=f"{len(host.ips)} address(es)", evidence=",".join(host.ips)
            )

        return Artifact.of(ArtifactKind.HOSTS, PipelineStage.WILDCARD, list(state.hosts.values()), notes)


class ResolveStage:
    """Shared infrastructure, set aside rather than dropped.

    Twelve names on one address are usually one load balancer, not twelve hosts.
    His document says set them aside; the run keeps them, tags the group, and
    crawls the group once rather than twelve times.
    """

    name = PipelineStage.RESOLVE
    touches_target = False
    outputs = ArtifactKind.HOSTS

    def run(self, ctx: StageContext) -> Artifact:
        state = ctx.state
        notes: list[str] = []
        by_ip: dict[str, list[str]] = {}
        for host in state.hosts.values():
            if host.state not in (AssetState.RESOLVED, AssetState.WILDCARD_SUSPECT, AssetState.ALIVE):
                continue
            for ip in host.ips:
                by_ip.setdefault(ip, []).append(host.host)
        for ip, hosts in sorted(by_ip.items()):
            if len(hosts) < 2:
                continue
            try:
                network = ipaddress.ip_network(f"{ip}/24", strict=False)
                key = f"net:{network}"
            except ValueError:
                key = f"ip:{ip}"
            for name in hosts:
                host = state.hosts[name]
                host.infra_group = key
                ctx.store.upsert_host(host)
            notes.append(f"{len(hosts)} names share {ip} ({key})")

        # Subdomain takeover, deterministic half: a subdomain whose CNAME
        # points at a known-takeoverable service that no longer resolves
        # is a suspect, with the CNAME as evidence. This is DNS only — it
        # does not touch a live target — so it lives here, right after
        # resolve, where the CNAMEs are known. The Subzy half (HTTP
        # fingerprints) runs in the liveness stage, which already touches
        # live targets. A bare NXDOMAIN with no CNAME is never a suspect.
        if not state.scope.fixture_mode:
            from .takeover import check_all

            for suspect in check_all(state):
                state.takeover_suspects.append(suspect)
                ctx.store.add_takeover_suspect(suspect)
                notes.append(
                    f"takeover suspect (dns): {suspect.host} -> {suspect.cname_target} "
                    f"({suspect.service})"
                )
        return Artifact.of(ArtifactKind.HOSTS, PipelineStage.RESOLVE, list(state.hosts.values()), notes)


class LivenessStage:
    """httpx when installed, one governed GET otherwise.

    The states this writes are the point: `alive` is an HTTP answer, `http_error`
    is a 4xx/5xx (up and refusing), `challenged` is a WAF interstitial, and
    `filtered`/`refused` are the two different ways of not answering. None of
    them is called "dead".
    """

    name = PipelineStage.LIVENESS
    touches_target = True
    outputs = ArtifactKind.HOSTS

    def run(self, ctx: StageContext) -> Artifact:
        state = ctx.state
        notes: list[str] = []
        targets = [
            h for h in state.hosts.values()
            if h.state in (AssetState.RESOLVED, AssetState.WILDCARD_SUSPECT)
        ]

        # Subdomain takeover, Subzy half: every discovered subdomain with a
        # CNAME is checked against the can-i-take-over-xyz fingerprints in
        # its own HTTP response. Subzy missing (exit 127) is not an error —
        # the deterministic DNS check in the resolve stage already ran, and
        # this step just adds nothing. Suspects are recorded, never dropped.
        if not state.scope.fixture_mode:
            from .takeover import run_subzy_check

            cname_hosts = [
                h.host for h in state.hosts.values()
                if h.cnames and h.host != state.scope.apex_host
            ]
            if cname_hosts:
                for suspect in run_subzy_check(ctx, cname_hosts):
                    state.takeover_suspects.append(suspect)
                    ctx.store.add_takeover_suspect(suspect)
                    notes.append(
                        f"takeover suspect (subzy): {suspect.host} "
                        f"({suspect.service or 'fingerprint match'})"
                    )

        if not targets:
            return Artifact.of(ArtifactKind.HOSTS, PipelineStage.LIVENESS, [], ["no host to check"])

        binary = binary_for(ctx, "httpx")
        result = None
        if binary:
            console = console_of(ctx)
            if console is not None:
                console.line(f"[liveness] {binary.rsplit('/', 1)[-1]} probing "
                             f"{len(targets)} hosts...")
            target_file = _write_targets(ctx, "httpx", [h.host for h in targets])
            started = time.monotonic()
            result = _run_tool(
                ctx,
                [binary, *httpx_args(state.profile), "-l", str(target_file)],
                host=targets[0].host,
            )
            notes.append(f"httpx ({binary}) took {time.monotonic() - started:.1f}s "
                         f"for {len(targets)} hosts")
        if result is not None and _usable(result):
            fingerprints = parse_httpx_jsonl(result.stdout_path)
            path = ToolPath.EXTERNAL
            notes.append(f"httpx returned {len(fingerprints)} fingerprints")
        else:
            fingerprints = {}
            path = ToolPath.BUILTIN
            notes.append("httpx did not run: liveness used parallel governed GETs, "
                         f"{state.profile.probe_timeout_s:.0f}s timeout per scheme")
        state.tool_paths[PipelineStage.LIVENESS.value] = path.value

        # Built-in probes run in parallel: sequentially, 9 dead hosts at
        # https+http x 15s took ~3 minutes. Probing is threaded; applying
        # results (state/store writes) stays sequential, in target order.
        probed: dict[str, HttpFingerprint | None] = {}
        if path is ToolPath.BUILTIN:
            def _probe_host(host: Host):
                started = time.monotonic()
                host_notes: list[str] = []
                fingerprint = self._builtin_probe(ctx, host, host_notes)
                return host.host, fingerprint, host_notes, time.monotonic() - started
            with ThreadPoolExecutor(max_workers=min(20, len(targets))) as pool:
                futures = [pool.submit(_probe_host, host) for host in targets]
                for done, future in enumerate(as_completed(futures), 1):
                    name, fingerprint, host_notes, seconds = future.result()
                    probed[name] = fingerprint
                    notes.extend(host_notes)
                    _progress(ctx, "liveness", done, len(targets),
                              f"hosts checked ({name} {seconds:.1f}s)")

        for host in targets:
            fingerprint = fingerprints.get(host.host)
            if fingerprint is None and path is ToolPath.BUILTIN:
                fingerprint = probed.get(host.host)
            if fingerprint is None:
                if host.state is AssetState.WILDCARD_SUSPECT:
                    notes.append(f"{host.host}: wildcard suspect did not answer, left out of the body")
                    continue
                if host.state is AssetState.RESOLVED:
                    ctx.set_state(
                        host.host,
                        AssetState.FILTERED,
                        reason=(
                            "httpx returned no answer for this host"
                            if path is ToolPath.EXTERNAL
                            else "no HTTP answer on the probed ports"
                        ),
                    )
                continue
            self._apply(ctx, host, fingerprint, path)

        # The widened AI surface starts here: host kind and crawl depth are
        # judgement calls, and both are cheap compared with a wrong crawl.
        # In single-shot mode they are deferred to the end-of-run
        # conversation instead: the crawl below uses the rule-based
        # default (`crawl.worth_deep`), and the model's answers are
        # recorded for the report, not acted on for crawl depth.
        if getattr(ctx, "single_shot", False):
            notes.append(
                "AI deferred (single-shot mode): host_kind / deep_crawl "
                "will be asked once, after correlate; crawl used the rule"
            )
        else:
            from .decide import run_decisions
            from .actions import DecisionKind

            run_decisions(ctx, [DecisionKind.HOST_KIND, DecisionKind.DEEP_CRAWL])
        return Artifact.of(ArtifactKind.HOSTS, PipelineStage.LIVENESS, list(state.hosts.values()), notes)

    # -- helpers -------------------------------------------------------- #

    def _builtin_probe(self, ctx: StageContext, host: Host, notes: list[str]) -> HttpFingerprint | None:
        for scheme in ("https", "http"):
            url = f"{scheme}://{host.host}"
            try:
                status, headers, content_type, body = _probe(ctx, url)
            except BudgetExhausted:
                raise
            except Exception as exc:
                notes.append(f"{host.host}: {scheme} probe failed ({type(exc).__name__})")
                continue
            return fingerprint_from_response(url, status, headers, content_type, body)
        return None

    def _apply(self, ctx: StageContext, host: Host, fingerprint: HttpFingerprint, path: ToolPath) -> None:
        """Write the fingerprint, then the state, then the versions. In that order:
        a transition re-reads the row, so anything set after it must be saved after it."""
        from .challenge import detect_challenge

        host.http = fingerprint
        host.probe_path = path
        challenge = detect_challenge(
            status_code=fingerprint.status_code,
            headers={"server": fingerprint.server},
            body="",
            cdn=fingerprint.cdn,
        )
        target = AssetState.ALIVE
        reason = f"HTTP {fingerprint.status_code}"
        if challenge is not None:
            host.challenge = challenge
            target = AssetState.CHALLENGED
            reason = f"{challenge.provider.value} {challenge.page_type or 'challenge'}"
        elif fingerprint.status_code >= 500:
            target = AssetState.HTTP_ERROR
        elif fingerprint.status_code == 0:
            target = AssetState.FILTERED
            reason = "no HTTP status in the answer"

        # Persist the fingerprint first: a transition re-reads the row from the
        # store, so anything written after it is lost.
        ctx.store.upsert_host(host)
        if host.state is not target:
            try:
                host = ctx.set_state(host.host, target, reason=reason, evidence=fingerprint.url)
            except Exception as exc:  # a refused transition is recorded, not hidden
                ctx.store.append_event("transition_refused", host=host.host, reason=str(exc))

        for product, version in product_versions(fingerprint.server, fingerprint.tech):
            if any(v.name == product for v in host.versions):
                continue
            host.versions.append(
                ComponentVersion(
                    name=product,
                    version=version,
                    source=VersionSource.HEADER,
                    evidence_ref=f"server header on {fingerprint.url}",
                    confidence=Confidence.CONFIRMED,
                )
            )
        ctx.state.hosts[host.host] = host
        ctx.store.upsert_host(host)


class PortScanStage:
    """naabu for the port list, nmap for the service behind it.

    `-exclude-cdn` is the one flag that pays for itself: on a CDN-fronted host
    every open port belongs to the edge, not to the target. The vuln profile is
    a flag on the profile (`nmap_profile="vuln_opt_in"`), off by default.
    """

    name = PipelineStage.PORTSCAN
    touches_target = True
    outputs = ArtifactKind.PORTS

    def run(self, ctx: StageContext) -> Artifact:
        state = ctx.state
        notes: list[str] = []
        hosts = [
            h for h in state.hosts.values()
            if h.state in (AssetState.ALIVE, AssetState.HTTP_ERROR, AssetState.CHALLENGED)
        ]
        if not hosts:
            return Artifact.of(ArtifactKind.PORTS, PipelineStage.PORTSCAN, [], ["no answering host to scan"])

        used = False
        binary = binary_for(ctx, "naabu")
        result = None
        if binary:
            target_file = _write_targets(ctx, "naabu", [h.host for h in hosts])
            result = _run_tool(
                ctx,
                [binary, *naabu_args(exclude_cdn=state.profile.exclude_cdn_ports), "-list", str(target_file)],
                host=hosts[0].host,
            )
        if result is not None and _usable(result):
            open_ports = parse_naabu_jsonl(result.stdout_path)
            used = True
            for host in hosts:
                for port in open_ports.get(host.host, []):
                    host.ports.append(PortFinding(port=port))
                ctx.store.upsert_host(host)
        else:
            notes.append("naabu did not run: ports came from a connect scan on a short list")

        if not used:
            todo = [host for host in hosts if not host.ports]
            def _scan(host: Host):
                started = time.monotonic()
                address = host.ips[0] if host.ips else host.host
                if state.scope.fixture_mode:
                    address = host.host.split(":")[0]
                ports = tcp_scan(address, timeout_s=state.profile.tcp_timeout_s)
                if ":" in host.host:
                    try:
                        explicit = int(host.host.rsplit(":", 1)[1])
                    except ValueError:
                        explicit = 0
                    if explicit and explicit not in ports and explicit in _open_or_probe(address, explicit, state):
                        ports.append(explicit)
                return host, ports, time.monotonic() - started
            scanned: dict[str, list[int]] = {}
            if todo:
                with ThreadPoolExecutor(max_workers=min(10, len(todo))) as pool:
                    futures = [pool.submit(_scan, host) for host in todo]
                    for done, future in enumerate(as_completed(futures), 1):
                        host, ports, seconds = future.result()
                        scanned[host.host] = ports
                        _progress(ctx, "portscan", done, len(todo),
                                  f"hosts scanned ({host.host} {seconds:.1f}s)")
            for host in todo:
                for port in scanned.get(host.host, []):
                    host.ports.append(PortFinding(port=port))
                ctx.store.upsert_host(host)

        # Service versions: nmap when present, otherwise the banner the HTTP
        # answer already gave us. A port with no service is still a port.
        #
        # nmap fingerprints ONLY the ports already found open for each host
        # (`-p <list>` in nmap_service_args). The old call passed no `-p`, so
        # nmap scanned its default top-1000 ports with -sV on top of the
        # discovery we had already done — heavy enough to freeze Kali in a
        # VM — and then `break`ed after the first host, applying that one
        # result to every host. Now: one bounded, sequential nmap call per
        # host with open ports (never parallel nmap processes), each parsed
        # from its own XML; a host with no open ports gets no nmap call.
        targets = [host for host in hosts if host.ports]
        nmap_binary = binary_for(ctx, "nmap") if targets else None
        nmap_ran = False
        if targets and not nmap_binary:
            notes.append("nmap did not run: services are named from the HTTP answer only")
        for done, host in enumerate(targets if nmap_binary else [], 1):
            open_ports = sorted({finding.port for finding in host.ports})
            _progress(ctx, "portscan", done, len(targets),
                      f"nmap hosts ({host.host}, {len(open_ports)} ports)")
            out = ctx.workdir / f"nmap-{host.host.replace(':', '_')}.xml"
            try:
                # --host-timeout is 60s; 90s of executor ceiling covers
                # startup without letting one host hang the stage.
                result = _run_tool(
                    ctx,
                    [nmap_binary, *nmap_service_args(open_ports),
                     "-oX", str(out), host.host],
                    host=host.host,
                    timeout_s=90.0,
                )
            except Exception as exc:  # a failed fingerprint is not a failed stage
                notes.append(
                    f"nmap failed on {host.host} ({type(exc).__name__}): "
                    f"keeping {len(open_ports)} open ports already found"
                )
                continue
            if not _usable(result):
                timed_out = (
                    getattr(result, "note", "") == "timeout"
                    or getattr(result, "exit_code", 0) == 124
                )
                notes.append(
                    f"nmap {'timed out' if timed_out else 'failed'} on {host.host}: "
                    f"keeping {len(open_ports)} open ports already found"
                )
                continue
            nmap_ran = True
            # The XML is the -oX file; stdout_path is nmap's text output.
            parsed = parse_nmap_xml(out if out.is_file() else None)
            findings = [
                finding
                for host_findings in parsed.values()
                for finding in host_findings
                if finding.port in open_ports
            ]
            if findings:
                # Merge, never drop: a port naabu/tcp_scan found open stays
                # even if nmap did not report it back.
                by_port = {finding.port: finding for finding in host.ports}
                by_port.update({finding.port: finding for finding in findings})
                host.ports = [by_port[port] for port in sorted(by_port)]
                ctx.store.upsert_host(host)
        state.tool_paths[PipelineStage.PORTSCAN.value] = (
            ToolPath.EXTERNAL.value if (used or nmap_ran) else ToolPath.BUILTIN.value
        )
        return Artifact.of(ArtifactKind.PORTS, PipelineStage.PORTSCAN, hosts, notes)
