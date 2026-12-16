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
import urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from .interfaces import Artifact, ArtifactKind, BudgetExhausted, StageContext
from .recon import (
    BUILTIN_PORTS,
    fingerprint_from_response,
    parse_dnsx_jsonl,
    parse_httpx_jsonl,
    parse_naabu_jsonl,
    parse_nmap_xml,
    parse_subfinder_jsonl,
    product_versions,
    readable_file,
    resolve_name,
    resolve_status,
    tcp_scan,
    valid_ips,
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
from .toolargs import (
    dnsx_args, httpx_args, naabu_args_for_target, nmap_executor_timeout_s,
    resolve_nmap_args, subfinder_args,
)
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


def _warn(ctx: StageContext, message: str) -> None:
    """One loud line, at the moment a stage falls back or is partial.

    A report note is not enough: enumerate finishing in 0.0s with one
    host because subfinder was not on PATH looked exactly like a fast
    success. Fast-but-incomplete must never masquerade as complete.
    """
    console = console_of(ctx)
    if console is not None:
        console.warn(message)


def _open_or_probe(address: str, port: int, state) -> tuple[int, ...]:
    # Same accuracy rule as tcp_scan: a timed-out connect is rechecked
    # at the longer timeout before the port is called closed.
    ports = tcp_scan(
        address, (port,), timeout_s=state.profile.tcp_timeout_s,
        recheck_timeout_s=state.profile.tcp_recheck_timeout_s)
    return (port,) if port in ports else ()


def _usable(result) -> bool:
    """A tool that ran. A missing binary returns 127, and that is the fallback signal."""
    return getattr(result, "exit_code", 1) == 0


def _timed_out(result) -> bool:
    """The executor ceiling killed this tool: its output is partial.

    Partial is not empty and not complete. Stages parse what was
    printed, fall back for what was not checked, and say so in the
    notes - a timed-out tool must never read as a clean full result.
    """
    return (
        getattr(result, "exit_code", 0) == 124
        or getattr(result, "note", "") == "timeout"
        or "tool timed out" in str(getattr(result, "note", ""))
        or str(getattr(result, "stderr_tail", "")).strip() == "timeout"
    )


def _is_timeout_error(exc: BaseException) -> bool:
    """Did this probe fail by running out of time (retry slower), as
    opposed to refused/TLS/DNS (an answer; retrying changes nothing)?"""
    import ssl
    import urllib.error

    if isinstance(exc, (TimeoutError, socket.timeout, ssl.SSLError)) and (
            isinstance(exc, (TimeoutError, socket.timeout))
            or "timed out" in str(exc).lower() or "timeout" in str(exc).lower()):
        return True
    reason = getattr(exc, "reason", None)
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return True
    if isinstance(exc, urllib.error.URLError):
        text = str(reason or exc).lower()
        return "timed out" in text or "timeout" in text
    return "timed out" in str(exc).lower()


def _write_targets(ctx: StageContext, name: str, hosts: list[str]) -> Path:
    """A tool that reads a list gets a file: the runner protocol has no stdin."""
    path = ctx.workdir / f"{name}-targets.txt"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(hosts) + "\n", encoding="utf-8")
    return path


#: Browser-like headers for the liveness *recheck* only. The primary probe
#: stays honest (zer0x UA / httpx default); when a working site answers
#: 401/403/406/429/503 to that, one recheck the way a browser asks it
#: decides whether the host is really refusing or just refusing the probe.
BROWSER_HEADERS = {
    "User-Agent": ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                   "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}
#: Error statuses worth a browser-header recheck (UA/WAF-shaped refusals).
#: A distinct 404 is an answer, not a probe refusal, and is not rechecked.
RECHECK_STATUSES = frozenset({401, 403, 406, 429, 503})


def _probe(ctx: StageContext, url: str, *, max_bytes: int = 400_000,
           timeout_s: float | None = None, passive: bool = False,
           headers: dict[str, str] | None = None):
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
    method = (getattr(fetcher, "passive", None) if passive else None) \
        or getattr(fetcher, "probe", None) or fetcher.get
    try:
        params = inspect.signature(method).parameters
    except (TypeError, ValueError):
        params = {}
    kwargs: dict = {"max_bytes": max_bytes}
    if "timeout_s" in params or any(
            p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        kwargs["timeout_s"] = timeout_s
    if headers and ("extra_headers" in params or any(
            p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())):
        kwargs["extra_headers"] = headers
    return method(url, **kwargs)


def _probe_meta(ctx: StageContext, url: str, *, max_bytes: int = 400_000,
                timeout_s: float | None = None,
                headers: dict[str, str] | None = None):
    """(tuple, Response|None): redirect final_url/chain/error included.

    Liveness must classify the FINAL destination. The tuple shape
    discards final_url, which is how a bare 301 read as alive even
    when it pointed at a dead/external target.
    """
    fetcher = ctx.fetcher
    if fetcher is None:
        raise RuntimeError("no fetcher configured")
    if timeout_s is None:
        timeout_s = getattr(ctx.state.profile, "probe_timeout_s", 5.0)
    fetch_response = getattr(fetcher, "fetch_response", None)
    if callable(fetch_response):
        kwargs: dict = {"kind": "probe", "max_bytes": max_bytes}
        try:
            params = inspect.signature(fetch_response).parameters
        except (TypeError, ValueError):
            params = {}
        if "timeout_s" in params or any(
                p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
            kwargs["timeout_s"] = timeout_s
        if headers and ("extra_headers" in params or any(
                p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())):
            kwargs["extra_headers"] = headers
        response = fetch_response(url, **kwargs)
        return response.as_tuple(), response
    return _probe(ctx, url, max_bytes=max_bytes, timeout_s=timeout_s,
                  headers=headers), None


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
        elif not state.authorization.covers(__import__("datetime").date.today()):
            # Point 17: informational only - no paperwork gate, the
            # run proceeds (operator decision, see QA.md phase 4).
            notes.append(
                "authorization expiry date in saved state is in the "
                f"past ({state.authorization.expires_on.isoformat()}): "
                "informational only, run proceeds")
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
                notes.append("subfinder did not run (not found): enumeration used crt.sh and the apex only")
                _warn(ctx, "[enumerate] subfinder did not run (not found on PATH) - "
                           "subdomain enumeration incomplete. Check PATH / run zer0x doctor")
            elif readable_file(getattr(result, "stdout_path", None)):
                # Parse even a timed-out tool's partial output: names it
                # already printed are real evidence. But say plainly
                # that enumeration is incomplete, so a missing name is
                # a known coverage limit, not proof it does not exist.
                rows = parse_subfinder_jsonl(result.stdout_path)
                for name, source in rows:
                    found.setdefault(name, set()).add(f"subfinder:{source}")
                if rows:
                    from collections import Counter
                    by_source = Counter(source for _n, source in rows)
                    notes.append(
                        f"subfinder: {len(rows)} names in "
                        f"{getattr(result, 'duration_s', 0):.1f}s from "
                        f"{len(by_source)} source(s) ("
                        + ", ".join(f"{k}:{v}" for k, v in by_source.most_common(6))
                        + "); slow sources are waited out, no time limit "
                        "that would lose names")
                if _usable(result):
                    used_external = True
                elif _timed_out(result):
                    used_external = bool(rows)
                    notes.append(
                        f"subfinder timed out: kept {len(rows)} names from its "
                        "partial output; enumeration incomplete (crt.sh + apex also used)")
                    _warn(ctx, "[enumerate] subfinder timed out - enumeration incomplete")
                else:
                    notes.append(
                        "subfinder did not run (exit "
                        f"{getattr(result, 'exit_code', '?')}): enumeration used crt.sh and the apex only"
                    )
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
                    max_bytes=2_000_000, timeout_s=30.0, passive=True,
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

        if (not state.scope.fixture_mode and not state.scope.scope_only
                and len(found) <= 1):
            notes.append("enumeration found no subdomains: only the apex will be scanned")
            _warn(ctx, "[enumerate] no subdomains found - only the apex will be "
                       "scanned. If that is unexpected, check PATH / run zer0x doctor")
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

        unchecked: set[str] = set()

        def _resolve_parallel(names: list[str]) -> None:
            """Builtin resolution, parallel workers, sequential application.

            Workers only ask DNS questions; state writes happen here, in
            the input order, after the pool - so results and ordering are
            identical to a sequential run. A worker that raises, or a
            temporary resolver failure, marks that name unchecked: it is
            left DISCOVERED, never relabelled NXDOMAIN, and named in a
            note. One bad name cannot lose the others.
            """
            def _resolve(name: str):
                started = time.monotonic()
                if name == apex and state.scope.fixture_mode:
                    return name, ["127.0.0.1"], "resolved", 0.0, ""
                try:
                    ips, _cnames, status = resolve_status(name)
                    return name, ips, status, time.monotonic() - started, ""
                except Exception as exc:
                    return name, [], "error", time.monotonic() - started, type(exc).__name__

            results: dict[str, tuple] = {}
            if names:
                with ThreadPoolExecutor(max_workers=min(20, len(names))) as pool:
                    futures = {pool.submit(_resolve, name): name for name in names}
                    for done, future in enumerate(as_completed(futures), 1):
                        name = futures[future]
                        try:
                            result = future.result()
                        except Exception as exc:  # _resolve guards itself; belt and braces
                            result = (name, [], "error", 0.0, type(exc).__name__)
                        results[name] = result
                        _progress(ctx, "wildcard", done, len(names),
                                  f"names resolved ({name} {result[3]:.1f}s)")
            timings: dict[str, float] = {}
            for name in names:  # input order, not completion order
                _name, ips, status, seconds, error = results[name]
                timings[name] = seconds
                if status in ("temporary", "error"):
                    unchecked.add(name)
                    notes.append(
                        f"{name}: DNS lookup inconclusive "
                        f"({error or 'temporary resolver failure'}), left unchecked - "
                        "not NXDOMAIN")
                    continue
                state.hosts[name].ips = ips
            if timings:
                slowest = max(timings, key=timings.get)
                notes.append(f"dns resolve: {len(names)} names in parallel, "
                             f"slowest {slowest} {timings[slowest]:.1f}s")

        dnsx_result = None
        dnsx_binary = binary_for(ctx, "dnsx")
        if not state.scope.fixture_mode and dnsx_binary:
            target_file = _write_targets(ctx, "dnsx", sorted(state.hosts))
            dnsx_result = _run_tool(
                ctx,
                [dnsx_binary, *dnsx_args(wildcard_threshold=state.profile.wildcard_threshold), "-l", str(target_file)],
                host=apex,
            )
        dnsx_rows = {}
        if dnsx_result is not None and readable_file(getattr(dnsx_result, "stdout_path", None)):
            dnsx_rows = parse_dnsx_jsonl(dnsx_result.stdout_path)
        if dnsx_result is not None and (_usable(dnsx_result) or dnsx_rows):
            for name, row in dnsx_rows.items():
                host = state.hosts.get(name)
                if host is None:
                    continue
                if row.get("wildcard"):
                    wildcard_ips.update(row.get("a", []))
                # Union, never overwrite: every A/AAAA address from any
                # source stays inventoried on the host.
                host.ips = valid_ips([*host.ips, *row.get("a", []),
                                      *row.get("aaaa", [])])
                host.cnames = sorted({*host.cnames, *row.get("cname", [])})
            state.tool_paths[PipelineStage.WILDCARD.value] = ToolPath.EXTERNAL.value
            # dnsx JSON has no reliable "wildcard" field (the parser's
            # flag is almost always absent), so trusting it left
            # wildcard_ips empty whenever dnsx ran: every name that
            # resolved only via the wildcard was marked RESOLVED, then
            # liveness got a generic answer and called it ALIVE. The
            # random-label baseline is the evidence; always compute it.
            if not state.scope.fixture_mode:
                wildcard_ips |= wildcard_baseline(
                    apex, probes=state.profile.wildcard_threshold)
            if not _timed_out(dnsx_result):
                # Names dnsx omitted may be NXDOMAIN *or* wildcard-
                # filtered by -auto-wildcard. Resolve them builtin so
                # the two are told apart instead of both reading as
                # NXDOMAIN (or, with no baseline, as resolved).
                absent = [name for name in sorted(state.hosts)
                          if name not in dnsx_rows]
                if absent and not state.scope.fixture_mode:
                    notes.append(
                        f"{len(absent)} names absent from dnsx output "
                        "resolved via builtin getaddrinfo (NXDOMAIN vs "
                        "wildcard-filtered check)")
                    _resolve_parallel(absent)
            if _timed_out(dnsx_result):
                # Partial output kept; names dnsx never reached are
                # resolved by the builtin path instead of being read
                # as NXDOMAIN. (A clean dnsx run omits NXDOMAIN names
                # legitimately, so only a timeout triggers this.)
                missing = [name for name in sorted(state.hosts) if name not in dnsx_rows]
                notes.append(
                    f"dnsx timed out: kept {len(dnsx_rows)} rows from partial output; "
                    f"{len(missing)} names resolved via builtin getaddrinfo")
                _warn(ctx, "[wildcard] dnsx timed out - partial output kept, "
                           "missing names resolved with the builtin path")
                if not state.scope.fixture_mode:
                    wildcard_ips |= wildcard_baseline(
                        apex, probes=state.profile.wildcard_threshold)
                _resolve_parallel(missing)
            elif not _usable(dnsx_result):
                notes.append(
                    f"dnsx exited {getattr(dnsx_result, 'exit_code', '?')}: "
                    f"kept {len(dnsx_rows)} rows from its output")
        else:
            if not state.scope.fixture_mode:
                wildcard_ips = wildcard_baseline(apex, probes=state.profile.wildcard_threshold)
            _resolve_parallel(list(state.hosts))
            state.tool_paths[PipelineStage.WILDCARD.value] = ToolPath.BUILTIN.value
            notes.append(
                "dnsx did not run: the wildcard baseline used "
                f"{state.profile.wildcard_threshold} random labels via getaddrinfo"
            )
            if not state.scope.fixture_mode:
                _warn(ctx, "[wildcard] dnsx did not run - builtin DNS fallback "
                           "(no CNAMEs from dnsx). Check PATH / run zer0x doctor")

        if wildcard_ips:
            notes.append(f"wildcard zone: {len(wildcard_ips)} address(es) answer for a name that cannot exist")

        resolved = 0
        for name, host in list(state.hosts.items()):
            if host.state is not AssetState.DISCOVERED:
                continue
            if name in unchecked:
                continue  # inconclusive lookup: not NXDOMAIN, already noted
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
                prefix = 24 if ipaddress.ip_address(ip).version == 4 else 64
                network = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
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

            for suspect in check_all(state, notes=notes):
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
                [binary, *httpx_args(state.profile,
                                     rate=state.budgets.global_rps),
                 "-l", str(target_file)],
                host=targets[0].host,
            )
            notes.append(f"httpx ({binary}) took {time.monotonic() - started:.1f}s "
                         f"for {len(targets)} hosts")
        # httpx output is evidence even when the tool timed out partway:
        # parse the partial file, then recheck every host it did not
        # answer for with the builtin probe. Before this, a host httpx
        # omitted (slow at -timeout 5, or never reached before the
        # ceiling) was marked FILTERED with no second look - exactly
        # the false negative a shorter timeout can create.
        fingerprints: dict[str, HttpFingerprint] = {}
        if result is not None and readable_file(getattr(result, "stdout_path", None)):
            fingerprints = parse_httpx_jsonl(result.stdout_path)
        httpx_ran = result is not None and (_usable(result) or bool(fingerprints))
        missing = [h for h in targets if h.host not in fingerprints]
        # An httpx error status is not final either: a site that works in
        # a browser can 403 the httpx probe (UA/TLS fingerprint). Those
        # hosts get the builtin browser-header recheck before they are
        # classified http_error and excluded from crawl.
        # httpx does not follow redirects here: a 301 fingerprint says
        # nothing about the destination. Every 3xx gets the builtin
        # governed probe, which follows in-scope hops and records the
        # final URL/status - classification is on the final answer.
        recheck = [h for h in targets
                   if h.host in fingerprints
                   and (fingerprints[h.host].status_code in RECHECK_STATUSES
                        or 300 <= fingerprints[h.host].status_code < 400
                        or (200 <= fingerprints[h.host].status_code < 300
                            and fingerprints[h.host].content_length == 0
                            and not fingerprints[h.host].title))]
        if httpx_ran:
            notes.append(f"httpx returned {len({id(f) for f in fingerprints.values()})} "
                         f"fingerprints for {len(targets)} hosts")
            if _timed_out(result):
                notes.append(
                    "httpx timed out: partial output kept; hosts it did not "
                    "reach were rechecked with the builtin probe")
                _warn(ctx, "[liveness] httpx timed out - partial output kept, "
                           "unanswered hosts rechecked builtin")
            elif not _usable(result):
                notes.append(
                    f"httpx exited {getattr(result, 'exit_code', '?')}: "
                    "partial output kept; unanswered hosts rechecked builtin")
        else:
            reason = "timed out with no output" if _timed_out(result) else "did not run"
            _warn(ctx, f"[liveness] httpx {reason} - builtin probe fallback. "
                       "Check PATH / run zer0x doctor")
            notes.append(f"httpx {reason}: liveness used parallel governed GETs, "
                         f"{state.profile.probe_timeout_s:.0f}s timeout per scheme, "
                         f"timed-out schemes retried at "
                         f"{state.profile.probe_retry_timeout_s:.0f}s")
        path = ToolPath.EXTERNAL if fingerprints else ToolPath.BUILTIN
        state.tool_paths[PipelineStage.LIVENESS.value] = path.value

        # Built-in probes run in parallel: sequentially, 9 dead hosts at
        # https+http x 15s took ~3 minutes. Probing is threaded; applying
        # results (state/store writes) stays sequential, in target order,
        # and notes are merged in target order too - completion order
        # must not leak into results. A worker that raises marks only
        # its own host unchecked (left RESOLVED, named in a note); it
        # cannot lose the other hosts' answers.
        probed: dict[str, HttpFingerprint | None] = {}
        unchecked: set[str] = set()
        to_probe = (missing + recheck) if httpx_ran else list(targets)
        if to_probe and ctx.fetcher is None:
            unchecked.update(h.host for h in to_probe)
            notes.append(
                f"{len(to_probe)} hosts not checked (no fetcher for the "
                "builtin recheck): left unresolved, not filtered: "
                + ", ".join(h.host for h in to_probe))
            to_probe = []
        if to_probe:
            if httpx_ran:
                notes.append(
                    f"{len(missing)} hosts httpx did not answer for and "
                    f"{len(recheck)} hosts httpx got a refusal/redirect status from "
                    "were rechecked with the builtin probe "
                    "(browser-header recheck, slow-host retry included)")

            def _probe_host(host: Host):
                started = time.monotonic()
                host_notes: list[str] = []
                try:
                    fingerprint = self._builtin_probe(ctx, host, host_notes)
                    error = ""
                except Exception as exc:
                    fingerprint = None
                    error = type(exc).__name__
                    host_notes.append(
                        f"{host.host}: liveness probe could not run "
                        f"({error}); left unchecked, not filtered")
                return host.host, fingerprint, host_notes, error, time.monotonic() - started

            collected: dict[str, tuple] = {}
            with ThreadPoolExecutor(max_workers=min(20, len(to_probe))) as pool:
                futures = {pool.submit(_probe_host, host): host for host in to_probe}
                for done, future in enumerate(as_completed(futures), 1):
                    host = futures[future]
                    try:
                        outcome = future.result()
                    except Exception as exc:  # worker guards itself; belt and braces
                        outcome = (host.host, None,
                                   [f"{host.host}: liveness probe could not run "
                                    f"({type(exc).__name__}); left unchecked, not filtered"],
                                   type(exc).__name__, 0.0)
                    collected[host.host] = outcome
                    _progress(ctx, "liveness", done, len(to_probe),
                              f"hosts checked ({host.host} {outcome[4]:.1f}s)")
            for host in to_probe:  # target order, not completion order
                _name, fingerprint, host_notes, error, _seconds = collected[host.host]
                probed[host.host] = fingerprint
                notes.extend(host_notes)
                if error:
                    unchecked.add(host.host)

        baseline = self._http_wildcard_baseline(ctx, targets, notes)

        for host in targets:
            fingerprint = fingerprints.get(host.host)
            source_path = ToolPath.EXTERNAL
            if fingerprint is not None and host.host in probed:
                retry = probed.get(host.host)
                if retry is not None and 200 <= retry.status_code < 300 \
                        and retry.content_length != 0:
                    notes.append(
                        f"{host.host}: httpx got HTTP {fingerprint.status_code} "
                        f"but the builtin recheck reached HTTP "
                        f"{retry.status_code} at {retry.final_url or retry.url} "
                        "- final destination is alive")
                    fingerprint = retry
                    source_path = ToolPath.BUILTIN
                elif retry is not None and 300 <= fingerprint.status_code < 400:
                    # Redirect verdict: the final destination decides.
                    # 301 -> dead/error/external is NOT alive/crawlable.
                    notes.append(
                        f"{host.host}: HTTP {fingerprint.status_code} redirect "
                        f"resolved to HTTP {retry.status_code} at "
                        f"{retry.final_url or retry.url}"
                        + (f" ({retry.redirect_error})" if retry.redirect_error else "")
                        + " - not alive for crawl")
                    fingerprint = retry
                    source_path = ToolPath.BUILTIN
                elif retry is not None:
                    # Keep the recheck's evidence: httpx fingerprints
                    # often lack body/cookie signals, and discarding
                    # the builtin answer is how an Akamai block page
                    # (Access Denied / Reference #) read as plain
                    # http_error. Union the signals, keep httpx status.
                    fingerprint.header_names = sorted({
                        *fingerprint.header_names, *retry.header_names})[:40]
                    fingerprint.cookie_names = sorted({
                        *fingerprint.cookie_names, *retry.cookie_names})[:20]
                    fingerprint.body_markers = list(dict.fromkeys(
                        [*fingerprint.body_markers, *retry.body_markers]))
                    fingerprint.cdn = fingerprint.cdn or retry.cdn
                    fingerprint.server = fingerprint.server or retry.server
                    fingerprint.title = fingerprint.title or retry.title
                    fingerprint.content_type = (fingerprint.content_type
                                                or retry.content_type)
                    notes.append(
                        f"{host.host}: httpx HTTP {fingerprint.status_code}, "
                        f"browser-header recheck HTTP {retry.status_code} - "
                        "still refusing, classified on merged httpx+recheck "
                        "evidence")
            if fingerprint is None:
                fingerprint = probed.get(host.host)
                source_path = ToolPath.BUILTIN
            if fingerprint is None:
                if host.host in unchecked:
                    continue  # not checked: state and reason stay honest
                if host.state is AssetState.WILDCARD_SUSPECT:
                    notes.append(f"{host.host}: wildcard suspect did not answer, left out of the body")
                    continue
                if host.state is AssetState.RESOLVED:
                    ctx.set_state(
                        host.host,
                        AssetState.FILTERED,
                        reason=(
                            "no HTTP answer on https/http "
                            f"({state.profile.probe_timeout_s:.0f}s probe, "
                            "timed-out schemes retried at "
                            f"{state.profile.probe_retry_timeout_s:.0f}s)"
                        ),
                    )
                continue
            if (baseline is not None and host.host != state.scope.apex_host
                    and self._matches_baseline(fingerprint, baseline)):
                # Same answer a name that cannot exist gets: a wildcard
                # / default-vhost response, not this host serving. It is
                # recorded (never dropped) as wildcard_suspect and kept
                # out of portscan/crawl, which only take proven hosts.
                host.http = fingerprint
                host.probe_path = source_path
                host.wildcard = True
                ctx.store.upsert_host(host)
                reason = (f"HTTP {fingerprint.status_code} identical to the "
                          "wildcard/default-vhost baseline (random label)")
                if host.state is AssetState.WILDCARD_SUSPECT:
                    host.state_reason = reason
                    ctx.store.upsert_host(host)
                else:
                    try:
                        host = ctx.set_state(
                            host.host, AssetState.WILDCARD_SUSPECT,
                            reason=reason, evidence=fingerprint.url)
                    except Exception as exc:
                        ctx.store.append_event(
                            "transition_refused", host=host.host, reason=str(exc))
                notes.append(
                    f"{host.host}: wildcard/default-vhost answer "
                    f"(HTTP {fingerprint.status_code}, same as random "
                    "label) - not alive, excluded from portscan/crawl")
                continue
            self._apply(ctx, host, fingerprint, source_path)

        # set_state replaces host objects; read current state, not stale refs
        summary = self._liveness_summary(
            list(state.hosts.values()), unchecked,
            http_checked=len(targets))
        notes.append(f"liveness result: {summary}")
        console = console_of(ctx)
        if console is not None:
            console.line(f"[liveness] {summary}")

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

            run_decisions(ctx, [DecisionKind.HOST_KIND, DecisionKind.DEEP_CRAWL], stage="liveness")
        return Artifact.of(ArtifactKind.HOSTS, PipelineStage.LIVENESS,
                           list(state.hosts.values()), notes, summary=summary)

    # -- helpers -------------------------------------------------------- #

    @staticmethod
    def _liveness_summary(targets, unchecked, http_checked=None) -> str:
        counts: dict[str, int] = {}
        for host in targets:
            key = "unchecked" if host.host in unchecked else host.state.value
            counts[key] = counts.get(key, 0) + 1
        order = ("alive", "http_error", "challenged", "filtered",
                 "wildcard_suspect", "nxdomain", "resolved", "unchecked")
        parts = [f"{counts[k]} {k}" for k in order if counts.get(k)]
        parts += [f"{v} {k}" for k, v in sorted(counts.items()) if k not in order]
        checked = http_checked if http_checked is not None else len(targets)
        from .challenge import blocked_label

        def _detail(h) -> str:
            base = f"{h.host} HTTP {h.http.status_code}"
            if h.challenge is not None and \
                    h.challenge.classification in ("confirmed", "probable"):
                return (f"{base} {blocked_label(h.challenge.provider)} "
                        f"(challenged, {h.challenge.classification})")
            if h.challenge is not None and \
                    h.challenge.classification == "possible" and \
                    h.challenge.provider.value != "other":
                return (f"{base} (possible "
                        f"{blocked_label(h.challenge.provider)})")
            return base

        detail = [_detail(h)
                  for h in targets
                  if h.state in (AssetState.HTTP_ERROR, AssetState.CHALLENGED)
                  and h.http is not None and h.http.status_code]
        suffix = ("; " + ", ".join(detail[:5])) if detail else ""
        return (", ".join(parts) + f" of {len(targets)} hosts "
                f"({checked} HTTP-checked; "
                "alive = distinct final HTTP 2xx answer)" + suffix)

    @staticmethod
    def _matches_baseline(fingerprint, baseline) -> bool:
        if fingerprint.status_code != baseline.status_code:
            return False
        if (fingerprint.body_sha256 and baseline.body_sha256
                and fingerprint.body_sha256 == baseline.body_sha256):
            return True
        # httpx and builtin hashes can differ on truncated/dynamic
        # bodies; identical status + title + server is the same
        # generic page. An empty title proves nothing.
        if (fingerprint.title and fingerprint.title == baseline.title
                and (fingerprint.server or "") == (baseline.server or "")):
            return True
        # Title-less generic page: identical size + server + type as
        # the answer for a name that cannot exist is the same page.
        return bool(
            fingerprint.content_length > 0
            and fingerprint.content_length == baseline.content_length
            and (fingerprint.server or "") == (baseline.server or "")
            and (fingerprint.content_type or "") == (baseline.content_type or "")
            and (fingerprint.title or "") == (baseline.title or ""))

    def _http_wildcard_baseline(self, ctx, targets, notes):
        """What does a name that cannot exist answer over HTTP?

        DNS wildcard filtering alone misses shared-hosting/CDN default
        vhosts: every dead name resolves (or CNAMEs) to the same edge,
        which returns one generic page for any Host. Without this
        baseline those names look ALIVE. One random-label probe; if it
        does not answer, there is no HTTP wildcard and nothing changes.
        """
        state = ctx.state
        if (state.scope.fixture_mode or state.scope.scope_only
                or ctx.fetcher is None
                or all(h.host == state.scope.apex_host for h in targets)):
            # Apex-only: no wildcard question to answer, and probing
            # a random label would only add a slow DNS timeout.
            return None
        import uuid

        label = f"zer0x-{uuid.uuid4().hex[:12]}"
        name = f"{label}.{state.scope.apex_host}"
        for scheme in ("https", "http"):
            url = f"{scheme}://{name}"
            try:
                status, headers, content_type, body = _probe(ctx, url)
            except Exception:
                continue
            if not status:
                continue
            notes.append(
                f"http wildcard baseline: random label answered "
                f"HTTP {status} - hosts with an identical answer are "
                "wildcard/default-vhost, not alive")
            return fingerprint_from_response(url, status, headers, content_type, body)
        return None

    def _builtin_probe(self, ctx: StageContext, host: Host, notes: list[str]) -> HttpFingerprint | None:
        """https and http, preferring a working answer over a refusal.

        Accuracy rules, in order: a 2xx/3xx on either scheme wins (https
        404 + http 200 is a live site, not an error); a refusal status
        (401/403/406/429/503) is retried once with browser-like headers,
        because WAFs commonly 403 the honest probe UA of a site that
        works fine in a browser; a scheme that TIMED OUT is retried once
        at the longer retry timeout, so a slow-but-alive host answering
        in 6-15s is recovered instead of filtered. A refused connection
        is an answer and is never retried - that is what keeps dead
        hosts fast. If every answer is an error, the https answer (else
        http) is returned for classification - never upgraded to alive.
        """
        profile = ctx.state.profile
        probe_timeout = getattr(profile, "probe_timeout_s", 5.0)
        retry_timeout = profile.probe_retry_timeout_s
        timed_out: list[str] = []
        errors: dict[str, HttpFingerprint] = {}

        def attempt(scheme: str, *, headers=None, timeout_s=None):
            url = f"{scheme}://{host.host}"
            try:
                (status, resp_headers, content_type, body), response = _probe_meta(
                    ctx, url, timeout_s=timeout_s, headers=headers)
            except BudgetExhausted:
                raise
            except (urllib.error.URLError, OSError) as exc:
                if _is_timeout_error(exc) and timeout_s is None:
                    timed_out.append(scheme)
                    notes.append(
                        f"{host.host}: {scheme} probe timed out at "
                        f"{probe_timeout:.0f}s, retrying at {retry_timeout:.0f}s")
                else:
                    notes.append(f"{host.host}: {scheme} probe failed ({type(exc).__name__})")
                return None
            return fingerprint_from_response(
                url, status, resp_headers, content_type, body,
                final_url=str(getattr(response, "final_url", "") or url),
                redirect_chain=tuple(getattr(response, "redirect_chain", ()) or ()),
                redirect_error=str(getattr(response, "redirect_error", "") or ""))

        for scheme in ("https", "http"):
            fingerprint = attempt(scheme)
            if fingerprint is None:
                continue
            if 200 <= fingerprint.status_code < 300 \
                    and fingerprint.content_length != 0:
                return fingerprint
            if 200 <= fingerprint.status_code < 300:
                notes.append(
                    f"{host.host}: {scheme} HTTP {fingerprint.status_code} "
                    "with an empty body - not a working site, checking "
                    "the other scheme")
            errors[scheme] = fingerprint
        # Browser-header recheck of refusal statuses only.
        for scheme in ("https", "http"):
            first = errors.get(scheme)
            if first is None or first.status_code not in RECHECK_STATUSES:
                continue
            retry = attempt(scheme, headers=BROWSER_HEADERS)
            if retry is None:
                continue
            if 200 <= retry.status_code < 300 and retry.content_length != 0:
                notes.append(
                    f"{host.host}: {scheme} HTTP {first.status_code} to the "
                    f"probe, HTTP {retry.status_code} with browser headers - "
                    "probe refusal, host is alive")
                return retry
            notes.append(
                f"{host.host}: {scheme} HTTP {first.status_code} to the "
                f"probe and HTTP {retry.status_code} with browser headers - "
                "still refusing")
            errors[scheme] = retry
        if timed_out and retry_timeout > probe_timeout:
            for scheme in timed_out:
                fingerprint = attempt(scheme, headers=BROWSER_HEADERS,
                                      timeout_s=retry_timeout)
                if fingerprint is None:
                    continue
                if (200 <= fingerprint.status_code < 300
                        and fingerprint.content_length != 0) or not errors:
                    notes.append(
                        f"{host.host}: slow host recovered on {scheme} retry "
                        f"at {retry_timeout:.0f}s timeout")
                    return fingerprint
        for scheme in ("https", "http"):
            if scheme in errors:
                return errors[scheme]
        return None

    def _apply(self, ctx: StageContext, host: Host, fingerprint: HttpFingerprint, path: ToolPath) -> None:
        """Write the fingerprint, then the state, then the versions. In that order:
        a transition re-reads the row, so anything set after it must be saved after it."""
        from .challenge import classify_challenge

        host.http = fingerprint
        host.probe_path = path
        # Point 19: every signal the fingerprint kept - header names,
        # cookie names, body markers, content-type, redirect - not just
        # the Server header. Only confirmed/probable challenge a host;
        # possible is recorded as evidence and the status still decides
        # ALIVE (distinct 2xx/3xx) vs HTTP_ERROR, unchanged.
        headers = {name: "" for name in fingerprint.header_names}
        headers["server"] = fingerprint.server
        if fingerprint.location:
            headers["location"] = fingerprint.location
        assessment = classify_challenge(
            status_code=fingerprint.status_code,
            headers=headers,
            cdn=fingerprint.cdn,
            content_type=fingerprint.content_type,
            cookie_names=fingerprint.cookie_names,
            body_markers=fingerprint.body_markers,
            body=fingerprint.title,
        )
        # Classify the FINAL destination only. 2xx final = alive.
        # 4xx/5xx (incl. 400) never alive/crawlable. An unfollowed or
        # out-of-scope/external redirect (status still 3xx) is not a
        # working host either - katana on it only fails.
        if not fingerprint.final_url:
            fingerprint.final_url = fingerprint.url
        if not fingerprint.final_status_code:
            fingerprint.final_status_code = fingerprint.status_code
        target = AssetState.ALIVE
        reason = (f"HTTP {fingerprint.status_code}"
                  + (f" final {fingerprint.final_url}"
                     if fingerprint.final_url != fingerprint.url else ""))
        if assessment.classification in ("confirmed", "probable", "possible"):
            host.challenge = assessment.to_record()
        if assessment.classification in ("confirmed", "probable"):
            from .challenge import blocked_label

            target = AssetState.CHALLENGED
            reason = (f"HTTP {fingerprint.status_code} "
                      f"{blocked_label(assessment.provider)} "
                      f"({assessment.classification}: {assessment.marker}) "
                      "- host is up, WAF is refusing the tool")
        elif fingerprint.status_code >= 400:
            # 4xx/5xx: the server answered, but this host is not a
            # working site. Calling a generic 400/404/403 ALIVE is how
            # dead names read as working and got fed to katana.
            target = AssetState.HTTP_ERROR
            reason = (f"HTTP {fingerprint.status_code} final "
                      f"{fingerprint.final_url} - not alive for crawl")
        elif 300 <= fingerprint.status_code < 400:
            target = AssetState.HTTP_ERROR
            reason = (f"HTTP {fingerprint.status_code} redirect not "
                      f"resolved to a working final destination "
                      f"({fingerprint.redirect_error or 'unfollowed'}; "
                      f"location={fingerprint.location or fingerprint.final_url}) "
                      "- not alive for crawl")
        elif 200 <= fingerprint.status_code < 300 \
                and fingerprint.content_length == 0 and not fingerprint.title:
            # 200/204 with no body at all: something answered, but
            # there is no site to crawl - katana on it finds nothing
            # and the alive count lies. Recorded, portscanned, not
            # crawled.
            target = AssetState.HTTP_ERROR
            reason = (f"HTTP {fingerprint.status_code} with an empty "
                      f"body at {fingerprint.final_url} - no content, "
                      "not alive for crawl")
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
    """nmap is the PRIMARY port scanner (operator's original spec).

    Default: one bounded, sequential nmap pass per unique IP doing
    discovery (--top-ports, default 1000 like plain `nmap <ip>`,
    no -Pn; CDN targets 80,443 only -
    every open port on a CDN edge belongs to the edge, not the target)
    plus service versions (-sV) in the same pass, all A/AAAA addresses.
    naabu discovery is opt-in only (config portscan.scanner="naabu"),
    with nmap then fingerprinting the open ports. The builtin connect
    scan runs only when nmap is missing/fails. The vuln profile is a
    flag on the profile (`nmap_profile="vuln_opt_in"`), off by default.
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
        excluded = [h for h in state.hosts.values() if h not in hosts]
        if excluded:
            notes.append(
                f"portscan input validation: {len(hosts)} proven-answering "
                f"hosts scanned; {len(excluded)} excluded "
                f"({', '.join(sorted({h.state.value for h in excluded}))})")
        if not hosts:
            return Artifact.of(ArtifactKind.PORTS, PipelineStage.PORTSCAN, [],
                               notes + ["no answering host to scan: portscan "
                                        "input empty, nothing scanned"],
                               summary="0 hosts scanned (no proven-answering host)")

        used = False
        builtin_recheck = False
        coverage_note = ""
        binary = binary_for(ctx, "naabu")
        result = None
        # Scan deduplicated IPs, not hostnames (reconFTW/BBOT/PD
        # practice): twelve names on one CDN/shared IP are one scan,
        # not twelve - re-scanning the same IP per name is how a local
        # VM gets flooded. Ports found on an IP are attributed to
        # every host sharing it, and the sharing is noted. Hosts with
        # no resolved IP keep their hostname as the target.
        # ALL of a host's addresses are targets (phase-1 audit, point
        # 3): first-IP-only scanning lost every other A/AAAA address
        # behind round-robin/dual-stack DNS.
        def _scan_targets(host: Host) -> list[str]:
            return valid_ips(host.ips) or [host.host]

        ip_targets = sorted({t for h in hosts for t in _scan_targets(h)})
        if len(ip_targets) < len(hosts):
            notes.append(
                f"portscan targets deduplicated by IP: {len(hosts)} hosts "
                f"-> {len(ip_targets)} unique IP/host target(s) (all A/AAAA "
                "addresses); ports are attributed to every host sharing an IP")
        # Point 9: per-target CDN classification, one naabu invocation
        # per group. A target counts as CDN only when every host sharing
        # it is CDN-classified (httpx -cdn / fingerprint cdn); a shared
        # IP with any non-CDN host gets the full port set, so coverage
        # is never silently narrowed. The old single invocation carried
        # the CDN port restriction for all targets at once.
        def _host_is_cdn(host: Host) -> bool:
            return bool(host.cdn or (host.http and host.http.cdn))

        target_hosts: dict[str, list[Host]] = {}
        for host in hosts:
            for target in _scan_targets(host):
                target_hosts.setdefault(target, []).append(host)
        exclude_cdn = bool(state.profile.exclude_cdn_ports)
        groups: dict[bool, list[str]] = {True: [], False: []}
        for target in ip_targets:
            is_cdn = exclude_cdn and all(
                _host_is_cdn(h) for h in target_hosts.get(target, []))
            groups[is_cdn].append(target)

        # --- nmap primary (default) ----------------------------------- #
        scanner = str(getattr(getattr(getattr(ctx, "tool_config", None),
                                      "portscan", None), "scanner", None)
                      or state.profile.port_scanner or "nmap")
        if scanner != "naabu":
            artifact = self._nmap_primary(ctx, hosts, notes, groups,
                                          target_hosts, _scan_targets)
            if artifact is not None:
                return artifact
            # nmap missing/failed everywhere: builtin only, never naabu
            # silently substituted for the primary scanner.
            binary = None
            group_results = []
            naabu_ports = {}
            all_usable = False
            any_timed_out = False
            used = False
            builtin_recheck = False
            coverage_note = (
                "port coverage: builtin connect scan only (nmap missing/"
                "failed), ports " + ",".join(str(port) for port in BUILTIN_PORTS)
                + " per host; any other port was NOT checked")
            # fall through to the builtin scan + no service versions
            return self._builtin_only(ctx, hosts, notes, coverage_note,
                                      _scan_targets)
        naabu_ports: dict[str, list[int]] = {}
        group_results: list = []
        if binary:
            from .manifest import redact_command

            for is_cdn in (True, False):
                targets = groups[is_cdn]
                if not targets:
                    continue
                label = "cdn" if is_cdn else "non-cdn"
                target_file = _write_targets(ctx, f"naabu-{label}", targets)
                argv = [binary,
                        *naabu_args_for_target(cdn=is_cdn,
                                               exclude_cdn=exclude_cdn),
                        "-list", str(target_file)]
                # Actual command/settings on the record (the manifest
                # also records each invocation via RecordingToolRunner).
                notes.append(
                    f"naabu {label} group: {len(targets)} target(s), "
                    f"command: {redact_command(argv)}")
                result = _run_tool(ctx, argv, host=hosts[0].host)
                group_results.append(result)
                if result is not None and readable_file(
                        getattr(result, "stdout_path", None)):
                    for target, ports in parse_naabu_jsonl(
                            result.stdout_path).items():
                        naabu_ports[target] = sorted(
                            {*naabu_ports.get(target, []), *ports})
            if groups[True] or groups[False]:
                notes.append(
                    "naabu port settings by group: "
                    + (f"{len(groups[True])} CDN target(s) scanned on "
                       "80,443 only (-p 80,443 -exclude-cdn); "
                       if groups[True] else "")
                    + (f"{len(groups[False])} non-CDN target(s) scanned "
                       "on the full top-100 set (-top-ports 100)"
                       if groups[False] else ""))
        all_usable = bool(group_results) and all(
            _usable(r) for r in group_results)
        any_timed_out = any(_timed_out(r) for r in group_results)

        def _apply_naabu_ports() -> None:
            for host in hosts:
                known = {finding.port for finding in host.ports}
                for port in sorted({p for t in _scan_targets(host)
                                    for p in naabu_ports.get(t, [])}
                                   | set(naabu_ports.get(host.host, []))):
                    if port not in known:
                        host.ports.append(PortFinding(port=port))
                host.ports.sort(key=lambda finding: finding.port)
                ctx.store.upsert_host(host)

        if all_usable:
            used = True
            _apply_naabu_ports()
            coverage_note = (
                "port coverage: naabu "
                + (f"top-100 ports on {len(groups[False])} non-CDN "
                   "target(s), 80,443 only on "
                   f"{len(groups[True])} CDN target(s)"
                   if groups[True] else "top-100 ports per host")
                + "; nmap fingerprinted only ports found open, so a port "
                "outside the scanned set, or missed by discovery, was NOT checked")
        elif naabu_ports or any_timed_out or (
                group_results and not all_usable
                and any(_usable(r) for r in group_results)):
            # One group finished, the other did not: partial, even if
            # the finished group found no open ports.
            # Partial discovery is kept, never presented as complete:
            # every host is rechecked with the builtin short list and
            # the results merged, and the note names the limit.
            used = bool(naabu_ports)
            builtin_recheck = True
            _apply_naabu_ports()
            _warn(ctx, "[portscan] naabu "
                       f"{'timed out' if any_timed_out else 'failed'} - "
                       "partial ports kept, builtin recheck for all hosts")
            notes.append(
                f"naabu {'timed out' if any_timed_out else 'failed'}: "
                f"kept partial ports for {len(naabu_ports)} hosts; "
                "all hosts rechecked with the builtin connect scan")
            coverage_note = (
                "port coverage INCOMPLETE: naabu did not finish (top-100 "
                "partial) plus builtin ports "
                + ",".join(str(port) for port in BUILTIN_PORTS)
                + " per host; any other port was NOT checked")
        else:
            # Say WHY: binary missing/unverified is a PATH problem, a
            # nonzero exit is naabu itself failing (privileges, pcap,
            # flags) - the operator cannot fix what the line hides.
            if not binary:
                reason = "naabu not found/verified on PATH"
            elif group_results:
                first = group_results[0]
                tail = str(getattr(first, "stderr_tail", "") or "").strip()
                reason = (f"naabu exited {getattr(first, 'exit_code', '?')}"
                          + (f": {tail[:160]}" if tail else ""))
            else:
                reason = "naabu produced no result"
            notes.append(f"{reason}: ports came from a connect scan on a short list")
            _warn(ctx, f"[portscan] {reason} - builtin connect scan on "
                       f"{len(BUILTIN_PORTS)} ports only. Check PATH / run zer0x doctor")
            coverage_note = (
                "port coverage: builtin connect scan only, ports "
                + ",".join(str(port) for port in BUILTIN_PORTS)
                + " per host; any other port was NOT checked")

        if not used or builtin_recheck:
            todo = list(hosts) if builtin_recheck else [h for h in hosts if not h.ports]
            # One connect scan per unique address (all A/AAAA), shared by
            # every host on that address; a host's ports are the union
            # over its addresses.
            addresses = sorted({t for h in todo for t in _scan_targets(h)})
            if state.scope.fixture_mode:
                addresses = sorted({h.host.split(":")[0] for h in todo})
            def _scan(address: str):
                started = time.monotonic()
                try:
                    ports = tcp_scan(
                        address, timeout_s=state.profile.tcp_timeout_s,
                        recheck_timeout_s=state.profile.tcp_recheck_timeout_s)
                    return address, sorted(ports), "", time.monotonic() - started
                except Exception as exc:
                    return address, [], type(exc).__name__, time.monotonic() - started
            scanned: dict[str, tuple] = {}
            if addresses:
                with ThreadPoolExecutor(max_workers=min(10, len(addresses))) as pool:
                    futures = {pool.submit(_scan, a): a for a in addresses}
                    for done, future in enumerate(as_completed(futures), 1):
                        address = futures[future]
                        try:
                            outcome = future.result()
                        except Exception as exc:  # worker guards itself
                            outcome = (address, [], type(exc).__name__, 0.0)
                        scanned[address] = outcome
                        _progress(ctx, "portscan", done, len(addresses),
                                  f"addresses scanned ({address} {outcome[3]:.1f}s)")
            for host in todo:  # input order, not completion order
                targets = ([host.host.split(":")[0]] if state.scope.fixture_mode
                           else _scan_targets(host))
                ports: set[int] = set()
                errors: list[str] = []
                for address in targets:
                    _addr, found, error, _seconds = scanned.get(
                        address, (address, [], "not_scanned", 0.0))
                    if error:
                        errors.append(f"{address}: {error}")
                    ports.update(found)
                if ":" in host.host and not state.scope.fixture_mode:
                    try:
                        explicit = int(host.host.rsplit(":", 1)[1])
                    except ValueError:
                        explicit = 0
                    if explicit and explicit not in ports and targets and \
                            explicit in _open_or_probe(targets[0], explicit, state):
                        ports.add(explicit)
                if errors and not ports:
                    notes.append(
                        f"{host.host}: builtin port scan could not run "
                        f"({'; '.join(errors)}); its ports are unchecked, not closed")
                    continue
                if errors:
                    notes.append(
                        f"{host.host}: builtin port scan partial "
                        f"({'; '.join(errors)}); ports from the other "
                        "address(es) kept")
                known = {finding.port for finding in host.ports}
                for port in sorted(ports):
                    if port not in known:
                        host.ports.append(PortFinding(port=port))
                host.ports.sort(key=lambda finding: finding.port)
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
            _warn(ctx, "[portscan] nmap did not run - no service versions. "
                       "Check PATH / run zer0x doctor")
        # One nmap call per unique (IP, open-port set): hosts sharing
        # an IP share the fingerprint instead of re-scanning the same
        # address per name. Findings are merged into every host in
        # the group; a host with its own IP/ports keeps its own call.
        nmap_groups: list[tuple[str, tuple[int, ...], list[Host]]] = []
        _group_index: dict[tuple[str, tuple[int, ...]], int] = {}
        for host in targets:
            ports_key = tuple(sorted({finding.port for finding in host.ports}))
            for address in _scan_targets(host):
                key = (address, ports_key)
                if key in _group_index:
                    if host not in nmap_groups[_group_index[key]][2]:
                        nmap_groups[_group_index[key]][2].append(host)
                else:
                    _group_index[key] = len(nmap_groups)
                    nmap_groups.append((key[0], ports_key, [host]))
        if len(nmap_groups) < len(targets):
            notes.append(
                f"nmap deduplicated by IP: {len(targets)} hosts -> "
                f"{len(nmap_groups)} unique IP/port-set call(s)")
        # Point 16: config/state nmap settings resolve ONCE, before
        # any nmap call, and the actual settings + command go on the
        # record (stage notes here; each invocation also lands in the
        # manifest via RecordingToolRunner). An invalid setting is a
        # clear note + no nmap, never a silent default or a crash:
        # ports already found stay.
        nmap_resolution = None
        if nmap_binary and nmap_groups:
            try:
                nmap_resolution = resolve_nmap_args(
                    list(nmap_groups[0][1]),
                    state_profile=state.profile,
                    config=getattr(getattr(ctx, "tool_config", None),
                                   "nmap", None),
                    can_use_raw_sockets=bool(getattr(
                        ctx.env, "nmap_can_use_raw_sockets", False)))
                notes.append(nmap_resolution.describe())
            except ValueError as exc:
                notes.append(f"nmap did not run: {exc}")
                _warn(ctx, f"[portscan] nmap did not run: {exc}")
                nmap_binary = None
        for done, (scan_target, ports_key, group_hosts) in enumerate(
                nmap_groups if nmap_binary else [], 1):
            try:
                _wall = ctx.budget.wall_clock_warning(
                    "portscan/nmap fingerprint")
            except Exception:
                _wall = ""
            if _wall:
                notes.append(
                    _wall + f"; {len(nmap_groups) - done + 1} nmap "
                    "fingerprint target(s) remaining, all will be scanned")
                _warn(ctx, "[portscan] " + _wall)
            host = group_hosts[0]
            open_ports = list(ports_key)
            _progress(ctx, "portscan", done, len(nmap_groups),
                      f"nmap hosts ({host.host}, {len(open_ports)} ports)")
            out = ctx.workdir / f"nmap-{scan_target.replace(':', '_')}.xml"
            try:
                # Executor ceiling follows the resolved --host-timeout
                # (+30s startup margin), never cuts nmap off first.
                resolved = resolve_nmap_args(
                    open_ports, state_profile=state.profile,
                    config=getattr(getattr(ctx, "tool_config", None),
                                   "nmap", None),
                    can_use_raw_sockets=bool(getattr(
                        ctx.env, "nmap_can_use_raw_sockets", False)))
                argv = [nmap_binary, *resolved.args,
                        "-oX", str(out), scan_target]
                from .manifest import redact_command

                notes.append(
                    f"nmap command for {host.host}: {redact_command(argv)}")
                result = _run_tool(
                    ctx, argv, host=host.host,
                    timeout_s=nmap_executor_timeout_s(argv),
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
                # even if nmap did not report it back. Every host sharing
                # this IP/port-set gets the same fingerprint.
                for group_host in group_hosts:
                    by_port = {finding.port: finding for finding in group_host.ports}
                    by_port.update({finding.port: finding.model_copy()
                                    for finding in findings})
                    group_host.ports = [by_port[port] for port in sorted(by_port)]
                    ctx.store.upsert_host(group_host)
        state.tool_paths[PipelineStage.PORTSCAN.value] = (
            ToolPath.EXTERNAL.value if (used or nmap_ran) else ToolPath.BUILTIN.value
        )
        if coverage_note:
            # First note, so it survives note truncation in the report:
            # which ports were actually checked is a coverage fact.
            notes.insert(0, coverage_note)
        return Artifact.of(ArtifactKind.PORTS, PipelineStage.PORTSCAN, hosts, notes)

    # -- nmap primary / builtin-only paths ------------------------------ #

    def _nmap_primary(self, ctx, hosts, notes, groups, target_hosts,
                      scan_targets):
        """Sequential nmap discovery+service per unique IP.

        Returns the finished artifact, or None when nmap is missing or
        failed on every target (caller falls back to builtin only).
        CDN-group targets get -p 80,443; others --top-ports (default
        1000, config nmap.top_ports overrides). Partial failure: ports from the
        targets that answered are kept and named incomplete.
        """
        state = ctx.state
        nmap_binary = binary_for(ctx, "nmap")
        if not nmap_binary:
            _warn(ctx, "[portscan] nmap not found/verified on PATH - "
                       "builtin connect scan only. Check PATH / run zer0x doctor")
            notes.append("nmap (primary port scanner) not found/verified "
                         "on PATH: builtin connect scan only")
            return None
        from .manifest import redact_command

        cfg_nmap = getattr(getattr(ctx, "tool_config", None), "nmap", None)
        top_ports = int(getattr(cfg_nmap, "top_ports", None)
                        or state.profile.nmap_top_ports or 1000)
        answered = 0
        failed: list[str] = []
        targets = [(t, True) for t in groups[True]] + \
                  [(t, False) for t in groups[False]]
        for done, (target, is_cdn) in enumerate(targets, 1):
            group_hosts = target_hosts.get(target, [])
            label = group_hosts[0].host if group_hosts else target
            # Wall-clock advisory only (v1.17): warn once and keep
            # scanning every remaining target at the full default
            # port set/host-timeout. The clock never truncates
            # nmap, never shortens --host-timeout, and never skips
            # or defers a target; partial ports already found stay.
            try:
                _wall = ctx.budget.wall_clock_warning("portscan/nmap")
            except Exception:
                _wall = ""
            if _wall:
                notes.append(
                    _wall + f"; {len(targets) - done + 1} nmap "
                    "target(s) remaining, all will be scanned")
                _warn(ctx, "[portscan] " + _wall)
            _progress(ctx, "portscan", done, len(targets),
                      f"nmap hosts ({label})")
            try:
                resolved = resolve_nmap_args(
                    [80, 443] if is_cdn else None,
                    state_profile=state.profile,
                    config=getattr(getattr(ctx, "tool_config", None),
                                   "nmap", None),
                    can_use_raw_sockets=bool(getattr(
                        ctx.env, "nmap_can_use_raw_sockets", False)))
            except ValueError as exc:
                notes.append(f"nmap did not run: {exc}")
                _warn(ctx, f"[portscan] nmap did not run: {exc}")
                return None
            if done == 1:
                notes.append(resolved.describe())
                notes.append(
                    "port scanner: nmap primary (discovery + service "
                    f"versions, --top-ports {top_ports}"
                    + (", CDN targets 80,443 only" if groups[True] else "")
                    + "); naabu is opt-in via config portscan.scanner")
            out = ctx.workdir / f"nmap-{target.replace(':', '_')}.xml"
            argv = [nmap_binary, *resolved.args, "-oX", str(out), target]
            notes.append(f"nmap command for {label}: {redact_command(argv)}")
            try:
                result = _run_tool(ctx, argv, host=label,
                               timeout_s=nmap_executor_timeout_s(argv))
            except Exception as exc:
                failed.append(target)
                notes.append(f"nmap failed on {label} ({type(exc).__name__})")
                continue
            if not _usable(result):
                tail = str(getattr(result, "stderr_tail", "") or "").strip()
                failed.append(target)
                timed_out = getattr(result, "exit_code", 0) == 124
                notes.append(
                    (f"nmap timed out on {label}" if timed_out else
                     f"nmap exited {getattr(result, 'exit_code', '?')} on {label}")
                    + (f": {tail[:160]}" if tail else "")
                    + "; keeping ports already known for this host")
                continue
            answered += 1
            parsed = parse_nmap_xml(out if out.is_file() else None)
            findings = [f for host_findings in parsed.values()
                        for f in host_findings]
            for host in group_hosts:
                by_port = {f.port: f for f in host.ports}
                for finding in findings:
                    by_port[finding.port] = finding.model_copy()
                host.ports = [by_port[port] for port in sorted(by_port)]
                ctx.store.upsert_host(host)
        if not answered:
            _warn(ctx, "[portscan] nmap failed on every target - "
                       "builtin connect scan only")
            return None
        state.tool_paths[PipelineStage.PORTSCAN.value] = ToolPath.EXTERNAL.value
        coverage = (
            f"port coverage: nmap primary, --top-ports {top_ports} with "
            "service versions per unique IP (all A/AAAA)"
            + (f", 80,443 only on {len(groups[True])} CDN target(s)"
               if groups[True] else "")
            + "; a port outside the scanned set was NOT checked")
        if failed:
            coverage = ("port coverage INCOMPLETE: " + coverage +
                        f"; nmap failed on {len(failed)} target(s): "
                        + ", ".join(failed))
            _warn(ctx, f"[portscan] nmap failed on {len(failed)} "
                       "target(s) - coverage incomplete, see report")
        notes.insert(0, coverage)
        return Artifact.of(ArtifactKind.PORTS, PipelineStage.PORTSCAN,
                           hosts, notes)

    def _builtin_only(self, ctx, hosts, notes, coverage_note, scan_targets):
        """Builtin connect scan when nmap is missing/failed. No naabu
        substitution: naabu runs only when explicitly configured."""
        state = ctx.state
        addresses = sorted({t for h in hosts for t in scan_targets(h)})
        if state.scope.fixture_mode:
            addresses = sorted({h.host.split(":")[0] for h in hosts})

        def _scan(address: str):
            started = time.monotonic()
            try:
                ports = tcp_scan(
                    address, timeout_s=state.profile.tcp_timeout_s,
                    recheck_timeout_s=state.profile.tcp_recheck_timeout_s)
                return address, sorted(ports), "", time.monotonic() - started
            except Exception as exc:
                return address, [], type(exc).__name__, time.monotonic() - started

        scanned: dict[str, tuple] = {}
        if addresses:
            with ThreadPoolExecutor(max_workers=min(10, len(addresses))) as pool:
                futures = {pool.submit(_scan, a): a for a in addresses}
                for done, future in enumerate(as_completed(futures), 1):
                    address = futures[future]
                    try:
                        outcome = future.result()
                    except Exception as exc:
                        outcome = (address, [], type(exc).__name__, 0.0)
                    scanned[address] = outcome
                    _progress(ctx, "portscan", done, len(addresses),
                              f"addresses scanned ({address} {outcome[3]:.1f}s)")
        for host in hosts:
            targets = ([host.host.split(":")[0]] if state.scope.fixture_mode
                       else scan_targets(host))
            ports: set[int] = set()
            for address in targets:
                ports.update(scanned.get(address, (address, [], "", 0.0))[1])
            known = {finding.port for finding in host.ports}
            for port in sorted(ports):
                if port not in known:
                    host.ports.append(PortFinding(port=port))
            host.ports.sort(key=lambda finding: finding.port)
            ctx.store.upsert_host(host)
        state.tool_paths[PipelineStage.PORTSCAN.value] = ToolPath.BUILTIN.value
        notes.insert(0, coverage_note)
        return Artifact.of(ArtifactKind.PORTS, PipelineStage.PORTSCAN,
                           hosts, notes)
