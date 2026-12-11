"""Subdomain takeover check: Subzy when it is installed, a deterministic
DNS check when it is not.

Where it sits: after enumerate/resolve. A subdomain must be resolved and
its CNAME known before it can be judged dangling — the WildcardStage
already records `host.cnames` (dnsx `-cname`), and the ResolveStage runs
the deterministic check on those. The LivenessStage runs Subzy, because
Subzy fetches the subdomain over HTTP and that stage is the one that
already touches live targets.

Deterministic first, and a finding needs a reason, not a hunch:

  * **dangling CNAME** — the subdomain CNAMEs to a known-takeoverable
    service (GitHub Pages, Heroku, AWS S3, Azure, Shopify, …) and that
    CNAME target does not resolve at all (NXDOMAIN). The resource is
    gone, the DNS still points at it. Evidence: the CNAME target and
    the failed resolution.
  * **Subzy fingerprint** — Subzy fetched the subdomain and its response
    matched a fingerprint from can-i-take-over-xyz. Evidence: the
    service name and the fingerprint, as Subzy reported them.

What is NOT a finding: a bare NXDOMAIN with no CNAME (nothing points
anywhere, so nothing can be taken over), and a CNAME to a known service
whose target still resolves (that needs a fingerprint check, which is
what Subzy is for — the DNS check alone cannot call it).

A suspect is INFERRED, never CONFIRMED: no takeover was attempted, and
the finding says "check this by hand". Suspects are kept in
`state.takeover_suspects` and turned into findings by the correlate
stage, so they are never silently dropped.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from .recon import resolve_name, resolve_status
from .state import Confidence, TakeoverSuspect


@dataclass(frozen=True)
class TakeoverService:
    """One service whose resources can be claimed after they are deleted."""

    suffix: str            # the CNAME target ends with this
    service: str
    fingerprint: str       # the response string can-i-take-over-xyz lists for it


#: Curated subset of can-i-take-over-xyz, only the entries whose fingerprint
#: is a distinctive response string (not a bare status code). A service
#: whose "fingerprint" is just a 404 is not listed: a 404 proves nothing.
KNOWN_TAKEOVER_SERVICES: tuple[TakeoverService, ...] = (
    TakeoverService("github.io", "GitHub Pages",
                    "There isn't a GitHub Pages site here."),
    TakeoverService("herokuapp.com", "Heroku", "No such app"),
    TakeoverService("herokudns.com", "Heroku", "No such app"),
    TakeoverService("s3.amazonaws.com", "AWS S3", "NoSuchBucket"),
    TakeoverService("azurewebsites.net", "Azure", "404 Web Site not found"),
    TakeoverService("myshopify.com", "Shopify",
                    "Sorry, this shop is currently unavailable"),
)


def service_for_cname(cname: str) -> TakeoverService | None:
    """The known-takeoverable service a CNAME target belongs to, if any."""
    target = (cname or "").lower().rstrip(".")
    for service in KNOWN_TAKEOVER_SERVICES:
        if target == service.suffix or target.endswith("." + service.suffix):
            return service
    return None


def _target_resolves(target: str, *, resolve=None) -> bool | None:
    """Does the CNAME target have an address? True / False / None=unknown.

    Unknown matters: a temporary resolver failure is not NXDOMAIN.
    Calling it "does not resolve" manufactures a takeover suspect out
    of a busy resolver - a false positive. A resolver callable (for
    tests) takes a hostname and returns (ips, cnames); an exception
    from it is unknown, never False. The default path distinguishes
    temporary failures via recon.resolve_status.
    """
    if resolve is None:
        ips, _cnames, status = resolve_status(target)
        if status in ("temporary", "error"):
            return None
        return bool(ips)
    try:
        ips, _cnames = resolve(target)
    except Exception:
        return None
    return bool(ips)


def deterministic_check(host: str, cnames: list[str], *, resolve=None,
                        notes: list[str] | None = None) -> TakeoverSuspect | None:
    """One host, judged by DNS alone. None means "not a suspect by this rule".

    The rule needs all three: a CNAME, a known-takeoverable service, and a
    target that does not resolve. A host with no CNAME — including a bare
    NXDOMAIN — is never a suspect here.
    """
    for cname in cnames or []:
        service = service_for_cname(cname)
        if service is None:
            continue
        resolves = _target_resolves(cname, resolve=resolve)
        if resolves is None:
            # Not checked, not a suspect, and not silent: the operator
            # is told this CNAME still needs a manual look.
            if notes is not None:
                notes.append(
                    f"takeover check inconclusive for {host} -> {cname} "
                    f"({service.service}): resolver failure, not NXDOMAIN - "
                    "check by hand")
            continue
        if resolves:
            continue
        return TakeoverSuspect(
            host=host,
            cname_target=cname,
            service=service.service,
            method="dns_dangling",
            fingerprint=service.fingerprint,
            evidence=(
                f"CNAME {host} -> {cname} ({service.service}); "
                f"{cname} does not resolve (NXDOMAIN) — the resource is gone "
                f"and the DNS still points at it"
            ),
            confidence=Confidence.INFERRED,
        )
    return None


def check_all(state, *, resolve=None,
              notes: list[str] | None = None) -> list[TakeoverSuspect]:
    """The deterministic check over every discovered subdomain in the state.

    The apex itself is excluded: it is not a subdomain, and a CNAME on it
    is the operator's own record. Hosts already recorded as suspects are
    not duplicated. In fixture mode there are no CNAMEs, so nothing is found.
    """
    seen = {s.host for s in state.takeover_suspects}
    candidates = [
        host for host in sorted(state.hosts.values(), key=lambda h: h.host)
        if host.host != state.scope.apex_host and host.host not in seen and host.cnames
    ]
    if not candidates:
        return []
    # Each check is an independent DNS question about a CNAME target:
    # ask them in parallel (bounded), keep the sorted order in the result.
    from concurrent.futures import ThreadPoolExecutor

    # Per-host note lists, merged in candidate (sorted) order after the
    # pool: workers never append to a shared list, so neither results
    # nor notes depend on completion order. A worker that raises is
    # recorded as inconclusive for that host, never dropped silently
    # and never allowed to kill the other checks.
    def _check(host):
        host_notes: list[str] = []
        try:
            suspect = deterministic_check(
                host.host, list(host.cnames), resolve=resolve, notes=host_notes)
        except Exception as exc:  # one bad host must not lose the rest
            host_notes.append(
                f"takeover check failed for {host.host} "
                f"({type(exc).__name__}): not checked, check by hand")
            suspect = None
        return suspect, host_notes

    with ThreadPoolExecutor(max_workers=min(20, len(candidates))) as pool:
        results = list(pool.map(_check, candidates))
    if notes is not None:
        for _suspect, host_notes in results:
            notes.extend(host_notes)
    return [suspect for suspect, _host_notes in results if suspect is not None]


# --------------------------------------------------------------------------- #
# Subzy
# --------------------------------------------------------------------------- #

#: subzy v1.2 output, one line per host:
#:   [ VULNERABLE ]  -  https://assets.example.com  [ AWS/S3 ]
#:   [ NOT VULNERABLE ]  -  https://api.example.com
#:   [ HTTP ERROR ]  -  https://legacy.example.com
_SUBZY_LINE_RE = re.compile(
    r"\[\s*VULNERABLE\s*\]\s*-\s*(?:https?://)?(?P<host>[A-Za-z0-9.\-_:\[\]]+)"
    r"(?:\s*\[\s*(?P<service>[^\]]+?)\s*\])?",
    re.I,
)


def parse_subzy_output(text: str) -> list[dict]:
    """Subzy's vulnerable hosts, tolerantly.

    Accepts the text lines above and, when Subzy was asked for JSON
    (`--output results.json --format json`), one JSON object per line (or
    a JSON array) with a vulnerable flag and a subdomain/service. A line
    that is neither shape is ignored, never invented into a suspect.
    """
    found: list[dict] = []
    if not text:
        return found
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("{") or line.startswith("["):
            try:
                parsed = json.loads(line)
            except ValueError:
                parsed = None
            objects = parsed if isinstance(parsed, list) else ([parsed] if isinstance(parsed, dict) else [])
            for obj in objects:
                if not isinstance(obj, dict):
                    continue
                vulnerable = obj.get("vulnerable") is True or str(obj.get("status") or "").lower() == "vulnerable"
                host = str(obj.get("subdomain") or obj.get("host") or obj.get("target") or "").strip()
                if not vulnerable or not host:
                    continue
                host = host.split("://", 1)[-1].split("/", 1)[0]
                found.append({
                    "host": host.lower(),
                    "service": str(obj.get("service") or obj.get("provider") or ""),
                    "evidence": str(obj.get("output") or obj.get("fingerprint") or ""),
                })
            if parsed is not None:
                continue
        match = _SUBZY_LINE_RE.search(line)
        if match:
            found.append({
                "host": match.group("host").lower().rstrip("."),
                "service": (match.group("service") or "").strip(),
                "evidence": line,
            })
    return found


def subzy_args(targets_file: str | Path, *, concurrency: int = 10, timeout_s: int = 10) -> list[str]:
    """`subzy run --targets <file> --hide_fails`: only vulnerable hosts are
    printed, so the output is the finding list, not a log to re-parse."""
    return [
        "subzy", "run", "--targets", str(targets_file),
        "--hide_fails", "--concurrency", str(concurrency), "--timeout", str(timeout_s),
    ]


def run_subzy_check(ctx, hosts: list[str]) -> list[TakeoverSuspect]:
    """Run Subzy over these hosts, or [] with a note when it cannot run.

    A missing binary (exit 127) is not an error: the caller falls back to
    the deterministic DNS check, and the note says so. Subzy's own
    fingerprint is the evidence — the CNAME is looked up from state when
    the host has one, so the suspect carries both halves.
    """
    state = ctx.state
    targets = sorted({h for h in hosts if h and h != state.scope.apex_host})
    if not targets:
        return []
    targets_file = Path(ctx.workdir) / "subzy-targets.txt"
    targets_file.parent.mkdir(parents=True, exist_ok=True)
    targets_file.write_text("\n".join(targets) + "\n", encoding="utf-8")
    from .toolpaths import binary_for

    binary = binary_for(ctx, "subzy")
    if not binary:
        return []
    argv = subzy_args(targets_file)
    argv[0] = binary
    try:
        result = ctx.tools.run(argv, host=targets[0], timeout_s=180.0)
    except Exception as exc:
        ctx.store.append_event("takeover_subzy_failed", reason=f"subzy failed: {type(exc).__name__}: {exc}")
        return []
    if result.exit_code != 0:
        ctx.store.append_event(
            "takeover_subzy_unavailable",
            reason=f"subzy exited {result.exit_code} ({result.stderr_tail[:120]}); "
                   "deterministic DNS check is the fallback",
        )
        return []
    from .recon import read_stdout_text

    text = read_stdout_text(getattr(result, "stdout_path", None))
    suspects: list[TakeoverSuspect] = []
    seen = {s.host for s in state.takeover_suspects}
    for row in parse_subzy_output(text):
        if row["host"] in seen:
            continue
        seen.add(row["host"])
        host_record = state.hosts.get(row["host"])
        cnames = list(host_record.cnames) if host_record is not None else []
        service = row["service"] or (service_for_cname(cnames[0]).service if cnames and service_for_cname(cnames[0]) else "")
        fingerprint = ""
        if cnames:
            matched = service_for_cname(cnames[0])
            fingerprint = matched.fingerprint if matched else ""
        suspects.append(TakeoverSuspect(
            host=row["host"],
            cname_target=cnames[0] if cnames else "",
            service=service,
            method="subzy",
            fingerprint=fingerprint,
            evidence=(
                f"subzy: {row['host']} is VULNERABLE"
                + (f" [{row['service']}]" if row["service"] else "")
                + (f"; CNAME -> {cnames[0]}" if cnames else "")
                + (f"; fingerprint: {fingerprint}" if fingerprint else "")
            ),
            confidence=Confidence.INFERRED,
        ))
    return suspects
