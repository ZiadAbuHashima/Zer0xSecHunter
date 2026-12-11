"""Delta loop: names discovered mid-run re-enter at resolution, once.

Adopted from BBOT's core critique of phased pipelines and reconFTW's
JS/TLS delta probes (see QA.md "Research adoption"): if crawl, JS or
API discovery finds a new in-scope hostname, a purely phased tool
either re-runs everything or misses that host entirely. This is the
bounded middle path that fits our stage order:

* candidates are collected from state only - crawl other-host URLs
  (`state.discovered_names`), JS backend hosts / API bases, endpoint
  raw URLs, page hosts;
* every candidate is scope-checked in Python before anything touches
  it, deduplicated exactly, and capped (run host budget + a delta
  cap); excess candidates are recorded, not silently dropped;
* ONE extra pass runs resolution (with the wildcard baseline) and
  liveness (same ALIVE definition: distinct 2xx/3xx, wildcard
  baseline comparison) on just the new names. No recursion: names
  found by the delta pass itself do not trigger another pass;
* it is orchestration between API discovery and correlate, not a
  twelfth stage: stage order, checkpoints and flags are unchanged.
  If the operator skipped liveness at its checkpoint, the delta
  pass does not touch the target either.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from .recon import resolve_status, wildcard_baseline
from .state import AssetState, Host, PipelineStage, StageStatus

#: Hard cap on delta candidates checked in one run, on top of the
#: run's own max_hosts budget. A JS bundle naming 500 hosts must not
#: turn one pass into a second enumeration.
MAX_DELTA_HOSTS = 50


def _hostname(value: str) -> str:
    text = (value or "").strip().lower().rstrip(".")
    if "://" in text:
        text = (urlsplit(text).hostname or "").lower().rstrip(".")
    else:
        text = text.split("/")[0].split(":")[0]
    return text


def collect_delta_names(state) -> list[str]:
    """New in-scope hostnames from state, exact-deduped, sorted.

    Sources: crawl-discovered names, JS backend hosts and API bases,
    endpoint raw URLs, crawled page hosts. A name already in
    `state.hosts` is not a delta candidate - it went through the
    funnel already. Scope is checked by the caller (the gate), here
    we only collect and dedupe exactly: similar names are different
    hosts and are all kept.
    """
    found: set[str] = set()
    for name in getattr(state, "discovered_names", []) or []:
        host = _hostname(name)
        if host:
            found.add(host)
    for asset in (getattr(state, "js_assets", {}) or {}).values():
        for name in list(getattr(asset, "backend_hosts", []) or []):
            host = _hostname(name)
            if host:
                found.add(host)
        for base in list(getattr(asset, "api_bases", []) or []):
            host = _hostname(base)
            if host:
                found.add(host)
    for surface in (getattr(state, "api_surfaces", {}) or {}).values():
        host = _hostname(getattr(surface, "base_url", "") or "")
        if host:
            found.add(host)
    for endpoint in (getattr(state, "endpoints", {}) or {}).values():
        for url in list(getattr(endpoint, "raw_urls", []) or []):
            host = _hostname(url)
            if host:
                found.add(host)
    known = {name.lower().rstrip(".") for name in (state.hosts or {})}
    return sorted(found - known)


def run_delta_pass(ctx) -> dict:
    """One bounded resolve+liveness pass over mid-run discoveries.

    Returns (and stores on `state.delta`) the outcome record. Never
    raises for a bad candidate: a name that fails resolution or
    probing is classified and recorded, exactly like the main funnel.
    """
    state = ctx.state
    previous = dict(getattr(state, "delta", {}) or {})
    record: dict = {
        "candidates": 0, "checked": 0, "alive": 0,
        "skipped": 0, "skipped_names": [], "reason": "", "notes": [],
    }
    state.delta = record
    if state.scope.scope_only:
        record["reason"] = "scope-only mode (-d): no delta hosts"
        return record
    if state.scope.fixture_mode:
        record["reason"] = "fixture mode: no delta hosts"
        return record
    # The operator's checkpoint decision binds the delta pass too:
    # liveness skipped means nothing new touches the target.
    for run in state.stage_runs:
        if run.stage is PipelineStage.LIVENESS and run.status is StageStatus.SKIPPED:
            record["reason"] = "liveness skipped by operator: delta pass not run"
            return record

    candidates = collect_delta_names(state)
    if not candidates and previous.get("checked"):
        # Resume: the delta hosts are known now, so there are no new
        # candidates - keep the original pass record instead of
        # overwriting it with "nothing found".
        state.delta = previous
        return previous
    record["candidates"] = len(candidates)
    if not candidates:
        record["reason"] = "no new in-scope names discovered mid-run"
        return record

    in_scope: list[str] = []
    for name in candidates:
        decision = ctx.gate.check(name)
        if decision.allowed:
            in_scope.append(name)
        else:
            record["skipped_names"].append(name)
            record["notes"].append(
                f"{name}: refused by the scope gate ({decision.reason}), "
                "recorded, never probed")
    room = max(0, int(state.scope.max_hosts) - len(state.hosts))
    cap = min(MAX_DELTA_HOSTS, room)
    checked_names = in_scope[:cap]
    overflow = in_scope[cap:]
    if overflow:
        record["skipped_names"].extend(overflow)
        record["notes"].append(
            f"delta cap: {len(overflow)} candidate(s) not checked "
            f"(cap {cap}: delta limit {MAX_DELTA_HOSTS}, host budget "
            f"{state.scope.max_hosts}); recorded, not dropped: "
            + ", ".join(overflow[:10]))
    record["skipped"] = len(record["skipped_names"])
    # Processed names leave the candidate list: they live on in
    # state.hosts (checked) or record["skipped_names"] (refused/capped),
    # so a resumed run does not re-decide them or overwrite the record.
    state.discovered_names = [
        name for name in state.discovered_names
        if _hostname(name) not in set(candidates)]
    if not checked_names:
        record["reason"] = "no candidate passed scope/budget checks"
        return record

    console = getattr(ctx, "console", None)
    if console is not None:
        console.line(f"[delta] {len(checked_names)} new name(s) discovered "
                     "mid-run re-enter at resolution + liveness (one pass)")

    # Resolution with the same wildcard baseline as the main funnel.
    wildcard_ips: set[str] = set()
    try:
        wildcard_ips = wildcard_baseline(
            state.scope.apex_host, probes=state.profile.wildcard_threshold)
    except Exception:
        wildcard_ips = set()
    targets: list[Host] = []
    for name in checked_names:
        host = Host(host=name, sources=["delta"], state=AssetState.DISCOVERED)
        state.hosts[name] = host
        ctx.store.upsert_host(host)
        try:
            ips, cnames, status = resolve_status(name)
        except Exception:
            ips, cnames, status = [], [], "error"
        host.ips = ips
        host.cnames = cnames
        ctx.store.upsert_host(host)
        if status in ("temporary", "error"):
            record["notes"].append(
                f"{name}: DNS lookup inconclusive ({status}), left "
                "unchecked - not NXDOMAIN")
            continue
        if not ips:
            ctx.set_state(name, AssetState.NXDOMAIN,
                          reason="delta: no A/AAAA record")
            continue
        if wildcard_ips and set(ips) <= wildcard_ips and name != state.scope.apex_host:
            ctx.set_state(
                name, AssetState.WILDCARD_SUSPECT,
                reason="delta: resolves only to the wildcard address set",
                evidence=",".join(sorted(ips)))
            targets.append(state.hosts[name])
            continue
        ctx.set_state(name, AssetState.RESOLVED,
                      reason=f"delta: {len(ips)} address(es)",
                      evidence=",".join(ips))
        targets.append(state.hosts[name])

    # Liveness with the same rules as the main stage: builtin probe,
    # wildcard/default-vhost baseline comparison, ALIVE = distinct
    # 2xx/3xx. Reuses LivenessStage's own helpers so the definition
    # cannot drift between the funnel and the delta pass.
    from .stages_recon import LivenessStage
    from .state import ToolPath

    stage = LivenessStage()
    notes: list[str] = []
    baseline = stage._http_wildcard_baseline(ctx, targets, notes) if targets else None
    record["notes"].extend(notes)
    for host in targets:
        current = state.hosts[host.host]
        probe_notes: list[str] = []
        try:
            fingerprint = stage._builtin_probe(ctx, current, probe_notes)
        except Exception as exc:
            record["notes"].append(
                f"{host.host}: delta probe could not run "
                f"({type(exc).__name__}); left unchecked, not filtered")
            continue
        record["notes"].extend(probe_notes)
        if fingerprint is None:
            if current.state is AssetState.RESOLVED:
                ctx.set_state(
                    host.host, AssetState.FILTERED,
                    reason="delta: no HTTP answer on https/http")
            continue
        if (baseline is not None and host.host != state.scope.apex_host
                and stage._matches_baseline(fingerprint, baseline)):
            current.http = fingerprint
            current.wildcard = True
            ctx.store.upsert_host(current)
            if current.state is not AssetState.WILDCARD_SUSPECT:
                try:
                    ctx.set_state(
                        host.host, AssetState.WILDCARD_SUSPECT,
                        reason=(f"delta: HTTP {fingerprint.status_code} "
                                "identical to the wildcard/default-vhost "
                                "baseline (random label)"),
                        evidence=fingerprint.url)
                except Exception as exc:
                    ctx.store.append_event(
                        "transition_refused", host=host.host, reason=str(exc))
            record["notes"].append(
                f"{host.host}: delta wildcard/default-vhost answer - "
                "not alive, excluded from crawl")
            continue
        stage._apply(ctx, current, fingerprint, ToolPath.BUILTIN)

    record["checked"] = len(checked_names)
    record["alive"] = sum(
        1 for name in checked_names
        if state.hosts.get(name) is not None
        and state.hosts[name].state is AssetState.ALIVE)
    record["reason"] = (
        f"{record['checked']} of {record['candidates']} candidate(s) checked, "
        f"{record['alive']} alive (one bounded pass, no recursion)")
    ctx.store.append_event("delta_pass", reason=record["reason"])
    if console is not None:
        console.line(f"[delta] {record['reason']}")
    return record
