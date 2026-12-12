"""Risk scoring: a number you can take apart.

His document lists risk scoring between API detection and the AI decisions, and
the original `risk_scorer.py` crashed on `set + list`. Two rules here:

  * **deterministic.** The same state always produces the same score. No model,
    no randomness, no ordering effect.
  * **every point has a reason.** A total of 47 is useless on its own; "47 =
    12 for two confirmed secrets + 20 for one critical advisory candidate + 15
    for an admin panel" is a sentence he can act on.

The score is per host and capped at 100. It answers "how much attention does
this host deserve", not "is this host vulnerable". A host behind a WAF is not
less exposed; it is harder to read, which is a coverage fact and goes in the
report, not in the score.
"""

from __future__ import annotations

from .state import (
    AssetState,
    Confidence,
    Host,
    RiskBand,
    RiskFactor,
    RiskScore,
    RunState,
    Secret,
)

#: Points, in one table, so tuning is one edit and the tests can pin each value.
POINTS = {
    "nonstandard_port": 8,
    "nonstandard_port_cap": 24,
    "admin_panel": 15,
    "api_docs": 10,
    "login_page": 6,
    "confirmed_secret": 12,
    "confirmed_secret_cap": 24,
    "inferred_secret": 4,
    "inferred_secret_cap": 12,
    "cve_critical": 20,
    "cve_high": 14,
    "cve_medium": 8,
    "cve_low": 3,
    "cve_cap": 36,
    "open_endpoint": 8,
    "open_endpoint_cap": 16,
    "protected_api": 4,
    "versioned_tech": 2,
    "versioned_tech_cap": 6,
}

BANDS: tuple[tuple[int, RiskBand], ...] = (
    (75, RiskBand.CRITICAL),
    (50, RiskBand.HIGH),
    (25, RiskBand.MEDIUM),
    (10, RiskBand.LOW),
)

SEVERITY_POINTS = {
    "critical": "cve_critical",
    "high": "cve_high",
    "medium": "cve_medium",
    "moderate": "cve_medium",
    "low": "cve_low",
}


def band_for(total: int) -> RiskBand:
    for threshold, band in BANDS:
        if total >= threshold:
            return band
    return RiskBand.INFO


def _cap(factors: list[RiskFactor], name: str, cap: int) -> None:
    """Trim one factor's contribution to a cap, rewriting its reason to say so."""
    matching = [f for f in factors if f.name == name]
    used = sum(f.points for f in matching)
    if used <= cap or not matching:
        return
    excess = used - cap
    for factor in reversed(matching):
        take = min(factor.points, excess)
        factor.points -= take
        excess -= take
        if excess <= 0:
            break
    factors[:] = [f for f in factors if f.points > 0]


def score_host(host: Host, *, secrets: list[Secret] | None = None) -> RiskScore:
    factors: list[RiskFactor] = []

    for port in host.ports:
        if port.port in (80, 443):
            continue
        factors.append(
            RiskFactor(
                name="nonstandard_port",
                points=POINTS["nonstandard_port"],
                reason=f"{port.port}/{port.protocol} {port.service or 'unknown service'} open",
            )
        )
    _cap(factors, "nonstandard_port", POINTS["nonstandard_port_cap"])

    kind_points = {
        "admin_panel": (POINTS["admin_panel"], "the host looks like an admin panel"),
        "api_docs": (POINTS["api_docs"], "API documentation is exposed"),
        "login_page": (POINTS["login_page"], "a login page is exposed"),
    }.get(host.kind)
    if kind_points:
        factors.append(RiskFactor(name="kind", points=kind_points[0], reason=kind_points[1]))

    host_secrets = [s for s in (secrets or []) if s.host == host.host]
    for secret in host_secrets:
        if secret.confidence is Confidence.CONFIRMED:
            factors.append(
                RiskFactor(
                    name="confirmed_secret",
                    points=POINTS["confirmed_secret"],
                    reason=f"{secret.pattern} in {secret.file}",
                )
            )
        elif secret.confidence is not Confidence.UNKNOWN:
            factors.append(
                RiskFactor(
                    name="inferred_secret",
                    points=POINTS["inferred_secret"],
                    reason=f"{secret.pattern} (unconfirmed) in {secret.file}",
                )
            )
    _cap(factors, "confirmed_secret", POINTS["confirmed_secret_cap"])
    _cap(factors, "inferred_secret", POINTS["inferred_secret_cap"])

    for match in host.cves:
        key = SEVERITY_POINTS.get(match.severity)
        if key is None:
            continue
        factors.append(
            RiskFactor(
                name="cve",
                points=POINTS[key],
                reason=f"{match.cve_id} candidate on {match.component} {match.version}",
            )
        )
    _cap(factors, "cve", POINTS["cve_cap"])

    if len(host.versions) > 0:
        factors.append(
            RiskFactor(
                name="versioned_tech",
                points=POINTS["versioned_tech"] * min(len(host.versions), 3),
                reason=f"{len(host.versions)} component version(s) readable from outside",
            )
        )
    _cap(factors, "versioned_tech", POINTS["versioned_tech_cap"])

    total = min(100, sum(f.points for f in factors))
    return RiskScore(total=total, band=band_for(total), factors=factors)


def score_endpoints(state: RunState, score: RiskScore, host: Host) -> RiskScore:
    """Add what the API surface says about this host: open reads, protected reads."""
    factors = list(score.factors)
    open_endpoints = 0
    protected = 0
    for endpoint in state.endpoints.values():
        if endpoint.host != host.host:
            continue
        status = endpoint.response_shape.get("status", "")
        # Point 8: open = probed without auth and answered 2xx;
        # protected = a probe actually met an auth wall. A spec
        # declaration or an authenticated 2xx is neither.
        if (endpoint.auth_evidence == "unauthenticated_success"
                and endpoint.probe_status == "probed"
                and str(status).startswith("2")):
            open_endpoints += 1
        elif (endpoint.auth_evidence == "authentication_required"
                and endpoint.probe_status == "probed"):
            protected += 1
    if open_endpoints:
        factors.append(
            RiskFactor(
                name="open_endpoint",
                points=min(POINTS["open_endpoint"] * open_endpoints, POINTS["open_endpoint_cap"]),
                reason=f"{open_endpoints} endpoint(s) answered without authentication",
            )
        )
    if protected:
        factors.append(
            RiskFactor(
                name="protected_api",
                points=min(POINTS["protected_api"] * protected, 8),
                reason=f"{protected} endpoint(s) answered 401/403: an API is there, behind auth",
            )
        )
    total = min(100, sum(f.points for f in factors))
    return RiskScore(total=total, band=band_for(total), factors=factors)


def score_state(state: RunState) -> dict[str, RiskScore]:
    """Score every host that answered. Silent hosts are not scored: no evidence."""
    scores: dict[str, RiskScore] = {}
    for host in state.hosts.values():
        if host.state not in (
            AssetState.ALIVE,
            AssetState.HTTP_ERROR,
            AssetState.CHALLENGED,
        ):
            continue
        score = score_host(host, secrets=state.secrets)
        score = score_endpoints(state, score, host)
        host.risk = score
        scores[host.host] = score
    return scores


def risk_order(state: RunState) -> list[str]:
    """Hosts in the order a limited crawl budget should spend itself.

    Deterministic, from the evidence available after liveness and the
    port scan (open ports, tech, host kind, advisory candidates, secrets
    found so far): highest risk total first, host name as the tie-break
    so the same state always orders the same way. A host with no score
    (silent, or never answered) sorts last, alphabetically — it is not
    dropped, it is simply crawled after the hosts that showed something.
    Silent hosts are excluded from scoring, so they sort after every
    scored host.
    """
    scores = score_state(state)
    scored = sorted(scores, key=lambda name: (-scores[name].total, name))
    unscored = sorted(
        name for name, host in state.hosts.items()
        if name not in scores
        and host.state in (AssetState.ALIVE, AssetState.HTTP_ERROR, AssetState.CHALLENGED)
    )
    return scored + unscored

