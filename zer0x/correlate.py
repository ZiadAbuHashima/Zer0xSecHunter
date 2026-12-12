"""Correlation, advisory matching, scoring and the findings list.

This is stage eight of his document: "Correlation + Scoring", with the +2 rule
actually wired in instead of left in a class nothing called.

What happens here, in order, and why:

  1. **Deterministic clustering first.** Same favicon hash or same body hash
     across hosts is a fact, not an opinion; the IP group from the resolve stage
     is a third. The model is asked about a cluster only when a cluster exists.
  2. **The remaining model decisions.** Secret triage, result reality, version
     inference and correlation all change what the report says, so they run here,
     after every deterministic rule has already had its say.
  3. **Advisory matching.** A known version against a known advisory range. A
     candidate with a source, never a vulnerability.
  4. **Scoring.** A sum of named factors, per host.
  5. **Findings.** One per thing worth a line in the report, each carrying its
     evidence state and where it came from.
"""

from __future__ import annotations

import re

from . import cve as cve_mod
from . import risk as risk_mod
from .actions import DecisionKind
from .ai import correlation_clusters
from .decide import run_decisions
from .interfaces import Artifact, ArtifactKind, StageContext
from .state import (
    AssetState,
    Confidence,
    Finding,
    IndicatorClass,
    PipelineStage,
    RunState,
)


#: Categories that are a lead by definition. Two agreeing classes still do not
#: make them confirmed: an advisory match is a version inside a range, and a
#: string in a bundle is a string in a bundle.
CANDIDATE_CATEGORIES = frozenset({"cve_candidate", "secret_api_key", "secret_password",
                                  "secret_token", "secret_jwt", "secret_cloud_key",
                                  "secret_connection_string", "secret_private_key",
                                  "secret_other"})


#: Paths a rule can point at when it says "this is a management surface".
#: A tag with one of these behind it is a finding; a tag alone is a lead.
ADMIN_PATH_HINTS = (
    "/admin", "/wp-admin", "/wp-login", "/administrator", "/manage",
    "/manager", "/dashboard", "/console", "/cpanel", "/phpmyadmin",
)


def _admin_signal(state: RunState, host: Host) -> list[str]:
    """Deterministic proof that an admin-shaped surface answered on this host."""
    hits: list[str] = []
    for endpoint in state.endpoints.values():
        if endpoint.host != host.host:
            continue
        path = endpoint.key.split(" ", 1)[-1].lower()
        status = str(endpoint.response_shape.get("status", ""))
        answered = status[:1] in ("2", "3") or status in ("401", "403")
        if answered and any(hint in path for hint in ADMIN_PATH_HINTS):
            hits.append(f"{endpoint.key} -> {status}")
    for page in state.pages.values():
        if page.host != host.host:
            continue
        path = page.url.split(host.host, 1)[-1].lower()
        if any(hint in path for hint in ADMIN_PATH_HINTS) and page.status_code:
            hits.append(f"GET {path} -> {page.status_code}")
    return hits


def deterministic_groups(state: RunState) -> dict[str, list[str]]:
    """Deterministic host grouping — no model involved.

    A group is a fact, not an opinion: hosts that share an IP *and* the
    same server banner *and* the same technology set, or hosts that share
    a favicon hash or a body hash (the httpx cluster keys). The group is
    only recorded when it changes prioritisation: a group of two or more
    answering hosts is written to ``host.infra_group`` (the crawl already
    spent its budget once per group in the resolve stage, and the report
    can say the hosts are the same app on several names). A single host,
    or a cluster of hosts that never answered, gets no group — grouping
    it would add a label and no decision.
    """
    clusters: dict[str, list[str]] = {}
    for host in state.hosts.values():
        if host.state not in (AssetState.ALIVE, AssetState.HTTP_ERROR, AssetState.CHALLENGED):
            continue
        if host.http is not None:
            tech_key = ",".join(sorted(host.http.tech))
            banner_key = host.http.server or ""
            ip_key = ",".join(sorted(host.ips))
            if ip_key and (banner_key or tech_key):
                clusters.setdefault(f"infra:{ip_key}|{banner_key}|{tech_key}", []).append(host.host)
    for key, hosts in correlation_clusters(state).items():
        answering = [h for h in hosts if state.hosts.get(h) is not None
                     and state.hosts[h].state in (AssetState.ALIVE, AssetState.HTTP_ERROR, AssetState.CHALLENGED)]
        if len(answering) >= 2:
            clusters.setdefault(key, []).extend(answering)
    return {key: sorted(set(hosts)) for key, hosts in clusters.items() if len(set(hosts)) >= 2}


def _header_findings(state: RunState) -> list[Finding]:
    """Findings from the deterministic security-header checks.

    One finding per host per issue class: missing headers (evidence: the
    header names, the checked URL) and insecure cookies (evidence: the
    cookie name + which flags are missing — never the cookie value).
    Confidence is INFERRED with a single class: the header really was
    absent, but absence is not a tested vulnerability.
    """
    findings: list[Finding] = []
    for check in state.header_checks:
        if check.missing_headers:
            findings.append(_finding(
                host=check.host,
                category="missing_security_header",
                classes=[IndicatorClass.HTTP],
                evidence=[check.url, *[f"missing: {name}" for name in check.missing_headers]],
                note="security headers absent on the root response; a header that is not sent cannot protect the page",
            ))
        if getattr(check, "weak_headers", None):
            findings.append(_finding(
                host=check.host,
                category="weak_security_header",
                classes=[IndicatorClass.HTTP],
                evidence=[check.url, *check.weak_headers[:8]],
                note="security header present but weak; the directive itself is the evidence",
            ))
        if check.insecure_cookies:
            findings.append(_finding(
                host=check.host,
                category="insecure_cookie",
                classes=[IndicatorClass.HTTP],
                evidence=[check.url, *check.insecure_cookies],
                note="a cookie was set without Secure / HttpOnly / SameSite flags",
            ))
    return findings


def _finding(
    *,
    host: str,
    category: str,
    classes: list[IndicatorClass],
    evidence: list[str],
    note: str = "",
    endpoint_key: str | None = None,
    confidence: Confidence | None = None,
) -> Finding:
    """A finding is only `confirmed` when two independent classes agree (+2 rule),
    and never at all when the category is a candidate.

    `confidence` overrides the computed value — used only to *demote* a
    finding to UNKNOWN (a demoted secret, a JS weakness that was not
    tested). It can never promote one: an override of CONFIRMED is refused
    unless the +2 rule already allows it.
    """
    distinct = sorted({c.value for c in classes})
    confirmed = len(distinct) >= 2 and category not in CANDIDATE_CATEGORIES
    chosen = Confidence.CONFIRMED if confirmed else Confidence.INFERRED
    if confidence is not None and confidence is not Confidence.CONFIRMED:
        chosen = confidence
    from .checks import catalogue_for

    severity, status, impact, recommendation = catalogue_for(category)
    if not status:
        status = "confirmed" if chosen is Confidence.CONFIRMED else "verify"
    return Finding(
        host=host,
        endpoint_key=endpoint_key,
        category=category,
        confidence=chosen,
        indicator_classes=classes,
        evidence=[e for e in evidence if e][:8],
        note=note,
        severity=severity,
        status=status,
        impact=impact,
        recommendation=recommendation,
    )


def _check_findings(state: RunState) -> list[Finding]:
    """Findings from deterministic security checks.

    Confirmed checks (dictionary disclosure, exposed file with
    signature, exposed source map) and VERIFY checks (enumeration
    surface, OTP policy, no rate-limit signal observed) become
    findings with the check's own severity/status/impact/
    recommendation. Positive controls, info context and not-checked
    rows never become findings. Signal rows are surfaced only when
    the API stage did not fold them into a final per-host check
    (e.g. it was skipped at a checkpoint), so evidence is not lost
    and never double-counted.
    """
    from .checks import FINDING_CHECK_KINDS

    findings: list[Finding] = []
    final_kinds = {(c.host, c.kind) for c in state.security_checks}
    for check in state.security_checks:
        category = check.kind
        if category == "auth_error_signals":
            if (check.host, "username_enumeration_surface") in final_kinds \
                    or (check.host, "auth_surface") in final_kinds \
                    or (check.host, "auth_generic_errors") in final_kinds:
                continue
            category = "username_enumeration_surface"
        elif category == "otp_policy_signals":
            if (check.host, "otp_policy") in final_kinds \
                    or (check.host, "otp_policy_controls") in final_kinds:
                continue
            category = "otp_policy"
        elif category not in FINDING_CHECK_KINDS:
            continue
        if check.status not in ("confirmed", "verify"):
            continue
        if category == "admin_login_public" and check.severity == "info":
            continue  # public login page alone: context, not a finding
        classes = [IndicatorClass.HTTP]
        if category in ("admin_dictionary_disclosure",
                        "username_enumeration_surface", "otp_policy"):
            classes = [IndicatorClass.CONTENT, IndicatorClass.HTTP] \
                if check.status == "confirmed" else [IndicatorClass.CONTENT]
        finding = _finding(
            host=check.host,
            category=category,
            classes=classes,
            evidence=[check.title, *check.evidence],
            note=("VERIFY: needs authorised server-side confirmation; "
                  "not a confirmed vulnerability"
                  if check.status == "verify" else
                  "confirmed by the evidence observed"),
        )
        finding.severity = check.severity
        finding.status = check.status
        finding.impact = check.impact or finding.impact
        finding.recommendation = check.recommendation or finding.recommendation
        if check.status == "confirmed" and len(classes) >= 2:
            finding.confidence = Confidence.CONFIRMED
        findings.append(finding)
    return findings


def build_findings(state: RunState) -> list[Finding]:
    """Everything the report will list, built from state and nothing else."""
    findings: list[Finding] = []

    for secret in state.secrets:
        if secret.pattern == "public_site_key":
            continue  # public by design: positive control, not a leak
        if secret.confidence is Confidence.UNKNOWN:
            # Demoted, not deleted: the AI called it a placeholder (secret
            # triage drop -> `ai:demoted`, result reality drop ->
            # `ai:placeholder`), but the string really is in the file. It
            # gets a finding of its own, at UNKNOWN confidence, so the
            # reviewer can see it and decide — and so a demotion can never
            # silently erase a real result. An UNKNOWN secret with no
            # demotion marker stays out of the list, as before.
            if any(v in ("ai:demoted", "ai:placeholder") for v in secret.validated_by):
                findings.append(
                    _finding(
                        host=secret.host,
                        category="secret_possible_placeholder",
                        classes=[IndicatorClass.CONTENT],
                        evidence=[
                            f"{secret.file}:{secret.line}" if secret.line else secret.file,
                            f"pattern={secret.pattern}",
                            f"entropy={secret.entropy}",
                        ],
                        note=(
                            "demoted by the model as a likely placeholder, kept as a "
                            "finding at unknown confidence: the string is really in "
                            "the file, so it is listed for a human to check, not dropped"
                        ),
                        confidence=Confidence.UNKNOWN,
                    )
                )
            continue  # the AI called it a placeholder; it stays out of the list
        findings.append(
            _finding(
                host=secret.host,
                category=f"secret_{secret.kind.value}",
                classes=[IndicatorClass.CONTENT],
                evidence=[
                    f"{secret.file}:{secret.line}" if secret.line else secret.file,
                    f"pattern={secret.pattern}",
                    f"entropy={secret.entropy}",
                ],
                note=(
                    "provider format matched: the string is that kind of key"
                    if secret.confidence is Confidence.CONFIRMED
                    else "generic assignment: could be a placeholder, needs a look"
                ),
            )
        )

    for weakness in state.js_weaknesses:
        # A deterministic pattern in a bundle, with its evidence line. The
        # pattern is real; whether it is reachable was not tested, so the
        # finding is INFERRED, never CONFIRMED.
        findings.append(
            _finding(
                host=weakness.host,
                category=f"js_weakness_{weakness.kind}",
                classes=[IndicatorClass.CONTENT],
                evidence=[
                    f"{weakness.file}:{weakness.line}" if weakness.line else weakness.file,
                    weakness.evidence,
                    f"severity={weakness.severity}",
                ],
                note=weakness.detail,
                confidence=Confidence.INFERRED,
            )
        )

    for suspect in state.takeover_suspects:
        # A subdomain takeover suspect: the CNAME and the fingerprint (or
        # the failed resolution) are the evidence. INFERRED, never
        # CONFIRMED — no takeover was attempted, and the finding is a
        # "check this by hand" flag, not a claim that it is taken over.
        evidence = [f"CNAME {suspect.host} -> {suspect.cname_target or '—'}"]
        if suspect.service:
            evidence.append(f"service={suspect.service}")
        if suspect.fingerprint:
            evidence.append(f"fingerprint={suspect.fingerprint}")
        evidence.append(suspect.evidence)
        findings.append(
            _finding(
                host=suspect.host,
                category="subdomain_takeover",
                classes=[IndicatorClass.EXTERNAL]
                + ([IndicatorClass.HTTP] if suspect.method == "subzy" else []),
                evidence=evidence,
                note=(
                    "subdomain takeover suspect: the DNS still points at a "
                    "service that looks unclaimed. Verify by hand before "
                    "acting — no takeover was attempted by this tool."
                ),
                confidence=Confidence.INFERRED,
            )
        )

    for host in state.hosts.values():
        if host.cves:
            # One finding per host, not one per advisory: twenty identical
            # headings bury the findings that matter. The full list is the table
            # in the advisory section, and every line keeps its own source.
            worst = host.cves[0]
            findings.append(
                _finding(
                    host=host.host,
                    category="cve_candidate",
                    classes=[IndicatorClass.CONTENT, IndicatorClass.EXTERNAL],
                    evidence=[
                        f"{len(host.cves)} advisory match(es) across "
                        f"{len({m.component for m in host.cves})} component(s)",
                        *[
                            f"{m.component} {m.version} -> {m.cve_id} ({m.severity}, {m.matched_range})"
                            for m in host.cves[:6]
                        ],
                        worst.advisory_url,
                    ],
                    note=(
                        f"worst match: {worst.severity}, {worst.summary}. "
                        "A version inside an advisory range, not a tested vulnerability."
                    ),
                )
            )
        exposed = [p for p in host.ports if p.port not in (80, 443)]
        if exposed:
            findings.append(
                _finding(
                    host=host.host,
                    category="exposed_service",
                    classes=[IndicatorClass.NETWORK],
                    evidence=[
                        f"{p.port}/{p.protocol} {p.service or 'unknown'}"
                        + (f" {p.product} {p.version}".rstrip() if p.product else "")
                        for p in exposed
                    ],
                    note="a service on a non-standard port; reachability was not tested",
                )
            )
        if host.kind == "admin_panel":
            # A tag is a model's opinion. The finding needs something on the host
            # that a rule can point at: an admin-shaped path that answered. Without
            # it the tag is a lead to check by hand, because otherwise a page title
            # could talk the model into a confirmed finding about itself.
            signal = _admin_signal(state, host)
            if signal:
                findings.append(
                    _finding(
                        host=host.host,
                        category="admin_surface",
                        classes=[IndicatorClass.HTTP],
                        evidence=signal[:3],
                        note="an admin path answered; the model's tag agrees with it",
                    )
                )
            else:
                findings.append(
                    Finding(
                        host=host.host,
                        category="admin_surface_unverified",
                        confidence=Confidence.UNKNOWN,
                        indicator_classes=[],
                        evidence=[f"model tag: {host.kind}"],
                        note=(
                            "the model tagged this host as an admin panel and nothing "
                            "deterministic on the host confirms it: a lead to check by hand, "
                            "not a finding"
                        ),
                    )
                )

    # A plain public page link (e.g. /ar/search/results) answering
    # 200 without auth is not a finding. Require an API-shaped path
    # or a sensitive segment before calling it unauthenticated.
    sensitive = re.compile(
        r"/(?:api|apis|rest|graphql|gql|rpc|odata|v\d+|admin|export|"
        r"users?|orders?|accounts?|internal|private|debug|config|backup)(?:/|$)",
        re.I)
    for endpoint in state.endpoints.values():
        status = str(endpoint.response_shape.get("status", ""))
        path = endpoint.key.split(" ", 1)[-1]
        # Point 8: only a probe that sent no auth and got a 2xx proves
        # "unauthenticated". auth=="none" alone (spec declaration, legacy
        # row, or a 2xx that carried config auth) proves nothing.
        if (endpoint.auth_evidence == "unauthenticated_success"
                and endpoint.probe_status == "probed"
                and status.startswith("2")
                and sensitive.search(path)):
            findings.append(
                _finding(
                    host=endpoint.host,
                    endpoint_key=endpoint.key,
                    category="unauthenticated_endpoint",
                    classes=[IndicatorClass.HTTP],
                    evidence=[
                        f"{endpoint.key} -> {status}",
                        *[f"{i.name}={i.value}" for i in endpoint.indicators[:2]],
                    ],
                    note="answered 2xx to a probe that sent no authentication; one read-only GET, nothing else",
                )
            )

    # Deterministic security-header findings (crawl stage checked the headers).
    findings.extend(_header_findings(state))
    # Deterministic security checks (admin/auth/OTP/rate-limit/source
    # map/exposed file), confirmed and VERIFY kept apart.
    findings.extend(_check_findings(state))

    return findings


class CorrelateStage:
    name = PipelineStage.CORRELATE
    touches_target = False
    outputs = ArtifactKind.FINDINGS

    def run(self, ctx: StageContext) -> Artifact:
        state = ctx.state
        notes: list[str] = []

        # Deterministic grouping only: same IP + banner + tech, or a shared
        # favicon/body hash, across answering hosts. No model is asked —
        # a group is a fact about the evidence, and it is only recorded
        # when it has two or more hosts (a group of one changes nothing).
        clusters = deterministic_groups(state)
        for key, hosts in sorted(clusters.items()):
            for name in hosts:
                host = state.hosts.get(name)
                if host is not None and not host.infra_group:
                    host.infra_group = key
                    ctx.store.upsert_host(host)
        if clusters:
            notes.append(f"{len(clusters)} deterministic group(s) across hosts (same IP/banner/tech or shared fingerprint)")
        unknown_versions = len(state.version_candidates)
        if unknown_versions:
            notes.append(
                f"{unknown_versions} component version(s) unknown: recorded as "
                "unknown, never guessed — only deterministic extraction "
                "(JS bundle patterns, headers, banners) may set a version"
            )

        if getattr(ctx, "single_shot", False):
            # Deferred to the end-of-run conversation: triage and reality
            # checks are asked once, after this stage, and the findings
            # below are rebuilt then.
            notes.append(
                "AI deferred (single-shot mode): secret triage and result "
                "reality will be asked once, after correlate"
            )
            outcome = None
        else:
            outcome = run_decisions(
                ctx,
                [
                    DecisionKind.SECRET_TRIAGE,
                    DecisionKind.RESULT_REALITY,
                ],
                stage="correlate",
            )
            if outcome.calls or outcome.skipped:
                notes.append(outcome.summary())

        # Advisory matching — deterministic only. The table is the bundled
        # snapshot, or the operator's fuller export via `--feed`. A CVE
        # reaches a host only from this table, or from searchsploit output
        # (below): the model never proposes one.
        advisories, label = cve_mod.load_table(feed=state.advisory_feed or None)
        state.advisory_source = label
        cve_mod.set_active_table(advisories)
        matched = cve_mod.correlate(state, advisories=advisories)
        notes.append(f"{matched} advisory candidate(s) from {len(advisories)} advisories ({label})")

        # searchsploit, when installed on Kali: one `--json` lookup per
        # component that has a trusted version but no table match. The
        # output is parsed and a CVE is recorded only when the exploit
        # title literally contains it; a hit without a CVE stays an
        # EDB lead. When searchsploit is not installed, the table (or
        # --feed) is the only source, and the note says so.
        searchsploit_added = self._searchsploit_pass(ctx, advisories, notes)
        if searchsploit_added:
            notes.append(f"{searchsploit_added} advisory match(es) from searchsploit output")

        scores = risk_mod.score_state(state)
        if scores:
            top = max(scores.values(), key=lambda s: s.total)
            notes.append(f"scored {len(scores)} host(s); highest {top.total} ({top.band.value})")

        findings = build_findings(state)
        known = {(f.host, f.category, tuple(f.evidence[:2])) for f in state.findings}
        added = 0
        for finding in findings:
            key = (finding.host, finding.category, tuple(finding.evidence[:2]))
            if key in known:
                continue
            known.add(key)
            state.findings.append(finding)
            ctx.store.add_finding(finding)
            added += 1
        for host in state.hosts.values():
            ctx.store.upsert_host(host)
        notes.append(f"{added} new finding(s)")
        # Scenario correlation (v1.12): one bounded call linking
        # state items already recorded into a hypothesis. It runs
        # after findings exist so it can cite them; it can never
        # create a finding itself. Frugal/single-shot defer or skip
        # it inside ai.plan / the single-shot pass.
        if getattr(ctx, "single_shot", False):
            notes.append(
                "AI deferred (single-shot mode): scenario correlation "
                "will be asked once, after correlate")
        else:
            outcome = run_decisions(
                ctx, [DecisionKind.SCENARIO_CORRELATION],
                stage="correlate")
            if outcome.calls or outcome.applied:
                notes.append(outcome.summary())
            if state.attack_scenarios:
                notes.append(
                    f"{len(state.attack_scenarios)} attack-surface "
                    "scenario hypothesis(es) recorded (hypothesis "
                    "only, not tested)")
        return Artifact.of(ArtifactKind.FINDINGS, PipelineStage.CORRELATE, state.findings, notes)

    def _searchsploit_pass(self, ctx: StageContext, advisories, notes: list[str]) -> int:
        """Deterministic searchsploit lookups for unmatched versions.

        Returns matches added. A missing binary is not an error: the
        table already ran, and the note records that searchsploit was
        not available on this box.
        """
        import shutil

        from .discovery import parse_searchsploit_output, searchsploit_args

        state = ctx.state
        if shutil.which("searchsploit") is None:
            notes.append("searchsploit not installed: CVE lookup used the local advisory table only")
            return 0
        added = 0
        for host in sorted(state.hosts.values(), key=lambda h: h.host):
            matched_components = {m.component for m in host.cves}
            for version in host.versions:
                if not version.version:
                    continue
                name = cve_mod.normalize_component(version.name)
                if name in matched_components:
                    continue
                try:
                    result = ctx.tools.run(
                        searchsploit_args(name), host=host.host, timeout_s=120.0
                    )
                except Exception as exc:  # noqa: BLE001 — a failed lookup must not kill correlate
                    notes.append(f"{host.host}: searchsploit failed for {name} ({type(exc).__name__})")
                    continue
                if getattr(result, "exit_code", 1) != 0:
                    continue
                from .recon import read_stdout_text

                text = read_stdout_text(getattr(result, "stdout_path", None))
                hits = parse_searchsploit_output(text)
                added += cve_mod.apply_searchsploit_hits(
                    state, host=host, component=version.name, version=version, hits=hits
                )
        return added
