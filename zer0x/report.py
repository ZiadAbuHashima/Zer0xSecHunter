"""The report: a query over the run state, not a memory of the run.

His document says the report is written only from the state file. That is the
whole design of this module: `build_payload` reads `RunState` and nothing else.
It never sees a tool's stdout, a response body, or a variable a stage left
behind. If a fact is not in the state, it is not in the report.

Two things the report must never blur:

  * **evidence state.** Every finding prints `confirmed` or `inferred`, and the
    classes behind it. A single-class finding says `inferred` even when the
    string it came from is obviously a key.
  * **authorship.** The model's prose lives in one section, at the end, under a
    heading that says it was written by a model and is not evidence. If the model
    was not configured, or the budget ran out, the section says so instead of
    quietly disappearing.

The body is in English: Arabic RTL broke terminal rendering for the operator. `report.json` carries the same content as data for anything that wants
to read it without parsing prose.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

from .actions import DecisionKind
from .decide import run_decisions
from .export import mask_secret
from .interfaces import Artifact, ArtifactKind, StageContext
from .apidetect import is_api_endpoint, needs_recheck
from .correlate import CANDIDATE_CATEGORIES
from .state import (
    ANSWERING_STATES,
    Confidence,
    PipelineStage,
    RunState,
    RiskBand,
    SILENT_STATES,
    ToolPath,
)

#: A finding with no explanation is not a bug in the report; it is a fact about
#: the run, and it is printed as one.
NO_EXPLANATION = "No explanation: explanations are off by default (opt-in with --explain)."

BAND_ORDER = [RiskBand.CRITICAL, RiskBand.HIGH, RiskBand.MEDIUM, RiskBand.LOW, RiskBand.INFO]
BAND_LABEL = {
    RiskBand.CRITICAL: "critical",
    RiskBand.HIGH: "high",
    RiskBand.MEDIUM: "medium",
    RiskBand.LOW: "low",
    RiskBand.INFO: "info",
}


def _counts_by(values) -> dict[str, int]:
    out: dict[str, int] = {}
    for value in values:
        out[value] = out.get(value, 0) + 1
    return dict(sorted(out.items()))


def _highlight(key: str) -> str:
    from .checks import is_highlight_endpoint

    return is_highlight_endpoint(key)


def _finding_payload(f) -> dict:
    from .checks import catalogue_for

    severity, status, impact, recommendation = catalogue_for(f.category)
    return {
        "id": f.id,
        "host": f.host,
        "endpoint": f.endpoint_key,
        "category": f.category,
        "confidence": f.confidence.value,
        "classes": sorted({c.value for c in f.indicator_classes}),
        "evidence": f.evidence,
        "note": f.note,
        "severity": getattr(f, "severity", "") or severity,
        "status": getattr(f, "status", "") or status or (
            "confirmed" if f.confidence is Confidence.CONFIRMED
            else "verify"),
        "impact": getattr(f, "impact", "") or impact,
        "recommendation": getattr(f, "recommendation", "") or recommendation,
        "explanation": f.explanation,
        "explanation_source": f.explanation_source,
    }


def _positive_controls(state: RunState) -> list[dict]:
    """Protections actually observed, with evidence. State checks plus
    two derived rows (public-by-design keys, auth-required API
    endpoints) that are read straight from state, never invented."""
    rows = [
        {"host": c.host, "kind": c.kind, "target": c.target,
         "title": c.title, "evidence": c.evidence}
        for c in sorted(state.security_checks,
                        key=lambda c: (c.host, c.kind, c.target))
        if c.status == "positive_control"
    ]
    public_keys = [s for s in state.secrets
                   if s.pattern == "public_site_key"]
    if public_keys:
        rows.append({
            "host": public_keys[0].host, "kind": "public_by_design_keys",
            "target": "", "title": "Public-by-design keys only in client code",
            "evidence": [
                f"{len(public_keys)} public site/publishable key(s) "
                "classified public, not counted as secret leaks",
                *[f"{s.file}:{s.line or '-'}" for s in public_keys[:5]],
            ]})
    auth_required = [e for e in state.endpoints.values()
                     if e.auth_evidence == "authentication_required"]
    if auth_required:
        rows.append({
            "host": auth_required[0].host, "kind": "api_auth_required",
            "target": "", "title": "API endpoints require authentication",
            "evidence": [
                f"{len(auth_required)} endpoint(s) answered "
                "authentication_required to a read-only probe",
                *[e.key for e in sorted(
                    auth_required, key=lambda e: e.key)[:5]],
            ]})
    return rows


def _checks_not_checked(state: RunState) -> list[str]:
    """Check families with no recorded result: stated, never implied
    clean. A family counts as checked only when a check row exists."""
    kinds = {c.kind for c in state.security_checks}
    families = [
        ({"security_headers", "security_headers_present"},
         "security headers / CSP / cookie flags"),
        ({"exposed_file", "exposed_file_absent", "exposed_file_possible"},
         "exposed well-known files"),
        ({"source_map_exposed", "source_map_absent", "source_map_not_checked"}, "source maps"),
        ({"admin_login_public", "admin_auth_required",
          "admin_dictionary_disclosure"}, "admin panel surface"),
        ({"username_enumeration_surface", "auth_surface",
          "auth_generic_errors", "auth_error_signals"},
         "auth / username-enumeration surface"),
        ({"otp_policy", "otp_policy_controls", "otp_policy_signals"},
         "OTP policy signals"),
        ({"rate_limit_controls", "rate_limit_signal_absent"},
         "public-endpoint rate-limit signals"),
    ]
    out = [label for wanted, label in families if not (kinds & wanted)]
    out.extend(
        f"{c.title} ({c.host})" for c in state.security_checks
        if c.status == "not_checked")
    return out


def _parameter_risk_groups(state: RunState) -> list[dict]:
    """Parameters grouped by risk level/label, highest first."""
    from .inventory import parameter_risk

    groups: dict[tuple[str, str], list[str]] = {}
    for parameter in state.parameters:
        risk = parameter_risk(parameter)
        labels = risk["labels"] or ["unclassified"]
        for label in labels:
            groups.setdefault((risk["level"], label), []).append(
                f"{parameter.name} ({parameter.origin}, "
                f"{parameter.endpoint_key or parameter.url or parameter.host})")
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    return [
        {"level": level, "label": label,
         "count": len(sorted(set(names))),
         "parameters": sorted(set(names))[:20]}
        for (level, label), names in sorted(
            groups.items(), key=lambda row: (order.get(row[0][0], 9), row[0][1]))
        if level in ("high", "medium", "low")
    ]


def build_payload(state: RunState, *, mask_secrets: bool = False) -> dict:
    """Everything the report says, as data. Built from state only.

    Secret values are shown in full by default so the operator can judge
    a candidate immediately; the report carries a do-not-share warning.
    `mask_secrets=True` (`--mask-secrets`) is the opt-in for a shared copy.
    """
    hosts = sorted(state.hosts.values(), key=lambda h: h.host)
    answering = [h for h in hosts if h.state in ANSWERING_STATES]
    silent = [h for h in hosts if h.state in SILENT_STATES]
    findings = sorted(state.findings, key=lambda f: (f.host, f.category, f.id))

    by_band = {band.value: 0 for band in BAND_ORDER}
    for host in answering:
        if host.risk is not None:
            by_band[host.risk.band.value] += 1

    # One row per stage, last run wins: the store records RUNNING then
    # DONE/SKIPPED, and a resumed run appends again.
    by_stage: dict[str, dict] = {}
    for run in state.stage_runs:
        by_stage[run.stage.value] = {
            "stage": run.stage.value,
            "status": run.status.value,
            "count": run.count,
            "error": run.error,
            "path": state.tool_paths.get(run.stage.value, ToolPath.NONE.value),
            "notes": run.notes,
            # Per-stage manifest (zer0x/manifest.py): completeness
            # verdict + reason, counts in/out, "X of Y checked", and
            # the tools invoked (version + redacted command).
            "completeness": getattr(run, "completeness", "") or "",
            "completeness_reason": getattr(run, "completeness_reason", "") or "",
            "input_count": getattr(run, "input_count", 0),
            "output_count": getattr(run, "output_count", 0),
            "counts_in": getattr(run, "counts_in", {}) or {},
            "counts_out": getattr(run, "counts_out", {}) or {},
            "checked_summary": getattr(run, "checked_summary", "") or "",
            "tools": getattr(run, "tools", []) or [],
            "started_at": run.started_at.isoformat() if run.started_at else "",
            "finished_at": run.finished_at.isoformat() if run.finished_at else "",
        }
    order = [stage.value for stage in PipelineStage]
    stages = [by_stage[name] for name in order if name in by_stage]
    stages += [row for name, row in by_stage.items() if name not in order]
    skipped_stages = [row["stage"] for row in stages if row["status"] == "skipped"]
    if not any(stage["stage"] == PipelineStage.REPORT.value for stage in stages):
        # This file is written by the report stage, so that stage cannot have
        # finished when the file is built. It is listed as running, which is the
        # truth at the moment of writing, rather than left out of its own report.
        stages.append(
            {
                "stage": PipelineStage.REPORT.value,
                "status": "running",
                "count": 0,
                "error": "",
                "path": ToolPath.NONE.value,
                "notes": ["the stage writing this file"],
            }
        )

    return {
        "schema": "zer0x-report/1",
        "run_id": state.run_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": {
            "apex": state.scope.apex,
            "allowed_domains": state.scope.allowed_domains,
            "fixture_mode": state.scope.fixture_mode,
        },
        "authorization": {
            "program": state.authorization.program,
            "authorized_by": state.authorization.authorized_by,
            "scope_text": state.authorization.scope_text,
            "issued_on": state.authorization.issued_on.isoformat(),
            "expires_on": state.authorization.expires_on.isoformat() if state.authorization.expires_on else "",
            # Point 17: informational only, never a gate (operator
            # decision - no paperwork flags, simple -d/-s).
            "expiry_note": (
                "authorization expiry date in saved state is in the "
                f"past ({state.authorization.expires_on.isoformat()}): "
                "informational only, run proceeded"
                if state.authorization.expires_on and not
                state.authorization.covers(
                    datetime.now(timezone.utc).date()) else ""),
        },
        "totals": {
            "hosts": len(hosts),
            "answering": len(answering),
            "silent": len(silent),
            "endpoints": len(state.endpoints),
            "api_endpoints": sum(1 for e in state.endpoints.values()
                                 if is_api_endpoint(e)),
            "site_endpoints": sum(1 for e in state.endpoints.values()
                                  if not is_api_endpoint(e) and not needs_recheck(e)),
            "endpoints_needs_recheck": sum(1 for e in state.endpoints.values()
                                           if needs_recheck(e)),
            "findings": len(findings),
            "findings_confirmed": sum(1 for f in findings if f.confidence is Confidence.CONFIRMED),
            "findings_inferred": sum(1 for f in findings if f.confidence is Confidence.INFERRED),
            "findings_unknown": sum(1 for f in findings if f.confidence is Confidence.UNKNOWN),
            # Headline secrets = confirmed + likely (inferred) only.
            # Unknown demoted candidates are auditable below, never
            # headlined as "Secrets: 60" when they are minified noise.
            "secrets": sum(1 for s in state.secrets
                           if s.confidence is not Confidence.UNKNOWN),
            "secrets_confirmed": sum(1 for s in state.secrets
                                     if s.confidence is Confidence.CONFIRMED),
            "secrets_likely": sum(1 for s in state.secrets
                                  if s.confidence is Confidence.INFERRED),
            "secret_candidates_unknown": sum(
                1 for s in state.secrets if s.confidence is Confidence.UNKNOWN
                and s.pattern != "public_site_key"),
            #: Public identifiers (captcha site keys, publishable keys):
            #: designed to ship in client code, not secret leaks.
            "public_site_keys": sum(
                1 for s in state.secrets if s.pattern == "public_site_key"),
            "secret_candidates_pending": len(state.js_candidates),
            "cve_candidates": sum(len(h.cves) for h in hosts),
            "advisory_leads": sum(len(h.advisory_leads) for h in hosts),
            "pages": len(state.pages),
            "js_assets": sum(1 for j in state.js_assets.values() if j.fetched),
            "api_hosts": len(state.api_surfaces),
            "versions": sum(len(h.versions) for h in hosts),
            "files": len(state.files),
            "takeover_suspects": len(state.takeover_suspects),
            "parameters": len(state.parameters),
            "parameters_site": sum(1 for p in state.parameters if p.origin == "site"),
            "parameters_api": sum(1 for p in state.parameters if p.origin == "api"),
            "parameters_risky": sum(
                1 for p in state.parameters
                if (p.risk_level or "info") in ("high", "medium")),
            "js_review_candidates": len(
                getattr(state, "js_review_candidates", []) or []),
            "ai_observations": len(
                getattr(state, "ai_observations", []) or []),
            "attack_scenarios": len(
                getattr(state, "attack_scenarios", []) or []),
            "js_weaknesses": len(state.js_weaknesses),
            "security_checks": len(state.security_checks),
            "checks_confirmed": sum(
                1 for c in state.security_checks if c.status == "confirmed"),
            "checks_verify": sum(
                1 for c in state.security_checks if c.status == "verify"),
            "positive_controls": sum(
                1 for c in state.security_checks
                if c.status == "positive_control"),
            "checks_not_checked": sum(
                1 for c in state.security_checks
                if c.status == "not_checked"),
        },
        "risk_by_band": by_band,
        "hosts": [
            {
                "host": h.host,
                "state": h.state.value,
                "reason": h.state_reason,
                "ips": list(h.ips),
                "cnames": list(h.cnames),
                "kind": h.kind,
                "risk": h.risk.model_dump(mode="json") if h.risk else None,
                "ports": [
                    {"port": p.port, "protocol": p.protocol, "service": p.service,
                     "product": p.product, "version": p.version}
                    for p in h.ports
                ],
                "versions": [
                    {"name": v.name, "version": v.version, "source": v.source.value,
                     "confidence": v.confidence.value, "ref": v.evidence_ref}
                    for v in h.versions
                ],
                "cves": [m.model_dump(mode="json") for m in h.cves],
                "advisory_leads": [lead.model_dump(mode="json") for lead in h.advisory_leads],
                "http": h.http.model_dump(mode="json") if h.http else None,
                "probe_path": h.probe_path.value,
                "infra_group": h.infra_group,
                "challenge": h.challenge.model_dump(mode="json") if h.challenge else None,
            }
            for h in answering
        ],
        "silent": [
            {"host": h.host, "state": h.state.value, "reason": h.state_reason} for h in silent
        ],
        # Rejects kept auditable (puredns --write-wildcards / BBOT
        # _wildcard.* rule): every host that is NOT in the answering
        # body - wildcard suspects, filtered, NXDOMAIN, out of scope,
        # blocked, still-discovered/unchecked - listed with its state,
        # reason and sources. Nothing is silently deleted; a result
        # you cannot audit is a result you cannot trust.
        "rejects": [
            {"host": h.host, "state": h.state.value,
             "reason": h.state_reason, "sources": list(h.sources),
             "ips": list(h.ips)}
            for h in hosts if h.state not in ANSWERING_STATES
        ],
        "delta": dict(getattr(state, "delta", {}) or {}),
        "duplicate_hosts": dict(getattr(state, "duplicate_hosts", {}) or {}),
        "adaptive_rate_events": list(
            getattr(state, "adaptive_rate_events", []) or []),
        "findings": [
            _finding_payload(f) for f in findings
        ],
        "security_checks": [
            {
                "id": c.id, "host": c.host, "kind": c.kind,
                "target": c.target, "status": c.status,
                "severity": c.severity, "title": c.title,
                "evidence": c.evidence, "impact": c.impact,
                "recommendation": c.recommendation,
                "checked": c.checked, "details": c.details,
            }
            for c in sorted(state.security_checks,
                            key=lambda c: (c.host, c.kind, c.target))
        ],
        "positive_controls": _positive_controls(state),
        "checks_not_checked": _checks_not_checked(state),
        "header_checks": [
            {
                "host": c.host, "url": c.url,
                "missing_headers": c.missing_headers,
                "present_headers": getattr(c, "present_headers", []),
                "weak_headers": getattr(c, "weak_headers", []),
                "insecure_cookies": c.insecure_cookies,
                "cookie_checks": getattr(c, "cookie_checks", []),
                "csp_directives": getattr(c, "csp_directives", {}),
            }
            for c in state.header_checks
        ],
        "highlighted_endpoints": [
            {"key": e.key, "host": e.host, "highlight": _highlight(e.key),
             "auth_evidence": e.auth_evidence,
             "probe_status": e.probe_status}
            for e in sorted(state.endpoints.values(), key=lambda e: e.key)
            if _highlight(e.key)
        ],
        "secret_values_visible": not mask_secrets,
        "secrets": [
            {
                "host": s.host,
                "file": s.file,
                "line": s.line,
                "kind": s.kind.value,
                "pattern": s.pattern,
                "confidence": s.confidence.value,
                "value": mask_secret(s.value) if mask_secrets else s.value,
                "masked": mask_secrets,
            }
            for s in sorted(state.secrets, key=lambda s: (s.host, s.file, s.line or 0))
        ],
        "api": [
            {
                "host": a.host,
                "base_url": a.base_url,
                "origin": a.origin,
                "spec_url": a.spec_url,
                "auth_schemes": a.auth_schemes,
                # Point 8: never claim a probe that did not happen - a
                # legacy/config-derived active_tested with zero recorded
                # probes reads as not probed.
                "active_tested": bool(a.active_tested and a.probed_endpoints > 0),
                "probed_endpoints": a.probed_endpoints,
                "total_endpoints": a.total_endpoints or len(a.endpoint_keys),
                "evidence": a.evidence.value,
                "endpoints": [k for k in a.endpoint_keys
                              if k in state.endpoints
                              and is_api_endpoint(state.endpoints[k])],
                "endpoint_details": [
                    {"key": k,
                     "auth": state.endpoints[k].auth,
                     "auth_context": state.endpoints[k].auth_context,
                     "auth_evidence": state.endpoints[k].auth_evidence,
                     "probe_status": state.endpoints[k].probe_status,
                     "source_class": state.endpoints[k].source_class,
                     "surface_labels": list(
                         state.endpoints[k].surface_labels),
                     "ai_surface_labels": list(
                         state.endpoints[k].ai_surface_labels),
                     "ai_auth_expectation": (
                         state.endpoints[k].ai_auth_expectation),
                     "ai_review_status": (
                         state.endpoints[k].ai_review_status)}
                    for k in a.endpoint_keys if k in state.endpoints],
            }
            for a in sorted(state.api_surfaces.values(), key=lambda a: a.host)
        ],
        "takeover_suspects": [
            {"host": s.host, "cname_target": s.cname_target, "service": s.service,
             "method": s.method, "fingerprint": s.fingerprint,
             "confidence": s.confidence.value, "evidence": s.evidence}
            for s in sorted(state.takeover_suspects, key=lambda s: s.host)
        ],
        "inventory": {
            "files": [
                {"url": f.url, "host": f.host, "kind": f.kind, "status": f.status_code}
                for f in sorted(state.files.values(), key=lambda f: f.url)
            ],
            "parameters_site": [
                {"name": p.name, "host": p.host, "source": p.source,
                 "endpoint": p.endpoint_key, "url": p.url,
                 "risk_labels": list(p.risk_labels),
                 "risk_level": p.risk_level or "info",
                 "risk_source": p.risk_source,
                 "risk_reason": p.risk_reason,
                 "ai_reviewed": bool(p.ai_reviewed)}
                for p in sorted((p for p in state.parameters if p.origin == "site"),
                                key=lambda p: (p.host, p.name))
            ],
            "parameters_api": [
                {"name": p.name, "host": p.host, "source": p.source,
                 "endpoint": p.endpoint_key, "url": p.url,
                 "risk_labels": list(p.risk_labels),
                 "risk_level": p.risk_level or "info",
                 "risk_source": p.risk_source,
                 "risk_reason": p.risk_reason,
                 "ai_reviewed": bool(p.ai_reviewed)}
                for p in sorted((p for p in state.parameters if p.origin == "api"),
                                key=lambda p: (p.host, p.name))
            ],
            "js_weaknesses": [
                {"host": w.host, "file": w.file, "line": w.line, "kind": w.kind,
                 "severity": w.severity, "evidence": w.evidence, "detail": w.detail}
                for w in sorted(state.js_weaknesses, key=lambda w: (w.host, w.file, w.line))
            ],
            "js_truncated": [
                {"url": j.url, "host": j.host, "bytes": j.bytes,
                 "max_bytes": j.max_bytes, "partial": True}
                for j in sorted(state.js_assets.values(), key=lambda j: j.url)
                if getattr(j, "truncated", False)
            ],
            "js_backend": [
                {"url": j.url, "host": j.host, "api_bases": j.api_bases,
                 "backend_hosts": j.backend_hosts, "websocket_urls": j.websocket_urls}
                for j in sorted(state.js_assets.values(), key=lambda j: j.url)
                if j.api_bases or j.backend_hosts or j.websocket_urls
            ],
        },
        "ai_analysis": {
            "js_review_candidates": [
                {"id": c.id, "host": c.host, "file": c.file,
                 "line": c.line, "signal": c.signal,
                 "related_endpoints": c.related_endpoints,
                 "reviewed": bool(c.reviewed)}
                for c in sorted(
                    getattr(state, "js_review_candidates", []) or [],
                    key=lambda c: (c.host, c.file, c.line))
            ],
            "observations": [
                {"id": o.id, "kind": o.kind, "host": o.host,
                 "target": o.target, "labels": o.labels,
                 "note": o.note, "status": o.status,
                 "support": o.support,
                 "evidence_ids": o.evidence_ids, "source": o.source}
                for o in sorted(
                    getattr(state, "ai_observations", []) or [],
                    key=lambda o: (o.host, o.kind, o.target))
            ],
            "scenarios": [
                {"id": sc.id, "host": sc.host, "title": sc.title,
                 "priority": sc.priority, "steps": sc.steps,
                 "evidence_refs": sc.evidence_refs,
                 "hypothesis": True, "source": sc.source}
                for sc in sorted(
                    getattr(state, "attack_scenarios", []) or [],
                    key=lambda sc: (sc.host, sc.title))
            ],
            "parameter_risk_groups": _parameter_risk_groups(state),
        },
        "coverage": {
            "stages": stages,
            "skipped_stages": skipped_stages,
            "advisory_source": state.advisory_source,
            "ai_model": state.ai_model,
            "explain_enabled": bool(state.profile.explain_enabled),
            "ai_used": state.ai_used,
            "ai_errors": state.ai_errors,
            "ai_error_reasons": state.ai_error_reasons[:5],
            "ai_recovered": state.ai_recovered,
            "skipped_items": [
                {"kind": row.kind, "item": row.item, "reason": row.reason}
                for row in state.skipped_decisions[:50]
            ],
            #: Decisions the model never answered because the provider's
            #: limit ran out (or the run had no model): the resume list.
            #: Derived from the skipped records, so a resumed item drops
            #: off this list on its own.
            "ai_limit_pending": [
                {"kind": row.kind, "item": row.item, "reason": row.reason}
                for row in state.skipped_decisions
                if row.reason.startswith("ai_limit_exhausted")
                or row.reason.startswith("no model in this run")
            ],
            #: Items whose model answer was missing/invalid after one
            #: retry (point 12): pending for `zer0x resume`/`reask`,
            #: never padded into an answer or dropped.
            "pending_ai_review": [
                {"kind": row.kind, "item": row.item, "reason": row.reason}
                for row in state.skipped_decisions
                if row.reason.startswith("pending_ai_review")
            ],
            #: Applied decisions linked to their evidence ids (point 13).
            "ai_decisions": state.ai_decisions,
            "ai_calls": state.ai_calls,
            "ai_tokens": state.ai_tokens,
            "ai_token_counter": state.ai_token_counter,
            #: What the deterministic rules settled before the model was
            #: asked, per decision kind, and what the cache saved: a hit
            #: is a call never made. Both are measured, not estimated.
            "ai_deterministic_skipped": state.ai_deterministic_skipped,
            "ai_synthesis_model": state.ai_synthesis_model,
            "ai_cache_hits": state.ai_cache_hits,
            "ai_cache_misses": state.ai_cache_misses,
            "ai_usage": state.ai_usage,
            #: Provider-reported vs estimated totals, kept apart, with
            #: preflight/probe/remedy calls included (point 18).
            "ai_usage_summary": state.ai_usage_summary,
            "ai_single_shot": state.ai_single_shot,
            "ai_single_shot_calls": state.ai_single_shot_calls,
            "ai_single_shot_chunks": state.ai_single_shot_chunks,
            "ai_single_shot_split": state.ai_single_shot_split,
            "ai_single_shot_items": state.ai_single_shot_items,
            "caps": state.budgets.model_dump(mode="json"),
            # Resource limits as they actually bound the run (v1.17):
            # katana aggregate divided among workers, spec attempts
            # on a budget separate from endpoint probes, and the
            # wall clock as an advisory that never truncates.
            "resource_limits": {
                "katana_total_rps": state.budgets.crawl_total_rps,
                "katana_per_host_rps_ceiling":
                    state.budgets.crawl_rps_per_host,
                "katana_aggregate_note": (
                    "total crawl rate divided among active parallel "
                    "katana workers (per-host ceiling applies); "
                    "governed HTTP fetches keep global_rps; nmap and "
                    "other external tools have their own limits"),
                "spec_probe_cap": state.budgets.max_spec_probes,
                "endpoint_probe_cap": state.budgets.max_api_probes,
                "spec_budget_note": (
                    "spec discovery is charged separately and cannot "
                    "consume the endpoint-probe budget"),
                "wall_clock_advisory_s": state.budgets.max_wall_clock_s,
                "wall_clock_note": (
                    "advisory only: crossing it warns and the run "
                    "continues; it never truncates nmap/crawl or "
                    "silently skips remaining targets"),
            },
            # Point 16: the nmap settings on the state profile; the
            # actual resolved command per host is in the portscan
            # stage notes + manifest tool invocations.
            "nmap": {
                "profile": state.profile.nmap_profile,
                "extra_args": list(state.profile.nmap_extra_args),
            },
        },
    }


ADVISORY_STALE_DAYS = 30


def advisory_freshness(source: str, generated_at: str) -> tuple[str, int | None]:
    """The date the advisory data was fetched, and how old it is at report time.

    A snapshot is a fact with a date on it. Six weeks later the matches may have
    moved, and a client-facing report that does not say so is claiming more than
    the data can support.
    """
    found = re.search(r"(\d{4}-\d{2}-\d{2})", str(source or ""))
    if not found:
        return "", None
    fetched = found.group(1)
    try:
        from datetime import date as _date

        then = _date.fromisoformat(fetched)
        now = _date.fromisoformat(str(generated_at or "")[:10])
        return fetched, max(0, (now - then).days)
    except ValueError:
        return fetched, None


STATE_GLOSS = {
    "filtered": "`filtered` - no answer to this measuring host",
    "refused": "`refused` - connection refused (server answered, port closed)",
    "tls_only": "`tls_only` - TLS worked, HTTP did not",
    "nxdomain": "`nxdomain` - no DNS record at all",
}

VANTAGE_NOTE = (
    "> All measurement was done from one host (the machine that ran the tool). "
    "`filtered` means \"no answer to this host\" - not that the name does not exist "
    "or the server is down. Behind a WAF or address filtering, another vantage "
    "point can read differently."
)


def _table(headers: list[str], rows: list[list[str]]) -> list[str]:
    if not rows:
        return ["_Nothing in this section._", ""]
    out = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        out.append("| " + " | ".join(str(cell).replace("|", "\\|") for cell in row) + " |")
    out.append("")
    return out


SEVERITY_RANK_AR = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "unknown": 0}


def _advisory_section(payload: dict) -> list[str]:
    """Advisory matches, grouped by component and version.

    Twelve matches on nine hosts is not twelve vulnerabilities, and a flat table
    of twelve rows reads like twelve. The group carries the count and the worst
    severity; the individual advisories sit underneath with their own links, so
    nothing is hidden and nothing is inflated.
    """
    groups: dict[tuple[str, str], dict] = {}
    for host in payload["hosts"]:
        for match in host["cves"]:
            key = (str(match.get("component") or ""), str(match.get("version") or ""))
            group = groups.setdefault(key, {"matches": [], "hosts": set(), "sources": set()})
            group["matches"].append(match)
            group["hosts"].add(host["host"])
            group["sources"].add(str(match.get("version_source") or ""))

    if not groups:
        return [
            "**No advisory matches in this run.**",
            "",
            "> That does not mean the target is clean. It means no component with a known version was found on the hosts "
            "checked, or the versions found are not in the advisory data shipped with the tool. "
            "What was actually checked is in the coverage section.",
            "",
        ]

    total = sum(len(g["matches"]) for g in groups.values())
    host_count = len({h for g in groups.values() for h in g["hosts"]})
    out = [
        f"> **{total}** advisory match(es), on **{len(groups)}** component/version(s), on **{host_count}** host(s). "
        "A match means the version is inside the affected range, not that the vulnerability is reachable.",
        "",
    ]
    ordered = sorted(
        groups.items(),
        key=lambda kv: (-max(SEVERITY_RANK_AR.get(str(m.get("severity")), 0) for m in kv[1]["matches"]),
                        -len(kv[1]["matches"]), kv[0]),
    )
    rows = []
    for (component, version), group in ordered:
        worst = max((str(m.get("severity") or "unknown") for m in group["matches"]),
                    key=lambda sev: SEVERITY_RANK_AR.get(sev, 0))
        rows.append([
            f"{component} {version}".strip(),
            str(len(group["matches"])),
            worst,
            str(len(group["hosts"])),
            ", ".join(sorted(group["sources"])) or "—",
        ])
    out.extend(_table(["Component and version", "Matches", "Worst severity", "Hosts", "Version source"], rows))
    out.append("")
    for (component, version), group in ordered:
        out.append(f"### {component} {version}".strip())
        out.append("")
        out.append(f"- Matches: **{len(group['matches'])}** - hosts: "
                   + ", ".join(f"`{h}`" for h in sorted(group["hosts"])))
        for match in sorted(group["matches"], key=lambda m: -SEVERITY_RANK_AR.get(str(m.get("severity")), 0)):
            link = str(match.get("advisory_url") or "")
            origin = "model + verified" if match.get("origin") == "model_verified" else "table"
            line = (f"  - `{match['cve_id']}` · {match.get('severity') or 'unknown'} · "
                    f"range `{match.get('matched_range') or '—'}` · {origin}")
            if link:
                line += f" · {link}"
            out.append(line)
            summary = str(match.get("summary") or "").strip()
            if summary:
                out.append(f"    - {summary}")
        out.append("")
    return out


def render_markdown(state: RunState, payload: dict | None = None) -> str:
    payload = payload or build_payload(state)
    lines: list[str] = []
    add = lines.append

    add(f"# Zer0xSecHunter report - {payload['target']['apex']}")
    add("")
    auth = payload["authorization"]
    auth_line = (
        f"Authorization: {auth['program']} "
        f"({auth['issued_on']} → {auth['expires_on'] or 'no expiry date'})"
        if auth["program"]
        else f"Scope: {auth['scope_text']}"
    )
    add(
        f"> Run `{payload['run_id']}` · {payload['generated_at'][:19]} UTC · "
        f"{auth_line}"
    )
    if auth.get("expiry_note"):
        add(f"> Note: {auth['expiry_note']}.")
    add(">")
    add("> Everything in this report is built from the state file; nothing is written from memory.")
    if payload.get("secret_values_visible", True):
        add("> **WARNING: this report contains full secret values. Do not share or upload it.**")
    coverage = payload["coverage"]
    model_name = coverage["ai_model"] or "not configured"
    by_rule = len(coverage.get("skipped_items") or [])
    add(
        f"> Model: `{model_name}` - used in this run: "
        f"{'yes' if coverage['ai_used'] else 'no'} · "
        f"decisions settled by rules: {by_rule}"
    )
    if coverage.get("ai_recovered"):
        add(">")
        add(
            f"> **{coverage['ai_recovered']}** of those decisions were re-asked after the run and resolved "
            "(`zer0x reask`); this report was updated after the re-ask."
        )
    if coverage.get("ai_errors"):
        add(">")
        add(
            f"> **{coverage['ai_errors']}** model call(s) failed "
            f"({'; '.join(coverage.get('ai_error_reasons', [])[:3])}). "
            "Items it should have asked were settled by rules and recorded by name; "
            "`zer0x reask` asks them again separately."
        )
    limit_pending = coverage.get("ai_limit_pending") or []
    if limit_pending:
        by_kind: dict[str, int] = {}
        for row in limit_pending:
            by_kind[row["kind"]] = by_kind.get(row["kind"], 0) + 1
        add(">")
        add(
            f"> **Model limit ran out mid-run**: **{len(limit_pending)}** decision(s) still pending "
            f"({', '.join(f'`{k}`: {v}' for k, v in sorted(by_kind.items()))}) — "
            "The run continued on deterministic rules only until asked. "
            "When quota returns, from the run folder: `zer0x reask run.db`"
        )
    add("")

    # 1. summary
    totals = payload["totals"]
    fetched, age = advisory_freshness(payload["coverage"].get("advisory_source", ""),
                                      payload.get("generated_at", ""))
    add("## 1. Summary")
    add("")
    add(
        f"- Hosts: **{totals['hosts']}** name(s), of which **{totals['answering']}** answered HTTP "
        f"and **{totals['silent']}** did not answer from this vantage point. "
        f"({totals['answering']} of {totals['hosts']} hosts checked and answering; "
        "the rest are listed with reasons under rejects, not deleted.)"
    )
    if payload.get("duplicate_hosts"):
        add("- Duplicate hosts (identical content, crawled/analysed once): "
            + ", ".join(f"{d} = {c}" for d, c in
                        sorted(payload["duplicate_hosts"].items())) + ".")
    delta = payload.get("delta") or {}
    if delta.get("candidates"):
        add(
            f"- Delta loop: **{delta.get('checked', 0)} of "
            f"{delta.get('candidates', 0)}** candidate(s) discovered mid-run "
            f"checked in one bounded pass, **{delta.get('alive', 0)}** alive; "
            "delta hosts were resolved/probed only, not crawled this run."
        )
    add(f"- API endpoints: **{totals.get('api_endpoints', totals['endpoints'])}** "
        f"(site pages/endpoints: **{totals.get('site_endpoints', 0)}**, counted separately, "
        f"not inflated into the API number; needs-manual-recheck: "
        f"{totals.get('endpoints_needs_recheck', 0)}) - API surface on **{totals['api_hosts']}** host(s).")
    add(
        f"- Inventory: **{totals.get('files', 0)}** file(s) - **{totals.get('parameters', 0)}** parameter(s) "
        f"({totals.get('parameters_site', 0)} site - {totals.get('parameters_api', 0)} API) · "
        f"**{totals.get('js_weaknesses', 0)}** JS weakness pattern(s)."
    )
    add(
        f"- Findings: **{totals['findings']}** "
        f"(confirmed {totals['findings_confirmed']} - inferred {totals['findings_inferred']})."
    )
    add(
        f"- AI analysis (bounded, VERIFY/hypothesis only): "
        f"**{totals.get('ai_observations', 0)}** observation(s) from "
        f"**{totals.get('js_review_candidates', 0)}** JS snippet "
        f"candidate(s), **{totals.get('attack_scenarios', 0)}** "
        f"scenario hypothesis(es), "
        f"**{totals.get('parameters_risky', 0)}** high/medium-risk "
        "parameter classification(s). AI proposals never become "
        "findings; deterministic evidence confirms or demotes them."
    )
    add(
        f"- Deterministic security checks: **{totals.get('security_checks', 0)}** "
        f"(confirmed {totals.get('checks_confirmed', 0)} · "
        f"VERIFY {totals.get('checks_verify', 0)} · "
        f"positive controls {totals.get('positive_controls', 0)} · "
        f"not checked {totals.get('checks_not_checked', 0)}). "
        "VERIFY items need authorised server-side confirmation; they are "
        "not confirmed vulnerabilities."
    )
    add(
        f"- Secrets: **{totals['secrets']}** "
        f"(confirmed {totals.get('secrets_confirmed', 0)} · likely {totals.get('secrets_likely', 0)}; "
        f"unknown candidates needing review: {totals.get('secret_candidates_unknown', 0)}"
        f" + {totals.get('secret_candidates_pending', 0)} pending triage, not counted as secrets)"
        f" - candidate advisory matches: **{totals['cve_candidates']}**"
        + (
            f" (advisory data dated **{fetched}**"
            + (f", age {age} days - **review before relying on matches**" if age and age > ADVISORY_STALE_DAYS else "")
            + ")"
            if fetched
            else ""
        )
        + (f" - items needing confirmation: **{totals['advisory_leads']}**" if totals.get("advisory_leads") else "")
        + "."
    )
    add("")
    add(VANTAGE_NOTE)
    add("")
    add("**Risk distribution**")
    add("")
    add("| Band | Hosts |")
    add("| --- | --- |")
    for band in BAND_ORDER:
        add(f"| {BAND_LABEL[band]} (`{band.value}`) | {payload['risk_by_band'][band.value]} |")
    add("")

    # 2. coverage
    add("## 2. What ran and what did not")
    add("")
    add("| Stage | Status | Completeness | Count | Path | Note |")
    add("| --- | --- | --- | --- | --- | --- |")
    for stage in payload["coverage"]["stages"]:
        path = stage["path"]
        path_label = {"external": "external tool", "builtin": "builtin", "none": "-"}.get(path, path)
        completeness = stage.get("completeness") or "—"
        checked = stage.get("checked_summary") or ""
        add(
            f"| `{stage['stage']}` | {stage['status']} | {completeness} | {stage['count']} | {path_label} | "
            f"{checked or (stage['error'] or '').strip() or '—'} |"
        )
        if stage.get("completeness_reason") and completeness != "complete":
            add(f"| | | | | | ↳ {completeness}: {stage['completeness_reason']} |")
        for tool in stage.get("tools", [])[:8]:
            version = f" {tool['version']}" if tool.get("version") else ""
            add(f"| | | | | | ↳ `{tool.get('command', '')}`"
                f" ({tool.get('tool', '')}{version}, exit {tool.get('exit_code', '?')}) |")
        for note in stage.get("notes", [])[:6]:
            add(f"| | | | | | ↳ {note} |")
    add("")
    skipped_stages = payload["coverage"].get("skipped_stages") or []
    if skipped_stages:
        add("- Stages skipped by operator at a checkpoint: "
            + ", ".join(f"`{name}`" for name in skipped_stages)
            + " - their results are absent here; nothing was invented in their place.")
    _limits = payload["coverage"].get("resource_limits") or {}
    if _limits:
        add(
            "- Resource limits: katana aggregate "
            f"{_limits.get('katana_total_rps')} rps total divided among "
            "active parallel workers (per-host ceiling "
            f"{_limits.get('katana_per_host_rps_ceiling')} rps; nmap/other "
            "tools have their own limits); spec attempts capped at "
            f"{_limits.get('spec_probe_cap')} on a budget separate from "
            f"the {_limits.get('endpoint_probe_cap')} endpoint probes; "
            f"wall-clock {_limits.get('wall_clock_advisory_s')}s is "
            "advisory only and never truncates nmap/crawl or silently "
            "skips remaining targets.")
    add(f"- Advisory data source: {payload['coverage']['advisory_source'] or '—'}")
    model = payload["coverage"]["ai_model"] or "not configured"
    add(
        f"- Model: `{model}` - used in this run: {'yes' if payload['coverage']['ai_used'] else 'no'}"
        + (
            f" - **decisions not taken**: {payload['coverage']['ai_errors']} "
            f"({'; '.join(payload['coverage']['ai_error_reasons'][:3])})"
            if payload["coverage"].get("ai_errors")
            else ""
        )
        + (
            f" - calls: {payload['coverage']['ai_calls']}"
            f" - charged tokens (input estimate + output reserve): "
            f"{payload['coverage']['ai_tokens']} "
            f"(counted with `{payload['coverage']['ai_token_counter']}`)"
            if payload["coverage"]["ai_calls"]
            else ""
        )
    )
    usage_summary = payload["coverage"].get("ai_usage_summary") or {}
    if usage_summary:
        add(
            "- AI token accounting: "
            f"estimated input {usage_summary.get('input_tokens_estimated', 0)} / "
            f"output {usage_summary.get('output_tokens_estimated', 0)} / "
            f"total {usage_summary.get('total_tokens_estimated', 0)}; "
            f"provider-reported input {usage_summary.get('input_tokens_provider', 0)} / "
            f"output {usage_summary.get('output_tokens_provider', 0)} / "
            f"total {usage_summary.get('total_tokens_provider', 0)} "
            f"({usage_summary.get('provider_calls', 0)} call(s) with provider usage, "
            f"{usage_summary.get('estimated_only_calls', 0)} estimate-only; "
            f"by purpose: {usage_summary.get('by_purpose', {})})"
        )
    pending_review = payload["coverage"].get("pending_ai_review") or []
    if pending_review:
        add(
            f"- Decisions pending AI review (missing/invalid model answer): "
            f"**{len(pending_review)}** — resume with `zer0x reask run.db`"
        )
    limit_pending = payload["coverage"].get("ai_limit_pending") or []
    if limit_pending:
        add(
            f"- Decisions pending on the model (limit out or no model): **{len(limit_pending)}** — "
            "The run continued on deterministic rules only; when quota returns: `zer0x reask run.db`"
        )
    if payload["coverage"].get("ai_single_shot"):
        add(
            "- Single-shot mode: all model decisions were asked once "
            "after correlate, in "
            f"{payload['coverage']['ai_single_shot_chunks']} chunk(s) / "
            f"{payload['coverage']['ai_single_shot_calls']} call(s) "
            f"for {payload['coverage']['ai_single_shot_items']} item(s)"
            + (
                " - the merged prompt exceeded the single-call limit, "
                "so it was split; no decision was dropped for that"
                if payload["coverage"].get("ai_single_shot_split")
                else " - it all fit in one call"
            )
        )
    skipped = payload["coverage"].get("ai_deterministic_skipped") or {}
    cache_hits = payload["coverage"].get("ai_cache_hits") or 0
    cache_misses = payload["coverage"].get("ai_cache_misses") or 0
    if skipped or cache_hits or cache_misses:
        add(
            "- Settled without a model call (duplicates / provider-confirmed / "
            "already-known - NOT unreviewed items): "
            + (
                ", ".join(f"`{k}`: {v}" for k, v in sorted(skipped.items()))
                if skipped else "no items settled by rules"
            )
            + f" - cache: {cache_hits} hit(s) / {cache_misses} miss(es)"
            + (
                f" - explanation model: `{payload['coverage'].get('ai_synthesis_model')}`"
                if payload["coverage"].get("ai_synthesis_model")
                else ""
            )
        )
    add(
        "- Caps: "
        + " · ".join(
            f"`{key}={value}`" for key, value in payload["coverage"]["caps"].items()
            if key in {"max_hosts_crawl", "max_ai_calls", "max_ai_tokens", "max_api_probes", "max_api_hosts"}
        )
    )
    add("")
    adaptive = payload.get("adaptive_rate_events") or []
    if adaptive:
        backoffs = [e for e in adaptive if e.get("action") == "backoff"]
        add(
            f"- Adaptive rate: **{len(backoffs)}** backoff(s) on 429/503 "
            f"({', '.join(sorted({str(e.get('host', '')) for e in backoffs})[:5])}); "
            "rate halved per host and recovered gradually (x1.2/success), "
            "events in `report.json`."
        )
    rejects = payload.get("rejects") or []
    if rejects:
        add("")
        add("**Rejects — kept auditable, never silently deleted** "
            "(wildcard suspects, filtered, NXDOMAIN, out of scope, "
            "blocked, unchecked):")
        add("")
        add("| Name | State | Reason |")
        add("| --- | --- | --- |")
        for row in rejects[:60]:
            add(f"| `{row['host']}` | {row['state']} | {row['reason'] or '—'} |")
        if len(rejects) > 60:
            add(f"| ... | | and {len(rejects) - 60} more name(s) in `report.json` |")
        add("")
    if payload["silent"]:
        add("**Names that did not answer** (recorded, not in the report body, not called dead):")
        add("")
        add("| Name | State | Reason |")
        add("| --- | --- | --- |")
        for row in payload["silent"][:40]:
            add(f"| `{row['host']}` | {STATE_GLOSS.get(row['state'], row['state'])} | {row['reason']} |")
        if len(payload["silent"]) > 40:
            add(f"| ... | | and {len(payload['silent']) - 40} more name(s) in `report.json` |")
        add("")

    # 3. hosts
    add("## 3. Hosts")
    add("")
    rows = []
    for host in payload["hosts"]:
        risk = host["risk"]
        ports = ", ".join(str(p["port"]) for p in host["ports"][:6]) or "—"
        versions = ", ".join(f"{v['name']} {v['version']}" for v in host["versions"][:3]) or "—"
        http = host.get("http") or {}
        fingerprint = " · ".join(
            part for part in (
                str(http.get("title") or "")[:40],
                str(http.get("server") or "")[:30],
                ", ".join(str(t) for t in (http.get("tech") or [])[:3]),
            ) if part
        ) or "—"
        rows.append(
            [
                f"`{host['host']}`",
                host["state"],
                host["kind"] or "—",
                fingerprint,
                f"{risk['total']} ({BAND_LABEL.get(RiskBand(risk['band']), risk['band'])})" if risk else "—",
                ports,
                versions,
                str(len(host["cves"])),
            ]
        )
    if not rows:
        add(
            f"No host answered HTTP, so there is no host table. Names checked (**{totals['hosts']}**) "
            "with state and reason are in the section above."
        )
        add("")
    if rows:
        lines.extend(_table(["Host", "State", "Kind", "Fingerprint", "Risk", "Ports", "Versions", "CVE?"], rows))
    # WAF blocks named plainly: a challenged host is up and refusing
    # the tool, not dead and not a plain http_error.
    from .challenge import blocked_label

    for host in payload["hosts"]:
        challenge = host.get("challenge") or {}
        if challenge.get("classification") in ("confirmed", "probable"):
            http = host.get("http") or {}
            add("")
            add(f"- `{host['host']}`: **{blocked_label(challenge.get('provider'))}** "
                f"(challenged, {challenge['classification']}, "
                f"HTTP {http.get('status_code') or '?'}, "
                f"marker `{challenge.get('marker') or '-'}`) - host is up, "
                "the WAF is refusing the tool; not counted alive and the "
                "crawl gate is unchanged. Evidence: "
                + "; ".join(challenge.get("evidence") or []) + ".")
        elif challenge.get("classification") == "possible" and \
                challenge.get("provider") not in (None, "other"):
            add("")
            add(f"- `{host['host']}`: possible "
                f"{blocked_label(challenge.get('provider'))} "
                "(possible only - status still decides the state).")

    # 4. findings
    add("## 4. Findings")
    add("")
    if not payload["findings"]:
        add("**No findings in this run.** That is not the same as nothing being checked:")
        add("")
        add(
            f"- Answering hosts: **{totals['answering']}** - pages read: **{totals['pages']}** · "
            f"JS bundles: **{totals['js_assets']}**"
        )
        add(
            f"- API endpoints found: **{totals.get('api_endpoints', totals['endpoints'])}** "
            f"(site: {totals.get('site_endpoints', 0)}) - components with a known version: **{totals['versions']}**"
        )
        add(
            "- A finding needs evidence: an unauthenticated API endpoint, a version inside an advisory "
            "range, a format-confirmed secret, or an answering admin path. Zero above means no evidence, not no checking."
        )
        add("")
    candidates = [f for f in payload["findings"] if f["category"] in CANDIDATE_CATEGORIES]
    detailed = [f for f in payload["findings"] if f["category"] not in CANDIDATE_CATEGORIES]
    if candidates:
        add("### Candidate items (values in scope, not confirmed vulnerabilities)")
        add("")
        lines.extend(
            _table(
                ["ID", "Category", "Severity", "Status", "Confidence", "Evidence"],
                [
                    [f"`{f['id']}`", f["category"], f.get("severity", "info"),
                     "VERIFY", f["confidence"],
                     f["evidence"][0] if f["evidence"] else "—"]
                    for f in candidates
                ],
            )
        )

    def _finding_block(finding):
        add(f"#### `{finding['id']}` — {finding['category']} on `{finding['host']}`")
        add("")
        add(f"- Severity: **{finding.get('severity', 'info')}** - status: "
            f"**{str(finding.get('status', '')).upper() or finding['confidence']}** - "
            f"confidence: **{finding['confidence']}** - indicator classes: "
            f"{', '.join(finding['classes']) or '—'}")
        if finding["endpoint"]:
            add(f"- Endpoint: `{finding['endpoint']}`")
        add("- Evidence:")
        for item in finding["evidence"]:
            add(f"  - `{item}`")
        if finding["note"]:
            add(f"- Note: {finding['note']}")
        if finding.get("impact"):
            add(f"- Impact: {finding['impact']}")
        if finding.get("recommendation"):
            add(f"- Recommendation: {finding['recommendation']}")
        add("")

    confirmed_findings = [f for f in detailed if f.get("status") == "confirmed"]
    verify_findings = [f for f in detailed if f.get("status") != "confirmed"]
    if confirmed_findings:
        add("### Confirmed findings (evidence observed)")
        add("")
        for finding in confirmed_findings:
            _finding_block(finding)
    if verify_findings:
        add("### VERIFY items (need authorised server-side confirmation)")
        add("")
        add("> These are surfaces/signals, not confirmed vulnerabilities. "
            "No credential guessing, account probing or OTP request was performed.")
        add("")
        for finding in verify_findings:
            _finding_block(finding)

    # Deterministic checks + positive controls + not-checked honesty.
    checks = payload.get("security_checks") or []
    add("### Deterministic security checks")
    add("")
    if checks:
        lines.extend(_table(
            ["Check", "Host", "Status", "Severity", "Target", "Evidence"],
            [[c["kind"], f"`{c['host']}`", c["status"], c["severity"],
              f"`{c['target']}`" if c["target"] else "—",
              "; ".join(c["evidence"][:3])] for c in checks[:80]]))
        if len(checks) > 80:
            add(f"_... and {len(checks) - 80} more check(s) in `report.json`._")
            add("")
    else:
        add("_No deterministic security checks were recorded in this run._")
        add("")
    add("### Positive controls observed")
    add("")
    controls = payload.get("positive_controls") or []
    if controls:
        for control in controls:
            add(f"- **{control['title']}** (`{control['host']}`): "
                + "; ".join(control["evidence"][:4]))
        add("")
    else:
        add("_No positive controls were observed (or the checks that "
            "would observe them did not run - see not checked below)._")
        add("")
    not_checked = payload.get("checks_not_checked") or []
    if not_checked:
        add("**Not checked:** " + "; ".join(not_checked)
            + ". Absence of a result here is not evidence of absence.")
        add("")

    # 5. secrets
    add("## 5. Secrets")
    add("")
    if payload.get("secret_values_visible", True):
        add(
            "> **Warning:** secret values are shown **in full** so each can be "
            "judged real-or-garbage at once. Do not share or upload this "
            "report, `run.db` or `config.yaml`. Masking is opt-in "
            "(`--mask-secrets`) for a shared copy."
        )
    else:
        add(
            "> Secret values are **masked** in this copy (`--mask-secrets`); "
            "full values live only in `run.db` - never share it."
        )
    add("")
    _known_secrets = [s for s in payload["secrets"]
                      if s["confidence"] != "unknown"
                      and s["pattern"] != "public_site_key"]
    _unknown_candidates = [s for s in payload["secrets"]
                           if s["confidence"] == "unknown"
                           and s["pattern"] != "public_site_key"]
    _public_keys = [s for s in payload["secrets"]
                    if s["pattern"] == "public_site_key"]
    if _public_keys:
        add(f"Public site/publishable keys: **{len(_public_keys)}** "
            "(designed to ship in client code - not secret leaks, not "
            "counted as secrets). Confirm each is restricted to the "
            "target's domains in the provider console.")
        add("")
        lines.extend(_table(
            ["Host", "File", "Line", "Classification", "Value"],
            [[f"`{s['host']}`", f"`{s['file']}`", str(s["line"] or "—"),
              "public by design", f"`{s['value']}`"]
             for s in _public_keys]))
        add("")
    if _unknown_candidates:
        add(f"Unknown secret candidates needing review: **{len(_unknown_candidates)}** "
            "(demoted/unreviewed strings, shown in full below so each can be "
            "judged real-or-garbage at once; not counted in the Secrets headline).")
        add("")
        lines.extend(_table(
            ["Host", "File", "Line", "Kind", "Pattern", "Value"],
            [[f"`{s['host']}`", f"`{s['file']}`", str(s["line"] or "—"),
              s["kind"], s["pattern"], f"`{s['value']}`"]
             for s in _unknown_candidates[:60]]))
        add("")
    if not _known_secrets:
        add(
            f"**No confirmed secrets.** JS bundles read: **{totals['js_assets']}** · "
            f"pages read: **{totals['pages']}**. "
            "Secrets come from JS bundles and API responses, each with file, line and rule."
        )
        add("")
    if _known_secrets:
        lines.extend(
        _table(
            ["Host", "File", "Line", "Kind", "Pattern", "Confidence", "Value"],
            [
                [
                    f"`{s['host']}`",
                    f"`{s['file']}`",
                    str(s["line"] or "—"),
                    s["kind"],
                    s["pattern"],
                    s["confidence"],
                    f"`{s['value']}`",
                ]
                for s in _known_secrets
            ],
        )
        )

    # 6. cve candidates
    add("## 6. Advisory matches (candidates, not confirmed vulnerabilities)")
    add("")
    add(
        "> Each line means this version is inside the affected range in the advisory data. "
        "Does it mean the vulnerable code is reachable on this host? **No.** No test was performed."
    )
    add(f">> Match source: {payload['coverage']['advisory_source'] or '—'} - each advisory link is in `report.json`.")
    add("")
    lines.extend(_advisory_section(payload))

    leads = [
        (host["host"], lead)
        for host in payload["hosts"]
        for lead in host.get("advisory_leads", [])
    ]
    add("### Items needing confirmation - proposed by the model")
    add("")
    add(
        "> These numbers **come from the model** and are not in the shipped advisory data. "
        "They may be right, stale, or wrong; they are not findings. "
        "that is exactly why this section exists: verify them yourself before any use."
    )
    add("")
    lines.extend(
        _table(
            ["Host", "Component", "Proposal", "Status", "Reason"],
            [
                [
                    f"`{host}`",
                    f"{lead['component']} {lead['version']}",
                    f"`{lead['proposed_id']}`",
                    "unverified" if lead["status"] == "unverified" else "rejected",
                    lead["reason"],
                ]
                for host, lead in leads
            ],
        )
    )

    # 7. api
    add("## 7. API surface")
    add("")
    highlighted = payload.get("highlighted_endpoints") or []
    if highlighted:
        add("### Highlighted auth / admin / OTP endpoints")
        add("")
        lines.extend(_table(
            ["Highlight", "Endpoint", "Auth evidence", "Probe"],
            [[row["highlight"], f"`{row['key']}`",
              row["auth_evidence"] or "unknown", row["probe_status"]]
             for row in highlighted[:60]]))
        if len(highlighted) > 60:
            add(f"_... and {len(highlighted) - 60} more in `report.json`._")
            add("")
    for surface in payload["api"]:
        add(f"### `{surface['host']}`")
        add("")
        add(
            f"- Origin: {surface['origin']} - spec: "
            f"{('`' + surface['spec_url'] + '`') if surface['spec_url'] else 'no spec document'} · "
            f"auth schemes: {', '.join(surface['auth_schemes']) or 'unknown'}"
        )
        add(f"- Actively probed: "
            f"{'yes, read-only' if surface['active_tested'] else 'no'} "
            f"({surface.get('probed_endpoints', 0)} of "
            f"{surface.get('total_endpoints', 0)} endpoint(s) actually probed) "
            f"- evidence: {surface['evidence']}")
        _evidence_counts: dict[str, int] = {}
        for _detail in surface.get("endpoint_details", []):
            _label = _detail.get("auth_evidence") or "not_probed"
            _evidence_counts[_label] = _evidence_counts.get(_label, 0) + 1
        if _evidence_counts:
            add("- Auth evidence: " + ", ".join(
                f"{name}={count}" for name, count in sorted(_evidence_counts.items()))
                + " (authenticated_success is not public: auth was sent)")
        for key in surface["endpoints"][:40]:
            mark = _highlight(key)
            add(f"  - `{key}`" + (f" **[{mark}]**" if mark else ""))
        if len(surface["endpoints"]) > 40:
            add(f"  - ... and {len(surface['endpoints']) - 40} more in `report.json`")
        add("")

    # Inventory: files / parameters / JS weaknesses, from state only.
    inventory = payload.get("inventory") or {}
    add("### Inventory: files, parameters, JS weaknesses")
    add("")
    add(
        f"- Files: **{len(inventory.get('files', []))}** - parameters: "
        f"**{len(inventory.get('parameters_site', []))}** site and"
        f"**{len(inventory.get('parameters_api', []))}** API (each set analysed separately) - "
        f"JS weakness patterns: **{len(inventory.get('js_weaknesses', []))}**."
    )
    add(
        "- Demoted/placeholder parameters are **never deleted**: "
        "they stay in inventory and secrets at `unknown` confidence, shown as "
        "`secret_possible_placeholder` for human review."
    )
    if inventory.get("js_weaknesses"):
        lines.extend(
            _table(
                ["Host", "File", "Line", "Kind", "Severity", "Evidence"],
                [
                    [f"`{w['host']}`", f"`{w['file']}`", str(w["line"] or "—"),
                     w["kind"], w["severity"], w["evidence"][:80]]
                    for w in inventory["js_weaknesses"][:20]
                ],
            )
        )
    add("")

    # Parameter risk + AI observations + scenarios (v1.12), under
    # the API/inventory section: classification and hypotheses,
    # clearly fenced from confirmed findings.
    ai_analysis = payload.get("ai_analysis") or {}
    add("### Parameter risk (classification only - nothing was tested)")
    add("")
    risk_groups = ai_analysis.get("parameter_risk_groups") or []
    if risk_groups:
        lines.extend(_table(
            ["Level", "Label", "Count", "Parameters (examples)"],
            [[group["level"], group["label"], str(group["count"]),
              "; ".join(group["parameters"][:5])]
             for group in risk_groups]))
    else:
        add("_No high/medium/low parameter risk classifications in this run._")
        add("")
    add("### AI observations (VERIFY - proposals judged by deterministic evidence)")
    add("")
    observations = ai_analysis.get("observations") or []
    if observations:
        add("> Model proposals from bounded JS snippets and endpoint/"
            "parameter names. `supported` means deterministic evidence "
            "agrees, `verify` needs authorised confirmation, `demoted` "
            "was contradicted by evidence. None of these is a finding.")
        add("")
        lines.extend(_table(
            ["Kind", "Host", "Status", "Labels", "Target", "Note / support"],
            [[o["kind"], f"`{o['host']}`", o["status"].upper(),
              ", ".join(o["labels"]), f"`{o['target']}`",
              (o["note"] + (" | " if o["note"] and o["support"] else "")
               + "; ".join(o["support"][:2]))[:180]]
             for o in observations[:40]]))
        if len(observations) > 40:
            add(f"_... and {len(observations) - 40} more observation(s) in `report.json`._")
            add("")
    else:
        add("_No AI observations in this run (no model, no candidate "
            "reached the threshold, or the model recorded none)._")
        add("")
    add("### Attack-surface scenarios (hypotheses - not tested)")
    add("")
    scenarios = ai_analysis.get("scenarios") or []
    if scenarios:
        add("> Prioritised hypotheses linking items already in this "
            "report, for authorised manual testing. A scenario is "
            "not a confirmed vulnerability and nothing in it was "
            "exploited or tested by this tool.")
        add("")
        for scenario in scenarios:
            add(f"- **[{scenario['priority']}] {scenario['title']}** "
                f"(`{scenario['host']}`)")
            for step in scenario["steps"]:
                add(f"  - {step}")
            add("  - Evidence refs: "
                + ", ".join(f"`{ref}`" for ref in scenario["evidence_refs"]))
        add("")
    else:
        add("_No scenario hypothesis in this run._")
        add("")

    # 8. the model's prose, fenced off
    add("## 8. Plain-language explanation - written by a model, not evidence")
    add("")
    add(
        "> This is the only section not built directly from state: the model wrote it from "
        "the findings above. It is **not evidence** and cannot raise confidence. "
        "If it conflicts with earlier sections, the earlier item is right."
    )
    add(f"> Model: `{payload['coverage']['ai_model'] or 'not configured'}`")
    add("")
    explained = [f for f in payload["findings"] if f["explanation"]]
    if not explained:
        if not payload["coverage"].get("explain_enabled"):
            add(NO_EXPLANATION + " The model may still have been used "
                "for decisions above; prose is a separate opt-in pass.")
        elif not payload["coverage"].get("ai_model"):
            add("No explanation: no model was configured in this run.")
        else:
            add("No explanation: the explanation pass produced none "
                "(budget or no findings to explain).")
        add("")
    for finding in explained:
        add(f"- **`{finding['id']}`** ({finding['category']} · `{finding['host']}`): {finding['explanation']}")
    add("")

    # 9. appendix
    add("## 9. Appendix")
    add("")
    add(f"- Full JSON file: `run-{state.run_id}.json`")
    add(f"- Recorded run totals: {payload['totals']['hosts']} host(s) - {totals['pages']} page(s) - {totals['js_assets']} JS bundle(s) read.")
    if payload["target"]["fixture_mode"]:
        add("- **Local self-test run**: loopback target; proves the pipeline produces a complete report.")
    add("")
    return "\n".join(lines)


class ReportStage:
    name = PipelineStage.REPORT
    touches_target = False
    outputs = ArtifactKind.REPORT

    def run(self, ctx: StageContext) -> Artifact:
        state = ctx.state
        notes: list[str] = []

        if getattr(ctx, "single_shot", False):
            # EXPLAIN was already asked in the single-shot conversation
            # before this stage; anything it left unanswered stays
            # skipped for `zer0x reask` instead of opening a second one.
            notes.append("AI deferred (single-shot mode): explanations were asked once, before report")
        elif not state.profile.explain_enabled:
            # EXPLAIN is opt-in only (--explain). A default run spends zero
            # model calls on prose: the section stays empty, honestly.
            notes.append("explanations off (default): prose is opt-in only (--explain)")
        else:
            outcome = run_decisions(ctx, [DecisionKind.EXPLAIN], stage="report")
            if outcome.calls or outcome.skipped:
                notes.append(outcome.summary())

        # Measured cost, recorded before the payload is built: the report prints
        # what the run actually spent, not what it was expected to spend.
        from .runner import _record_ai_usage

        _record_ai_usage(state, ctx, ctx.ai)

        payload = build_payload(state, mask_secrets=False)
        markdown = render_markdown(state, payload)
        ctx.workdir.mkdir(parents=True, exist_ok=True)
        md_path = ctx.workdir / f"report-{state.run_id}.md"
        json_path = ctx.workdir / f"report-{state.run_id}.json"
        md_path.write_text(markdown, encoding="utf-8")
        json_path.write_text(
            __import__("json").dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        import os
        for _path in (md_path, json_path):  # full secret values inside
            try:
                os.chmod(_path, 0o600)
            except OSError:
                pass
        ctx.store.append_event("report_written", reason=f"{md_path.name} ({len(markdown)} chars)")
        notes.append(f"report at {md_path}")
        notes.append(f"payload at {json_path}")
        return Artifact.of(
            ArtifactKind.REPORT,
            PipelineStage.REPORT,
            [md_path.name, json_path.name],
            notes,
        )


def write_report(state: RunState, workdir: str | Path, *, mask_secrets: bool = False) -> tuple[Path, Path]:
    """Build both files without a stage context. Used by `zer0x report`.

    Secret values are shown in full by default (with a do-not-share
    warning, files mode 0600); `mask_secrets=True` masks them.
    """
    directory = Path(workdir)
    directory.mkdir(parents=True, exist_ok=True)
    payload = build_payload(state, mask_secrets=mask_secrets)
    md_path = directory / f"report-{state.run_id}.md"
    json_path = directory / f"report-{state.run_id}.json"
    md_path.write_text(render_markdown(state, payload), encoding="utf-8")
    import json, os

    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    for path in (md_path, json_path):  # sensitive either way: 0600
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return md_path, json_path
