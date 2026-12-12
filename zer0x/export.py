"""End of run: one clean JSON next to the report.

SQLite is the working store, not the deliverable. When the run finishes it
writes `run-<id>.json`: plain, sorted, readable in any editor, openable without
this codebase. Secret values are MASKED by default (first 4 + last 4 chars):
a report is the file most likely to be shared, and a leaked credential in it
is the one mistake that cannot be undone. `--include-secret-values` prints
them in full, for the operator's own copy only — and even then the file is
written with mode 0600. The working store (`run.db`) still holds the full
values; that is by design, and `run.db` must never be shared or committed.
"""

from __future__ import annotations

import json
from pathlib import Path

from .state import RunState, Secret, utcnow


def mask_secret(value: str, *, keep: int = 4) -> str:
    """Enough to recognise the value, not enough to use it."""
    if not value:
        return ""
    if len(value) <= keep * 2:
        return value[:keep] + "…"
    return f"{value[:keep]}…{value[-keep:]}"


def _secret_row(secret: Secret, *, mask: bool) -> dict:
    return {
        "host": secret.host,
        "file": secret.file,
        "line": secret.line,
        "kind": secret.kind.value,
        "pattern": secret.pattern,
        "confidence": secret.confidence.value,
        "value": mask_secret(secret.value) if mask else secret.value,
    }


def build_export(state: RunState, *, mask_secrets: bool = False) -> dict:
    from .inventory import inventory_summary, split_parameters

    hosts = sorted(state.hosts.values(), key=lambda h: h.host)
    params = split_parameters(list(state.parameters))
    return {
        "schema": "zer0x-run/1",
        "run_id": state.run_id,
        "created_at": state.created_at.isoformat(),
        "exported_at": utcnow().isoformat(),
        "target": {
            "apex": state.scope.apex,
            "allowed_domains": state.scope.allowed_domains,
            "deny_suffixes": state.scope.deny_suffixes,
        },
        "authorization": {
            "program": state.authorization.program,
            "scope_text": state.authorization.scope_text,
            "issued_on": state.authorization.issued_on.isoformat(),
            "expires_on": (state.authorization.expires_on.isoformat()
                           if state.authorization.expires_on else ""),
            "expiry_note": (
                "authorization expiry date in saved state is in the "
                f"past ({state.authorization.expires_on.isoformat()}): "
                "informational only, run proceeded"
                if state.authorization.expires_on and not
                state.authorization.covers(utcnow().date()) else ""),
        },
        "nmap": {
            "profile": state.profile.nmap_profile,
            "extra_args": list(state.profile.nmap_extra_args),
        },
        "summary": {
            "hosts": len(hosts),
            "by_state": state.host_counts(),
            "endpoints": len(state.endpoints),
            "findings": len(state.findings),
            "secrets": len(state.secrets),
            "pages": len(state.pages),
            "js_assets": len(state.js_assets),
            "api_hosts": len(state.api_surfaces),
            "js_candidates": len(state.js_candidates),
            "version_candidates": len(state.version_candidates),
            "versions": sum(len(h.versions) for h in hosts),
            "cve_candidates": sum(len(h.cves) for h in hosts),
            "secrets_masked": mask_secrets,
            "warning": ("" if mask_secrets else
                        "contains full secret values - do not share or upload"),
            "inventory": inventory_summary(state),
            "takeover_suspects": len(state.takeover_suspects),
            "security_checks": len(state.security_checks),
            "checks_confirmed": sum(
                1 for c in state.security_checks if c.status == "confirmed"),
            "checks_verify": sum(
                1 for c in state.security_checks if c.status == "verify"),
            "positive_controls": sum(
                1 for c in state.security_checks
                if c.status == "positive_control"),
            "ai_observations": len(
                getattr(state, "ai_observations", []) or []),
            "attack_scenarios": len(
                getattr(state, "attack_scenarios", []) or []),
            "js_review_candidates": len(
                getattr(state, "js_review_candidates", []) or []),
        },
        "hosts": [
            {
                "host": h.host,
                "state": h.state.value,
                "reason": h.state_reason,
                "sources": h.sources,
                "ips": h.ips,
                "cnames": h.cnames,
                "cdn": h.cdn,
                "infra_group": h.infra_group,
                "http": h.http.model_dump(mode="json") if h.http else None,
                "ports": [p.model_dump(mode="json") for p in h.ports],
                "block": h.block.model_dump(mode="json") if h.block else None,
                "challenge": h.challenge.model_dump(mode="json") if h.challenge else None,
                "kind": h.kind,
                "versions": [
                    {"name": x.name, "version": x.version, "source": x.source.value,
                     "confidence": x.confidence.value, "ref": x.evidence_ref}
                    for x in h.versions
                ],
                "cves": [
                    {"id": m.cve_id, "component": m.component, "version": m.version,
                     "version_source": m.version_source.value, "severity": m.severity,
                     "range": m.matched_range, "confidence": m.confidence.value,
                     "package_match": m.package_match, "ecosystem": m.ecosystem,
                     "ecosystem_match": m.ecosystem_match,
                     "version_in_range": m.version_in_range,
                     "url": m.advisory_url}
                    for m in h.cves
                ],
                "risk": h.risk.model_dump(mode="json") if h.risk else None,
                "probe_path": h.probe_path.value,
                "deep_crawl": h.deep_crawl,
                "first_seen_run": h.first_seen_run,
                "last_seen_run": h.last_seen_run,
            }
            for h in hosts
        ],
        "endpoints": [
            {
                "key": e.key,
                "host": e.host,
                "method": e.method,
                "discovery": e.discovery.value,
                "confidence": e.confidence.value,
                "indicator_classes": sorted(c.value for c in e.independent_classes()),
                "params": e.params,
                "auth": e.auth,
                "auth_context": e.auth_context,
                "auth_evidence": e.auth_evidence,
                "probe_status": e.probe_status,
                "source_class": e.source_class,
                "dynamic_candidate": e.dynamic_candidate,
                "response_shape": e.response_shape,
                "origin": e.origin,
                "surface_labels": list(e.surface_labels),
                "ai_surface_labels": list(e.ai_surface_labels),
                "ai_auth_expectation": e.ai_auth_expectation,
                "ai_review_status": e.ai_review_status,
                "notes": e.notes,
                "raw_urls": e.raw_urls,
            }
            for e in sorted(state.endpoints.values(), key=lambda e: (e.host, e.key))
        ],
        "findings": [
            {
                "id": f.id,
                "host": f.host,
                "endpoint": f.endpoint_key,
                "category": f.category,
                "confidence": f.confidence.value,
                "severity": getattr(f, "severity", "info"),
                "status": getattr(f, "status", ""),
                "impact": getattr(f, "impact", ""),
                "recommendation": getattr(f, "recommendation", ""),
                "promotable": f.promotable,
                "evidence": f.evidence,
                "note": f.note,
                "explanation": f.explanation,
                "explanation_source": f.explanation_source,
            }
            for f in state.findings
        ],
        "api": [
            {
                "host": a.host,
                "base_url": a.base_url,
                "origin": a.origin,
                "spec_url": a.spec_url,
                "auth_schemes": a.auth_schemes,
                "active_tested": bool(a.active_tested and a.probed_endpoints > 0),
                "probed_endpoints": a.probed_endpoints,
                "total_endpoints": a.total_endpoints or len(a.endpoint_keys),
                "evidence": a.evidence.value,
                "endpoints": a.endpoint_keys,
            }
            for a in sorted(state.api_surfaces.values(), key=lambda a: a.host)
        ],
        "pages": [
            {
                "url": p.url,
                "host": p.host,
                "status": p.status_code,
                "content_type": p.content_type,
                "is_js": p.is_js,
                "phase": p.phase.value,
                "source": p.source,
            }
            for p in sorted(state.pages.values(), key=lambda p: p.url)
        ],
        "js_assets": [
            {"url": j.url, "host": j.host, "bytes": j.bytes, "sha256": j.sha256,
             "fetched": j.fetched, "error": j.error}
            for j in sorted(state.js_assets.values(), key=lambda j: j.url)
        ],
        "secrets": [_secret_row(s, mask=mask_secrets) for s in state.secrets],
        "takeover_suspects": [
            {"host": s.host, "cname_target": s.cname_target, "service": s.service,
             "method": s.method, "fingerprint": s.fingerprint,
             "confidence": s.confidence.value, "evidence": s.evidence}
            for s in sorted(state.takeover_suspects, key=lambda s: s.host)
        ],
        "inventory": {
            "files": [
                {"url": f.url, "host": f.host, "kind": f.kind,
                 "content_type": f.content_type, "status": f.status_code, "source": f.source}
                for f in sorted(state.files.values(), key=lambda f: f.url)
            ],
            "parameters_site": [
                {"name": p.name, "host": p.host, "source": p.source,
                 "endpoint": p.endpoint_key, "url": p.url, "method": p.method,
                 "risk_labels": list(p.risk_labels),
                 "risk_level": p.risk_level or "info",
                 "risk_source": p.risk_source,
                 "risk_reason": p.risk_reason,
                 "ai_reviewed": bool(p.ai_reviewed)}
                for p in sorted(params["site"], key=lambda p: (p.host, p.name))
            ],
            "parameters_api": [
                {"name": p.name, "host": p.host, "source": p.source,
                 "endpoint": p.endpoint_key, "url": p.url, "method": p.method,
                 "risk_labels": list(p.risk_labels),
                 "risk_level": p.risk_level or "info",
                 "risk_source": p.risk_source,
                 "risk_reason": p.risk_reason,
                 "ai_reviewed": bool(p.ai_reviewed)}
                for p in sorted(params["api"], key=lambda p: (p.host, p.name))
            ],
            "js_weaknesses": [
                {"host": w.host, "file": w.file, "line": w.line, "kind": w.kind,
                 "severity": w.severity, "evidence": w.evidence, "detail": w.detail}
                for w in sorted(state.js_weaknesses, key=lambda w: (w.host, w.file, w.line))
            ],
        },
        "ai_analysis": {
            "js_review_candidates": [
                c.model_dump(mode="json")
                for c in getattr(state, "js_review_candidates", []) or []
            ],
            "observations": [
                o.model_dump(mode="json")
                for o in getattr(state, "ai_observations", []) or []
            ],
            "scenarios": [
                sc.model_dump(mode="json")
                for sc in getattr(state, "attack_scenarios", []) or []
            ],
        },
        "security_checks": [
            c.model_dump(mode="json")
            for c in sorted(state.security_checks,
                            key=lambda c: (c.host, c.kind, c.target))
        ],
        "header_checks": [
            c.model_dump(mode="json") for c in state.header_checks
        ],
        "advisories": state.advisory_source,
        "tool_paths": state.tool_paths,
        "stages": [
            {
                "stage": s.stage.value,
                "status": s.status.value,
                "count": s.count,
                "error": s.error,
            }
            for s in state.stage_runs
        ],
    }


def export_run_json(
    state: RunState,
    path: str | Path,
    *,
    mask_secrets: bool = False,
) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = build_export(state, mask_secrets=mask_secrets)
    target.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False), encoding="utf-8")
    try:  # sensitive either way: 0600
        target.chmod(0o600)
    except OSError:
        pass
    return target
