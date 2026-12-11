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

The body is in Arabic with English technical terms, matching the operator's own
documents. `report.json` carries the same content as data for anything that wants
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
NO_EXPLANATION = "لا يوجد شرح: الموديل مش متظبط في التشغيلة دي أو الـbudget خلص قبل ما يوصل للسؤال ده."

BAND_ORDER = [RiskBand.CRITICAL, RiskBand.HIGH, RiskBand.MEDIUM, RiskBand.LOW, RiskBand.INFO]
BAND_LABEL = {
    RiskBand.CRITICAL: "حرج",
    RiskBand.HIGH: "عالي",
    RiskBand.MEDIUM: "متوسط",
    RiskBand.LOW: "منخفض",
    RiskBand.INFO: "معلوماتي",
}


def _counts_by(values) -> dict[str, int]:
    out: dict[str, int] = {}
    for value in values:
        out[value] = out.get(value, 0) + 1
    return dict(sorted(out.items()))


def build_payload(state: RunState, *, mask_secrets: bool = True) -> dict:
    """Everything the report says, as data. Built from state only.

    Secret values are masked by default (first 4 + last 4 characters): the
    report is the file most likely to be shared. Pass
    `mask_secrets=False` only for the operator's own copy.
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
        },
        "totals": {
            "hosts": len(hosts),
            "answering": len(answering),
            "silent": len(silent),
            "endpoints": len(state.endpoints),
            "findings": len(findings),
            "findings_confirmed": sum(1 for f in findings if f.confidence is Confidence.CONFIRMED),
            "findings_inferred": sum(1 for f in findings if f.confidence is Confidence.INFERRED),
            "findings_unknown": sum(1 for f in findings if f.confidence is Confidence.UNKNOWN),
            "secrets": len(state.secrets),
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
            "js_weaknesses": len(state.js_weaknesses),
        },
        "risk_by_band": by_band,
        "hosts": [
            {
                "host": h.host,
                "state": h.state.value,
                "reason": h.state_reason,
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
        "adaptive_rate_events": list(
            getattr(state, "adaptive_rate_events", []) or []),
        "findings": [
            {
                "id": f.id,
                "host": f.host,
                "endpoint": f.endpoint_key,
                "category": f.category,
                "confidence": f.confidence.value,
                "classes": sorted({c.value for c in f.indicator_classes}),
                "evidence": f.evidence,
                "note": f.note,
                "explanation": f.explanation,
                "explanation_source": f.explanation_source,
            }
            for f in findings
        ],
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
                "active_tested": a.active_tested,
                "evidence": a.evidence.value,
                "endpoints": a.endpoint_keys,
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
                 "endpoint": p.endpoint_key, "url": p.url}
                for p in sorted((p for p in state.parameters if p.origin == "site"),
                                key=lambda p: (p.host, p.name))
            ],
            "parameters_api": [
                {"name": p.name, "host": p.host, "source": p.source,
                 "endpoint": p.endpoint_key, "url": p.url}
                for p in sorted((p for p in state.parameters if p.origin == "api"),
                                key=lambda p: (p.host, p.name))
            ],
            "js_weaknesses": [
                {"host": w.host, "file": w.file, "line": w.line, "kind": w.kind,
                 "severity": w.severity, "evidence": w.evidence, "detail": w.detail}
                for w in sorted(state.js_weaknesses, key=lambda w: (w.host, w.file, w.line))
            ],
            "js_backend": [
                {"url": j.url, "host": j.host, "api_bases": j.api_bases,
                 "backend_hosts": j.backend_hosts, "websocket_urls": j.websocket_urls}
                for j in sorted(state.js_assets.values(), key=lambda j: j.url)
                if j.api_bases or j.backend_hosts or j.websocket_urls
            ],
        },
        "coverage": {
            "stages": stages,
            "skipped_stages": skipped_stages,
            "advisory_source": state.advisory_source,
            "ai_model": state.ai_model,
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
            "ai_single_shot": state.ai_single_shot,
            "ai_single_shot_calls": state.ai_single_shot_calls,
            "ai_single_shot_chunks": state.ai_single_shot_chunks,
            "ai_single_shot_split": state.ai_single_shot_split,
            "ai_single_shot_items": state.ai_single_shot_items,
            "caps": state.budgets.model_dump(mode="json"),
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
    "filtered": "`filtered` — مفيش رد للجهاز اللي بيقيس",
    "refused": "`refused` — اتصال مرفوض (السيرفر رد، البورت مقفول)",
    "tls_only": "`tls_only` — TLS اشتغل و HTTP لأ",
    "nxdomain": "`nxdomain` — مفيش سجل DNS خالص",
}

VANTAGE_NOTE = (
    "> القياس كله اتعمل من جهاز واحد (الجهاز اللي شغّل الأداة). "
    "`filtered` معناها \"مفيش رد للجهاز ده\" — مش معناها إن الاسم مش موجود ولا إن السيرفر واقع. "
    "لو الهدف ورا WAF أو بيفلتر عناوين، القراءة بتتغير من نقطة تانية."
)


def _table(headers: list[str], rows: list[list[str]]) -> list[str]:
    if not rows:
        return ["_لا شيء في هذا القسم._", ""]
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
            "**مفيش ولا مطابقة استشارية في التشغيلة دي.**",
            "",
            "> ده مش معناه إن الهدف نضيف. معناه إن مكوّن بإصدار معروف ما اتلقاش على الهوستس اللي "
            "اتفحصت، أو إن الإصدارات اللي اتلقت مش موجودة في بيانات الاستشارات اللي مع الأداة. "
            "اللي اتفحص فعلاً مكتوب في قسم التغطية، وبيقول إيه اللي اشتغل وإيه اللي لأ.",
            "",
        ]

    total = sum(len(g["matches"]) for g in groups.values())
    host_count = len({h for g in groups.values() for h in g["hosts"]})
    out = [
        f"> **{total}** مطابقة استشارية، على **{len(groups)}** مكوّن/إصدار، في **{host_count}** هوست. "
        "المطابقة معناها إن الإصدار داخل المدى المتأثر في قاعدة الاستشارات، مش إن الثغرة قابلة للوصول.",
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
            "، ".join(sorted(group["sources"])) or "—",
        ])
    out.extend(_table(["المكوّن والإصدار", "عدد المطابقات", "أعلى خطورة", "عدد الهوستس", "مصدر الإصدار"], rows))
    out.append("")
    for (component, version), group in ordered:
        out.append(f"### {component} {version}".strip())
        out.append("")
        out.append(f"- المطابقات: **{len(group['matches'])}** · الهوستس: "
                   + "، ".join(f"`{h}`" for h in sorted(group["hosts"])))
        for match in sorted(group["matches"], key=lambda m: -SEVERITY_RANK_AR.get(str(m.get("severity")), 0)):
            link = str(match.get("advisory_url") or "")
            origin = "موديل + متحقق" if match.get("origin") == "model_verified" else "القاعدة"
            line = (f"  - `{match['cve_id']}` · {match.get('severity') or 'unknown'} · "
                    f"مدى `{match.get('matched_range') or '—'}` · {origin}")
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

    add(f"# تقرير Zer0xSecHunter — {payload['target']['apex']}")
    add("")
    auth = payload["authorization"]
    auth_line = (
        f"تفويض: {auth['program']} "
        f"({auth['issued_on']} → {auth['expires_on'] or 'بدون تاريخ انتهاء'})"
        if auth["program"]
        else f"النطاق: {auth['scope_text']}"
    )
    add(
        f"> تشغيلة `{payload['run_id']}` · {payload['generated_at'][:19]} UTC · "
        f"{auth_line}"
    )
    add(">")
    add("> كل حاجة في التقرير ده مبنية من ملف الحالة. مفيش سطر مكتوب من الذاكرة، ومفيش قيمة اتقالت من غير مصدرها.")
    coverage = payload["coverage"]
    model_name = coverage["ai_model"] or "غير متظبط"
    by_rule = len(coverage.get("skipped_items") or [])
    add(
        f"> الموديل: `{model_name}` · استُخدم في التشغيلة: "
        f"{'نعم' if coverage['ai_used'] else 'لا'} · "
        f"قرارات رجعت للقواعد: {by_rule}"
    )
    if coverage.get("ai_recovered"):
        add(">")
        add(
            f"> **{coverage['ai_recovered']}** قرار من دول اتسأل تاني بعد التشغيلة واتحل "
            "(`zer0x reask`)، والتقرير ده محدَّث بعد السؤال التاني."
        )
    if coverage.get("ai_errors"):
        add(">")
        add(
            f"> **{coverage['ai_errors']}** نداء للموديل فشل "
            f"({'; '.join(coverage.get('ai_error_reasons', [])[:3])}). "
            "البنود اللي كان المفروض يسألها اتحلت بالقواعد واتسجلت بالاسم، "
            "و`zer0x reask` بيسألها تاني لوحدها."
        )
    limit_pending = coverage.get("ai_limit_pending") or []
    if limit_pending:
        by_kind: dict[str, int] = {}
        for row in limit_pending:
            by_kind[row["kind"]] = by_kind.get(row["kind"], 0) + 1
        add(">")
        add(
            f"> **الحد بتاع الموديل خلص في نص التشغيلة**: **{len(limit_pending)}** قرار لسه معلّق "
            f"({', '.join(f'`{k}`: {v}' for k, v in sorted(by_kind.items()))}) — "
            "التشغيلة كمّلت بالقواعد الحتمية بس، والبنود دي deterministic-only لحد ما تتسأل. "
            "لما الحصة ترجع، من مجلد التشغيلة: `zer0x reask run.db`"
        )
    add("")

    # 1. summary
    totals = payload["totals"]
    fetched, age = advisory_freshness(payload["coverage"].get("advisory_source", ""),
                                      payload.get("generated_at", ""))
    add("## ١. الملخص")
    add("")
    add(
        f"- الهوستات: **{totals['hosts']}** اسم، منهم **{totals['answering']}** ردّوا على HTTP "
        f"و**{totals['silent']}** ما ردّوش من نقطة القياس دي. "
        f"({totals['answering']} of {totals['hosts']} hosts checked and answering; "
        "the rest are listed with reasons under rejects, not deleted.)"
    )
    delta = payload.get("delta") or {}
    if delta.get("candidates"):
        add(
            f"- Delta loop: **{delta.get('checked', 0)} of "
            f"{delta.get('candidates', 0)}** candidate(s) discovered mid-run "
            f"checked in one bounded pass, **{delta.get('alive', 0)}** alive; "
            "delta hosts were resolved/probed only, not crawled this run."
        )
    add(f"- الـendpoints: **{totals['endpoints']}** · سطح API على **{totals['api_hosts']}** هوست.")
    add(
        f"- الجرد: **{totals.get('files', 0)}** ملف · **{totals.get('parameters', 0)}** بارامتر "
        f"({totals.get('parameters_site', 0)} موقع · {totals.get('parameters_api', 0)} API) · "
        f"**{totals.get('js_weaknesses', 0)}** نمط ضعف في JS."
    )
    add(
        f"- النتائج: **{totals['findings']}** "
        f"(مؤكدة {totals['findings_confirmed']} · مستنتجة {totals['findings_inferred']})."
    )
    add(
        f"- الأسرار: **{totals['secrets']}** · مطابقات استشارية مرشحة: **{totals['cve_candidates']}**"
        + (
            f" (بيانات الاستشارات بتاريخ **{fetched}**"
            + (f"، عمرها {age} يوم — **راجعها قبل ما تعتمد على المطابقات**" if age and age > ADVISORY_STALE_DAYS else "")
            + ")"
            if fetched
            else ""
        )
        + (f" · بنود محتاجة تأكيد: **{totals['advisory_leads']}**" if totals.get("advisory_leads") else "")
        + "."
    )
    add("")
    add(VANTAGE_NOTE)
    add("")
    add("**توزيع الخطورة**")
    add("")
    add("| المستوى | عدد الهوستات |")
    add("| --- | --- |")
    for band in BAND_ORDER:
        add(f"| {BAND_LABEL[band]} (`{band.value}`) | {payload['risk_by_band'][band.value]} |")
    add("")

    # 2. coverage
    add("## ٢. اللي اشتغل واللي ما اشتغلش")
    add("")
    add("| المرحلة | الحالة | الاكتمال | العدد | المسار | ملاحظة |")
    add("| --- | --- | --- | --- | --- | --- |")
    for stage in payload["coverage"]["stages"]:
        path = stage["path"]
        path_label = {"external": "الأداة الأصلية", "builtin": "المسار المدمج", "none": "—"}.get(path, path)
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
        add("- مراحل اتخطّت بقرار المشغّل عند نقطة التفتيش (skipped by operator): "
            + "، ".join(f"`{name}`" for name in skipped_stages)
            + " — نتايجها مش موجودة في التقرير ده، ومفيش نتايج متخيّلة مكانها.")
    add(f"- مصدر بيانات الاستشارات: {payload['coverage']['advisory_source'] or '—'}")
    model = payload["coverage"]["ai_model"] or "غير متظبط"
    add(
        f"- الموديل: `{model}` · استُخدم في التشغيلة: {'نعم' if payload['coverage']['ai_used'] else 'لا'}"
        + (
            f" · **قرارات ما اتاخدتش**: {payload['coverage']['ai_errors']} "
            f"({'; '.join(payload['coverage']['ai_error_reasons'][:3])})"
            if payload["coverage"].get("ai_errors")
            else ""
        )
        + (
            f" · نداءات: {payload['coverage']['ai_calls']}"
            f" · توكنز داخلة: {payload['coverage']['ai_tokens']} "
            f"(مقاسين بـ `{payload['coverage']['ai_token_counter']}`)"
            if payload["coverage"]["ai_calls"]
            else ""
        )
    )
    limit_pending = payload["coverage"].get("ai_limit_pending") or []
    if limit_pending:
        add(
            f"- قرارات معلّقة على الموديل (الحد خلص أو مفيش موديل): **{len(limit_pending)}** — "
            "التشغيلة كمّلت بالقواعد الحتمية بس؛ لما الحصة ترجع، من مجلد التشغيلة: `zer0x reask run.db`"
        )
    if payload["coverage"].get("ai_single_shot"):
        add(
            "- وضع المحادثة الواحدة: كل قرارات الموديل اتسألت مرة واحدة "
            "بعد مرحلة الـ correlate، في "
            f"{payload['coverage']['ai_single_shot_chunks']} chunk(s) / "
            f"{payload['coverage']['ai_single_shot_calls']} نداء(ات) "
            f"لـ {payload['coverage']['ai_single_shot_items']} عنصر"
            + (
                " — البرومبت المدمج كان أكبر من حد النداء الواحد، "
                "فاتقسّم، ومفيش قرار اتحذف عشان كده"
                if payload["coverage"].get("ai_single_shot_split")
                else " — كلها fit في نداء واحد"
            )
        )
    skipped = payload["coverage"].get("ai_deterministic_skipped") or {}
    cache_hits = payload["coverage"].get("ai_cache_hits") or 0
    cache_misses = payload["coverage"].get("ai_cache_misses") or 0
    if skipped or cache_hits or cache_misses:
        add(
            "- القواعد الحتمية قبل الموديل: "
            + (
                ", ".join(f"`{k}`: {v}" for k, v in sorted(skipped.items()))
                if skipped else "مفيش عناصر اتحسمت بالقواعد"
            )
            + f" · الكاش: {cache_hits} hit(s) / {cache_misses} miss(es)"
            + (
                f" · موديل الشرح: `{payload['coverage'].get('ai_synthesis_model')}`"
                if payload["coverage"].get("ai_synthesis_model")
                else ""
            )
        )
    add(
        "- السقوف: "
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
        add("| الاسم | الحالة | السبب |")
        add("| --- | --- | --- |")
        for row in rejects[:60]:
            add(f"| `{row['host']}` | {row['state']} | {row['reason'] or '—'} |")
        if len(rejects) > 60:
            add(f"| … | | و{len(rejects) - 60} اسم كمان في `report.json` |")
        add("")
    if payload["silent"]:
        add("**أسماء ما ردّتش** (مسجّلة، ومش داخلة جسم التقرير، ومش متسمّية \"ميتة\"):")
        add("")
        add("| الاسم | الحالة | السبب |")
        add("| --- | --- | --- |")
        for row in payload["silent"][:40]:
            add(f"| `{row['host']}` | {STATE_GLOSS.get(row['state'], row['state'])} | {row['reason']} |")
        if len(payload["silent"]) > 40:
            add(f"| … | | و{len(payload['silent']) - 40} اسم كمان في `report.json` |")
        add("")

    # 3. hosts
    add("## ٣. الهوستات")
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
            f"مفيش هوست ردّ على HTTP، فمفيش جدول هوستس. الأسماء اللي اتفحصت (**{totals['hosts']}**) "
            "وحالتها وسببها مذكورة في القسم اللي فوق."
        )
        add("")
    if rows:
        lines.extend(_table(["الهوست", "الحالة", "النوع", "البصمة", "الخطورة", "بورتات", "إصدارات", "CVE?"], rows))

    # 4. findings
    add("## ٤. النتائج")
    add("")
    if not payload["findings"]:
        add("**مفيش نتائج في التشغيلة دي.** وده مش نفس حاجة إن مفيش حاجة اتفحصت:")
        add("")
        add(
            f"- الهوستس اللي ردّت: **{totals['answering']}** · الصفحات اللي اتقريت: **{totals['pages']}** · "
            f"حزم الـJS: **{totals['js_assets']}**"
        )
        add(
            f"- الـendpoints اللي اتلقت: **{totals['endpoints']}** · المكوّنات بإصدار معروف: **{totals['versions']}**"
        )
        add(
            "- النتيجة بتتكتب لما يكون فيه دليل على حاجة: endpoint من غير مصادقة، مكوّن بإصدار داخل مدى "
            "استشاري، سر متأكد من صيغته، أو مسار إداري بيرد. لو الأرقام فوق صفر، يبقى مفيش دليل، مش إن مفيش فحص."
        )
        add("")
    candidates = [f for f in payload["findings"] if f["category"] in CANDIDATE_CATEGORIES]
    detailed = [f for f in payload["findings"] if f["category"] not in CANDIDATE_CATEGORIES]
    if candidates:
        add("### بنود مرشحة (قيم داخل نطاق، مش ثغرة متأكدة)")
        add("")
        lines.extend(
            _table(
                ["المعرّف", "النوع", "الحالة", "الدليل"],
                [
                    [f"`{f['id']}`", f["category"], f["confidence"], f["evidence"][0] if f["evidence"] else "—"]
                    for f in candidates
                ],
            )
        )
    for finding in detailed:
        add(f"### `{finding['id']}` — {finding['category']} على `{finding['host']}`")
        add("")
        add(f"- الحالة: **{finding['confidence']}** · المؤشرات: {', '.join(finding['classes']) or '—'}")
        if finding["endpoint"]:
            add(f"- الـendpoint: `{finding['endpoint']}`")
        add("- المصدر:")
        for item in finding["evidence"]:
            add(f"  - `{item}`")
        if finding["note"]:
            add(f"- ملاحظة: {finding['note']}")
        add("")

    # 5. secrets
    add("## ٥. الأسرار")
    add("")
    add(
        "> **تحذير:** الأسرار اللي اتلاقت في هدف مفوَّض ممكن تبقى مفاتيح حقيقية. "
        "القيم هنا **مخفية** افتراضيًا (أول 4 وآخر 4 حروف بس)، والقيم الكاملة "
        "موجودة في `run.db` بس — و`run.db` و`config.yaml` ميتشاركوش ومبيترفعوش "
        "على GitHub أبدًا. لإظهار القيم الكاملة في نسختك الخاصة بس، استخدم "
        "`zer0x report --include-secret-values`."
    )
    add("")
    if not payload["secrets"]:
        add(
            f"**مفيش أسرار اتأكدت.** حزم الـJS اللي اتقريت: **{totals['js_assets']}** · "
            f"الصفحات اللي اتقريت: **{totals['pages']}**. "
            "الأسرار بتتكتب من حزم الـJS ومن ردود الـAPI، وكل سر بيطلع معاه الملف والسطر والقاعدة."
        )
        add("")
    if payload["secrets"]:
        lines.extend(
        _table(
            ["الهوست", "الملف", "السطر", "النوع", "القاعدة", "الحالة", "القيمة"],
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
                for s in payload["secrets"]
            ],
        )
        )

    # 6. cve candidates
    add("## ٦. مطابقات استشارية (مرشحة، مش ثغرات مؤكدة)")
    add("")
    add(
        "> كل سطر هنا معناه: الإصدار ده داخل المدى المتأثر في قاعدة الاستشارات. "
        "معناه إن كود الثغرة قابل للوصول على الهوست ده؟ **لأ.** مفيش أي اختبار اتعمل."
    )
    add(f">> مصدر المطابقة: {payload['coverage']['advisory_source'] or '—'} · رابط كل استشارة في `report.json`.")
    add("")
    lines.extend(_advisory_section(payload))

    leads = [
        (host["host"], lead)
        for host in payload["hosts"]
        for lead in host.get("advisory_leads", [])
    ]
    add("### بنود محتاجة تأكيد — اقترحها الموديل")
    add("")
    add(
        "> الأرقام هنا **جاية من الموديل**، ومش موجودة في بيانات الاستشارات اللي مع الأداة. "
        "يعني ممكن تكون صح وممكن تكون قديمة أو غلط. مكانهاش في الجدول اللي فوق، ومش نتيجة، "
        "وده بالظبط سبب وجود القسم ده: تشوفها وتتحقق منها بنفسك قبل أي استخدام."
    )
    add("")
    lines.extend(
        _table(
            ["الهوست", "المكوّن", "الاقتراح", "الحالة", "السبب"],
            [
                [
                    f"`{host}`",
                    f"{lead['component']} {lead['version']}",
                    f"`{lead['proposed_id']}`",
                    "غير متحقق" if lead["status"] == "unverified" else "مرفوض",
                    lead["reason"],
                ]
                for host, lead in leads
            ],
        )
    )

    # 7. api
    add("## ٧. سطح الـAPI")
    add("")
    for surface in payload["api"]:
        add(f"### `{surface['host']}`")
        add("")
        add(
            f"- الأصل: {surface['origin']} · التوثيق: "
            f"{('`' + surface['spec_url'] + '`') if surface['spec_url'] else 'مفيش ملف توثيق'} · "
            f"مخططات المصادقة: {', '.join(surface['auth_schemes']) or 'مش معروفة'}"
        )
        add(f"- فحص فعلي: {'أيوه، قراءة فقط' if surface['active_tested'] else 'لأ'} · دليل: {surface['evidence']}")
        for key in surface["endpoints"][:40]:
            add(f"  - `{key}`")
        if len(surface["endpoints"]) > 40:
            add(f"  - … و{len(surface['endpoints']) - 40} كمان في `report.json`")
        add("")

    # Inventory: files / parameters / JS weaknesses, from state only.
    inventory = payload.get("inventory") or {}
    add("### الجرد: ملفات وبارامترات وضعف JS")
    add("")
    add(
        f"- الملفات: **{len(inventory.get('files', []))}** · البارامترات: "
        f"**{len(inventory.get('parameters_site', []))}** موقع و"
        f"**{len(inventory.get('parameters_api', []))}** API (محلَّلة كل مجموعة لوحدها) · "
        f"أنماط ضعف JS: **{len(inventory.get('js_weaknesses', []))}**."
    )
    add(
        "- البارامترات المُخفَّضة أو اللي الموديل قال إنها placeholder **مبتتحذفش**: "
        "بتتفضل في الجرد وفي الأسرار بثقة `unknown`، وبتظهر كنتيجة "
        "`secret_possible_placeholder` للمراجعة البشرية."
    )
    if inventory.get("js_weaknesses"):
        lines.extend(
            _table(
                ["الهوست", "الملف", "السطر", "النوع", "الخطورة", "الدليل"],
                [
                    [f"`{w['host']}`", f"`{w['file']}`", str(w["line"] or "—"),
                     w["kind"], w["severity"], w["evidence"][:80]]
                    for w in inventory["js_weaknesses"][:20]
                ],
            )
        )
    add("")

    # 8. the model's prose, fenced off
    add("## ٨. شرح بلغة مفهومة — مكتوب بواسطة موديل، مش دليل")
    add("")
    add(
        "> القسم ده هو الوحيد في التقرير اللي مش مبني من الحالة مباشرة: الموديل كتبه من "
        "النتائج اللي فوق. هو **مش دليل**، ومينفعش يزوّد ثقة ولا يحوّل استنتاج لتأكيد. "
        "لو حصل تعارض بينه وبين بند في الأقسام اللي فاتت، البند هو الصح."
    )
    add(f"> الموديل: `{payload['coverage']['ai_model'] or 'غير متظبط'}`")
    add("")
    explained = [f for f in payload["findings"] if f["explanation"]]
    if not explained:
        add(NO_EXPLANATION)
        add("")
    for finding in explained:
        add(f"- **`{finding['id']}`** ({finding['category']} · `{finding['host']}`): {finding['explanation']}")
    add("")

    # 9. appendix
    add("## ٩. ملحق")
    add("")
    add(f"- ملف الـJSON الكامل: `run-{state.run_id}.json`")
    add(f"- عدد أحداث التشغيلة المسجلة: {payload['totals']['hosts']} هوست · {totals['pages']} صفحة · {totals['js_assets']} حزمة JS مقروءة.")
    if payload["target"]["fixture_mode"]:
        add("- **تشغيلة اختبار محلي**: الهدف loopback، والغرض إثبات إن البايبلاين بيطلّع تقرير كامل، مش فحص هدف حقيقي.")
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
            outcome = run_decisions(ctx, [DecisionKind.EXPLAIN])
            if outcome.calls or outcome.skipped:
                notes.append(outcome.summary())

        # Measured cost, recorded before the payload is built: the report prints
        # what the run actually spent, not what it was expected to spend.
        from .runner import _record_ai_usage

        _record_ai_usage(state, ctx, ctx.ai)

        payload = build_payload(state, mask_secrets=True)
        markdown = render_markdown(state, payload)
        ctx.workdir.mkdir(parents=True, exist_ok=True)
        md_path = ctx.workdir / f"report-{state.run_id}.md"
        json_path = ctx.workdir / f"report-{state.run_id}.json"
        md_path.write_text(markdown, encoding="utf-8")
        json_path.write_text(
            __import__("json").dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        ctx.store.append_event("report_written", reason=f"{md_path.name} ({len(markdown)} chars)")
        notes.append(f"report at {md_path}")
        notes.append(f"payload at {json_path}")
        return Artifact.of(
            ArtifactKind.REPORT,
            PipelineStage.REPORT,
            [md_path.name, json_path.name],
            notes,
        )


def write_report(state: RunState, workdir: str | Path, *, mask_secrets: bool = True) -> tuple[Path, Path]:
    """Build both files without a stage context. Used by `zer0x report`.

    Secret values are masked by default; pass `mask_secrets=False` only for
    the operator's own copy (`zer0x report --include-secret-values`).
    """
    directory = Path(workdir)
    directory.mkdir(parents=True, exist_ok=True)
    payload = build_payload(state, mask_secrets=mask_secrets)
    md_path = directory / f"report-{state.run_id}.md"
    json_path = directory / f"report-{state.run_id}.json"
    md_path.write_text(render_markdown(state, payload), encoding="utf-8")
    import json

    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return md_path, json_path
