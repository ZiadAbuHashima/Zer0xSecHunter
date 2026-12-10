"""The real Gemini path: every decision kind, and Google's own token counts.

Two phases so each fits a single command:

  pipeline  - the multi-host fixture through the real client; every decision
              kind that the pipeline itself can trigger.
  extra     - the kinds the fixture does not reach (tool remedy), driven directly.
              (correlate, version inference and advisory lead were retired as
              model decisions by the senior review: grouping is deterministic,
              versions are extracted, CVEs come from the table / searchsploit.)
  worstcase - 44 real calls at the maximum packet size the quotas allow, to
              price the worst case with Google's numbers rather than a proxy.

The key is read from the vault file by the config loader and never printed.
"""

from __future__ import annotations

import json
import sys
import time
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from zer0x.actions import DecisionKind
from zer0x.ai import QUOTAS, AiQuestion, AiRequest, build_packet, plan
from zer0x.apikey import load_api_config
from zer0x.decide import run_decisions
from zer0x.executor import Executor
from zer0x.interfaces import Budget, ToolResult
from zer0x.runner import GeminiClient, build_context
from zer0x.state import (
    AssetState, Authorization, Budgets, ComponentVersion, Confidence, Host,
    RunState, ScanProfile, StateStore, TargetScope, VersionSource,
)

VAULT = Path("/home/sandbox/.vault/gemini-api-key-88774d/password")
CONFIG = Path("/tmp/gemini-config.yaml")


def ensure_config() -> Path:
    if not CONFIG.exists():
        key = VAULT.read_text(encoding="utf-8").strip()
        CONFIG.write_text(f"api_key: {key}\nmodel: gemini-3.5-flash\n", encoding="utf-8")
        CONFIG.chmod(0o600)
    return CONFIG


def client() -> GeminiClient:
    return GeminiClient(load_api_config(ensure_config()), timeout_s=90.0)


def summarise(usage: list[dict]) -> dict:
    by_kind: dict[str, dict] = {}
    for row in usage:
        bucket = by_kind.setdefault(row["kind"], {"calls": 0, "proxy": 0, "provider": 0, "provider_seen": 0})
        bucket["calls"] += 1
        bucket["proxy"] += int(row.get("prompt_tokens") or 0)
        if row.get("prompt_tokens_provider") is not None:
            bucket["provider"] += int(row["prompt_tokens_provider"])
            bucket["provider_seen"] += 1
    proxy = sum(int(r.get("prompt_tokens") or 0) for r in usage)
    provider = sum(int(r.get("prompt_tokens_provider") or 0) for r in usage)
    return {
        "calls": len(usage),
        "proxy_tokens": proxy,
        "provider_tokens": provider,
        "provider_calls": sum(1 for r in usage if r.get("prompt_tokens_provider") is not None),
        "ratio": round(provider / proxy, 2) if proxy and provider else None,
        "by_kind": by_kind,
    }


def phase_pipeline(out: Path) -> dict:
    import retest  # qa/retest.py

    sites = retest.build_sites()
    try:
        ai = client()
        state = retest.make_state(sites, "127.0.0.10:9")
        state.profile = ScanProfile(http_timeout_s=6.0)
        state.budgets = Budgets(max_ai_calls=60, max_ai_tokens=400_000, shallow_pages_per_host=8)
        retest.run_target(state, out, ai)
        payload = json.loads(next(out.glob("report-*.json")).read_text(encoding="utf-8"))
        return {
            "usage": summarise(ai.usage),
            "kinds_used": sorted({r["kind"] for r in ai.usage}),
            "report": {
                "hosts": payload["totals"],
                "findings": payload["totals"]["findings"],
                "secrets": payload["totals"]["secrets"],
                "endpoints": payload["totals"]["endpoints"],
                "cves": payload["totals"]["cve_candidates"],
                "leads": payload["totals"].get("advisory_leads", 0),
                "ai_calls": payload["coverage"]["ai_calls"],
                "ai_tokens": payload["coverage"]["ai_tokens"],
                "counter": payload["coverage"]["ai_token_counter"],
            },
        }
    finally:
        for site in sites:
            site.stop()


def phase_extra(out: Path, kinds=None) -> dict:
    """Every decision kind the fixture does not naturally reach, asked for real.

    Each kind gets the packet its own candidate rule would build: a bundle string
    for `secret_triage`, a generic assignment for `result_reality`, an unexplained
    finding for `explain`, and an ambiguous host for `host_kind`/`deep_crawl`.
    (Retired kinds — correlate, version inference, advisory lead — are not
    asked here any more: they have no packet to build.)
    """
    from zer0x import cve as cve_mod
    from zer0x.state import (
        ComponentVersion, Confidence, Finding, HttpFingerprint, IndicatorClass,
        JsCandidate, Secret, SecretKind, VersionCandidate, VersionSource,
    )

    ai = client()
    state = RunState(
        authorization=Authorization(program="real-model", scope_text="loopback", issued_on=date(2026, 12, 10)),
        scope=TargetScope(apex="127.0.0.1", allowed_domains=["example.com", "127.0.0.1"], fixture_mode=True),
        budgets=Budgets(max_ai_calls=60, max_ai_tokens=400_000),
        ai_model="gemini-3.5-flash-lite",
    )
    cve_mod.active_table()  # load the held table so the packet lists real components

    for index, name in enumerate(("api.example.com", "www.example.com", "shop.example.com")):
        host = Host(host=name, state=AssetState.ALIVE, state_reason="200 on /")
        host.ips = ["203.0.113.10"]
        host.http = HttpFingerprint(
            url=f"https://{name}/", status_code=200, title="Console", server="nginx/1.18.0",
            tech=["nginx", "jQuery"], content_type="text/html",
            body_sha256="9f2c" + "a" * 60, favicon_mmh3="81e2ff",
        )
        state.hosts[name] = host

    # The two hosts above share a body hash and a favicon hash: the deterministic
    # grouping records that without a model call. An unknown version stays
    # unknown (recorded as a candidate, never guessed), and a version with no
    # table match gets no advisory proposal — the table / searchsploit is the
    # only CVE source now.
    state.version_candidates.append(
        VersionCandidate(host="api.example.com", file="static/app.js", component="mysterylib",
                         window='import {c} from "mysterylib"; const v=""; /* build: mysterylib */')
    )
    state.hosts["shop.example.com"].versions.append(
        ComponentVersion(name="jquery", version="3.4.1", source=VersionSource.JS_LITERAL,
                         evidence_ref="static/app.js")
    )
    # secret_triage: a bundle string that might be a credential.
    state.js_candidates.append(
        JsCandidate(host="api.example.com", file="static/app.js", line=412, kind_hint="token",
                    value="Zx9Qm2Lp7Vt4Rn8Kb3Wd", entropy=4.1,
                    window='const cfg={apiBase:"https://api.example.com",token:"Zx9Qm2Lp7Vt4Rn8Kb3Wd"};')
    )
    # result_reality: a generic assignment already recorded, not provider-confirmed.
    state.secrets.append(
        Secret(host="www.example.com", file="static/app.js", line=88, kind=SecretKind.PASSWORD,
               pattern="generic_assignment", value="SuperSecret123", entropy=3.8,
               confidence=Confidence.INFERRED, validated_by=["entropy"])
    )
    # explain: a finding with no prose yet.
    state.findings.append(
        Finding(host="api.example.com", endpoint_key="GET /admin", category="exposed_admin_interface",
                confidence=Confidence.INFERRED, indicator_classes=[IndicatorClass.HTTP],
                evidence=["GET /admin -> 200", "title: Console"])
    )

    store = StateStore(out / "extra.db")
    store.reset()
    store.initialise(state)
    for host in state.hosts.values():
        store.upsert_host(host)
    ctx = build_context(state=state, store=store, workdir=out, ai=ai)

    all_kinds = (
        DecisionKind.SECRET_TRIAGE, DecisionKind.RESULT_REALITY, DecisionKind.HOST_KIND,
        DecisionKind.DEEP_CRAWL, DecisionKind.EXPLAIN,
    )
    wanted = [k for k in all_kinds if kinds is None or k in kinds]
    outcomes = {}
    for index, kind in enumerate(wanted):
        if index:
            time.sleep(6)  # free-tier pacing: a handful of calls a minute
        outcome = run_decisions(ctx, [kind])
        outcomes[kind.value] = {
            "calls": outcome.calls, "applied": outcome.applied,
            "refused": outcome.refused, "skipped": outcome.skipped,
        }

    class FailingTool:
        def run(self, argv, *, host=None, timeout_s=0.0, group=None):
            return ToolResult(argv=list(argv), exit_code=3, stderr_tail="segfault in the parser at 0x0")

    executor = Executor(tools=FailingTool(), ai=ai, budget=Budget(state.budgets), max_retries=1)
    result = executor.run(["katana", "-u", "https://api.example.com"], host="api.example.com")
    outcomes["tool_remedy"] = {"note": result.note, "remedy_calls": executor.remedy_calls}

    # what the answers actually changed, so the report can say more than "it ran"
    state_after = {
        "infra_groups": {h.host: h.infra_group for h in state.hosts.values() if h.infra_group},
        "host_kinds": {h.host: h.kind for h in state.hosts.values() if h.kind},
        "deep_crawl": {h.host: h.deep_crawl for h in state.hosts.values() if h.deep_crawl is not None},
        "secrets": [{"host": s.host, "kind": s.kind.value, "pattern": s.pattern,
                     "confidence": s.confidence.value, "validated_by": s.validated_by} for s in state.secrets],
        "js_candidates_left": len(state.js_candidates),
        "advisory_leads": [{"host": h.host, "component": l.component, "proposed_id": l.proposed_id,
                            "status": l.status.value, "reason": l.reason[:160]}
                           for h in state.hosts.values() for l in h.advisory_leads],
        "ai_inferred_versions": [
            {"host": h.host, "name": v.name, "version": v.version, "source": v.source.value}
            for h in state.hosts.values() for v in h.versions if v.source is VersionSource.AI_INFERRED
        ],
        "explained_findings": [{"host": f.host, "category": f.category,
                                "explanation": f.explanation[:200]} for f in state.findings if f.explanation],
    }
    return {
        "usage": summarise(ai.usage),
        "outcomes": outcomes,
        "kinds_used": sorted({r["kind"] for r in ai.usage}),
        "state_after": state_after,
    }


def phase_worstcase(out: Path) -> dict:
    """44 real calls at the largest packet the quotas allow."""
    ai = client()
    question = {
        DecisionKind.SECRET_TRIAGE: AiQuestion.SECRET_TRIAGE,
        DecisionKind.RESULT_REALITY: AiQuestion.RESULT_REALITY,
        DecisionKind.HOST_KIND: AiQuestion.HOST_KIND,
        DecisionKind.DEEP_CRAWL: AiQuestion.DEEP_CRAWL,
        DecisionKind.EXPLAIN: AiQuestion.EXPLAIN,
        DecisionKind.TOOL_REMEDY: AiQuestion.RESULT_REALITY,
    }
    budget = Budget(Budgets(max_ai_calls=60, max_ai_tokens=400_000))
    rows = []
    for kind, quota in QUOTAS.items():
        for call in range(quota.max_calls):
            packets = [
                build_packet(
                    question[kind], host=f"host-{i}.example.com", summary="a" * 600,
                    evidence=[f"evidence line {i} " + "b" * 280] * 12,
                )
                for i in range(quota.batch)
            ]
            request = AiRequest(kind, [f"item-{i}" for i in range(quota.batch)], packets)
            budget.take_ai(ai.price(request))
            ai.decide(request)
            row = ai.usage[-1]
            rows.append({
                "kind": kind.value, "proxy": row.get("prompt_tokens"),
                "provider": row.get("prompt_tokens_provider"),
                "total_provider": row.get("total_tokens_provider"),
            })
    proxy = sum(int(r["proxy"] or 0) for r in rows)
    provider = sum(int(r["provider"] or 0) for r in rows if r["provider"] is not None)
    return {
        "calls": len(rows),
        "proxy_tokens": proxy,
        "provider_tokens": provider,
        "ratio": round(provider / proxy, 2) if proxy and provider else None,
        "budget_calls_used": budget.ai_calls,
        "budget_tokens_charged": budget.ai_tokens,
        "cap_calls": 60,
        "cap_tokens": 400_000,
        "largest": max(rows, key=lambda r: (r["provider"] or 0)),
    }


def main() -> int:
    phase = sys.argv[1] if len(sys.argv) > 1 else "pipeline"
    out = Path(sys.argv[2] if len(sys.argv) > 2 else f"/tmp/real-{phase}")
    out.mkdir(parents=True, exist_ok=True)
    subset = {
        "extra1": (DecisionKind.SECRET_TRIAGE, DecisionKind.RESULT_REALITY, DecisionKind.HOST_KIND),
        "extra2": (DecisionKind.DEEP_CRAWL,),
        "extra3": (DecisionKind.EXPLAIN,),
    }
    if phase in subset:
        result = phase_extra(out, subset[phase])
        path = out / f"{phase}.json"
        path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(json.dumps(result, indent=2)[:5000])
        print("written:", path)
        return 0
    fn = {"pipeline": phase_pipeline, "extra": phase_extra, "worstcase": phase_worstcase}[phase]
    result = fn(out)
    path = out / f"{phase}.json"
    path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2)[:5000])
    print("written:", path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
