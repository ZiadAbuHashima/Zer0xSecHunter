"""What the frugal profile actually saves, measured from the planner itself.

Not a claim: `plan()` is the code that decides how many calls a run makes, so the
counts here are the ones the client would send. Two effects are measured
separately - the batch factor and the within-run cache - because they add up
differently at different target sizes.
"""

from __future__ import annotations

import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from zer0x.actions import DecisionKind
from zer0x.ai import plan
from zer0x.estimate import estimate_calls
from zer0x.state import (
    AssetState, Authorization, ComponentVersion, Host, HttpFingerprint, JsCandidate,
    RunState, ScanProfile, TargetScope, VersionSource,
)


def build(hosts: int, *, same_component: bool) -> RunState:
    state = RunState(
        authorization=Authorization(program="cost", scope_text="synthetic", issued_on=date(2026, 12, 10)),
        scope=TargetScope(apex="127.0.0.1", allowed_domains=["127.0.0.1"], fixture_mode=True),
    )
    for index in range(hosts):
        name = f"h{index}.example.com"
        host = Host(host=name, state=AssetState.ALIVE, state_reason="200 on /")
        host.http = HttpFingerprint(url=f"http://{name}/", status_code=200, title="App", server="nginx/1.18.0",
                                    tech=["nginx"], body_sha256="aa" * 32)
        version = "4.17.11" if same_component else f"4.17.{index % 20}"
        host.versions.append(ComponentVersion(name="someoldlib", version=version,
                                             source=VersionSource.MANIFEST, evidence_ref="app.js"))
        state.hosts[name] = host
        for cand in range(2):
            state.js_candidates.append(JsCandidate(host=name, file="app.js", line=cand,
                                                   kind_hint="token", value=f"v{index}-{cand}",
                                                   entropy=4.0, window="token=..."))
    return state


def requests_for(state: RunState, *, frugal: bool) -> list:
    state.profile = ScanProfile(frugal=frugal)
    return plan(state)


def calls_with_cache(requests: list, *, frugal: bool) -> int:
    """Calls the client would send once the run cache folds repeated questions."""
    from math import ceil

    from zer0x.ai import QUOTAS

    per_kind: dict[str, set] = {}
    for request in requests:
        bucket = per_kind.setdefault(request.kind.value, set())
        for item in request.items:
            parts = str(item).split("::")
            bucket.add(parts[-1] if len(parts) > 1 else item)
    total = 0
    for kind_value, keys in per_kind.items():
        kind = DecisionKind(kind_value)
        quota = QUOTAS[kind]
        batch = quota.batch * (3 if frugal else 1)
        total += min(quota.max_calls, ceil(len(keys) / batch))
    return total


def main() -> int:
    print(f"{'hosts':>6} {'default':>8} {'frugal':>7} {'+cache':>11} {'est(def)':>12} "
          f"{'est(frugal)':>11} {'items':>6}")
    for hosts in (10, 50, 200, 1000):
        state = build(hosts, same_component=True)
        default = requests_for(state, frugal=False)
        frugal = requests_for(state, frugal=True)
        items = sum(len(r.items) for r in default)
        est_d = estimate_calls(hosts, js_assets=hosts)
        est_f = estimate_calls(hosts, js_assets=hosts, frugal=True)
        with_cache = calls_with_cache(default, frugal=False)
        print(f"{hosts:>6} {len(default):>8} {len(frugal):>7} {with_cache:>11} "
              f"{est_d['high']:>12} {est_f['high']:>11} {items:>6}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
