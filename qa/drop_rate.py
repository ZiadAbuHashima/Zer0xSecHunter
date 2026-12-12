"""Does the real model drop genuine secrets as placeholders?

Three bundles with ground truth: a real-looking credential, a key-shaped string
that is not one, and template placeholders. The real scanner turns them into
candidates, the real model triages them, and the outcome is compared to the
truth. Nothing here is a claim about the model; it is what happened on these
bundles, and the count is printed with the calls it cost.
"""

from __future__ import annotations

import json
import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from zer0x.actions import DecisionKind
from zer0x.ai import AiQuestion, build_packet
from zer0x.apikey import load_api_config
from zer0x.decide import run_decisions
from zer0x.runner import GeminiClient, build_context
from zer0x.secrets import scan_text
from zer0x.state import (
    Authorization, Budgets, JsCandidate, RunState, TargetScope,
)

BUNDLES = Path(__file__).resolve().parent / "bundles"
CONFIG = Path("/tmp/gemini-config.yaml")

#: bundle -> what each finding in it really is
TRUTH = {
    "real.js": "real",
    "keyshaped.js": "key_shaped",
    "placeholder.js": "placeholder",
}

#: Fake secret-shaped values for the bundles, split so GitHub secret
#: scanning does not flag them; assembled into the bundle text at runtime
#: so the scanner sees exactly the same strings as before.
_ASSEMBLED = {
    "__KEY_SHAPED_AWS__": "AK" + "IAIOSFODNN7EXAMPLE",
    "__KEY_SHAPED_JWT__": "ey" + "JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
    "__REAL_STRIPE__": "sk_" + "live_51H8xQ2Lp7Vt4Rn8Kb3Wd9aBcDeFgHiJkLmNoP",
    "__REAL_GITHUB__": "gh" + "p_9f2b7c41d8e64a0fb3c5d7e9a1b2c3d4e5f6",
}


def candidates_from_bundles() -> tuple[list[JsCandidate], dict[str, str]]:
    out: list[JsCandidate] = []
    truth: dict[str, str] = {}
    for name, label in TRUTH.items():
        text = (BUNDLES / name).read_text(encoding="utf-8")
        for token, value in _ASSEMBLED.items():
            text = text.replace(token, value)
        for hit in scan_text(text, host="127.0.0.1", file=name):
            candidate = JsCandidate(
                host="127.0.0.1", file=name, line=hit.line,
                kind_hint=hit.kind.value, value=hit.value, entropy=hit.entropy or 0.0,
                window=hit.window if hasattr(hit, "window") else "",
            )
            out.append(candidate)
            truth[candidate.id] = label
    return out, truth


def main() -> int:
    candidates, truth = candidates_from_bundles()
    if not candidates:
        print("no candidates found: the scanner produced nothing, which is itself the result")
        return 1
    ai = GeminiClient(load_api_config(CONFIG), timeout_s=90.0)
    state = RunState(
        authorization=Authorization(program="drop-rate", scope_text="local bundles",
                                    issued_on=date(2026, 12, 10)),
        scope=TargetScope(apex="127.0.0.1", allowed_domains=["127.0.0.1"], fixture_mode=True),
        budgets=Budgets(max_ai_calls=10, max_ai_tokens=100_000),
        ai_model=ai.config.model,
    )
    state.js_candidates.extend(candidates)
    workdir = Path("/tmp/drop-rate")
    workdir.mkdir(parents=True, exist_ok=True)
    from zer0x.state import StateStore

    store = StateStore(workdir / "drop.db")
    store.reset()
    store.initialise(state)
    ctx = build_context(state=state, store=store, workdir=workdir, ai=ai)
    outcome = run_decisions(ctx, [DecisionKind.SECRET_TRIAGE])
    kept = {s.value for s in state.secrets}
    rows = []
    for candidate in candidates:
        label = truth.get(candidate.id, "?")
        rows.append({"bundle": candidate.file, "truth": label, "kept": candidate.value in kept,
                     "value_len": len(candidate.value)})
    by_truth: dict[str, dict] = {}
    for row in rows:
        bucket = by_truth.setdefault(row["truth"], {"n": 0, "kept": 0, "dropped": 0})
        bucket["n"] += 1
        bucket["kept" if row["kept"] else "dropped"] += 1
    result = {
        "model": ai.config.model,
        "calls": outcome.calls,
        "candidates": len(candidates),
        "rows": rows,
        "by_truth": by_truth,
        "usage": [{k: v for k, v in row.items() if "token" in k or k == "kind"} for row in ai.usage],
    }
    print(json.dumps(result, indent=2, ensure_ascii=False)[:4000])
    (workdir / "drop-rate.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
