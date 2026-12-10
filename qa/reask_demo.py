"""The reask demo, reproducible from the fixture.

Two runs of the same fixture target:

  1. the model dies after two calls. The run finishes anyway, the unanswered
     items are applied by rule and recorded in the state.
  2. `zer0x reask` asks only those items, with a working model, and the report
     is rewritten from the updated state.

Prints the header block and the skipped-decision record of both reports, so the
difference is visible rather than described.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from datetime import date

from zer0x.apikey import ApiConfig
from zer0x.fixture import start_model_stub, start_site, write_site
from zer0x.reask import reask
from zer0x.report import build_payload, render_markdown
from zer0x.runner import AutoCheckpoint, GeminiClient, RunConfig, run_pipeline
from zer0x.state import Authorization, Budgets, ScanProfile, StateStore, TargetScope


class DiesAfter:
    """A model that answers a few calls and then refuses, like a spent quota."""

    def __init__(self, inner, calls: int) -> None:
        self.inner = inner
        self.limit = calls
        self.calls = 0

    def price(self, request):
        return self.inner.price(request)

    def decide(self, request):
        if self.calls >= self.limit:
            raise RuntimeError("model HTTP 429 (simulated spent quota)")
        self.calls += 1
        return self.inner.decide(request)

    def remedy(self, packet):
        return None

    def __getattr__(self, name):
        # everything else (config, run_id, usage) is the real client's
        return getattr(self.inner, name)


def _totals(state) -> dict:
    """What the model's answers actually change: leads and explanations."""
    return {
        "findings": len(state.findings),
        "findings_with_explanation": sum(1 for f in state.findings if f.explanation),
        "advisory_leads": sum(len(h.advisory_leads) for h in state.hosts.values()),
        "hosts_with_kind": sum(1 for h in state.hosts.values() if h.kind),
    }


def _header(markdown: str) -> str:
    return markdown.split("## ١.")[0].strip()


def main(out: str = "/tmp/reask-demo") -> int:
    root = Path(out)
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True)

    site_root = root / "site"
    write_site(site_root)
    site, site_port = start_site(site_root)
    model, model_port = start_model_stub()
    apex = f"127.0.0.1:{site_port}"
    config = ApiConfig.create(
        api_key="stub-key-for-the-reask-demo-0001",
        model="stub-model",
        source="self-test",
        base_url=f"http://127.0.0.1:{model_port}",
    )
    try:
        working = GeminiClient(config, timeout_s=10.0)
        dying = DiesAfter(working, calls=2)
        run_config = RunConfig(
            apex=apex,
            authorization=Authorization(
                program="reask demo (loopback fixture)",
                authorized_by="operator",
                scope_text=f"{apex} only; a local fixture, no third party",
                issued_on=date.today(),
            ),
            workdir=root / "run",
            profile=ScanProfile(),
            budgets=Budgets(max_ai_calls=20, max_ai_tokens=200_000, shallow_pages_per_host=25),
            scope=TargetScope(apex=apex, allowed_domains=[apex], fixture_mode=True),
        )
        state, _ctx = run_pipeline(run_config, ai=dying, checkpoint=AutoCheckpoint())

        print("=" * 70)
        print(f"run 1: the model answered {dying.calls} call(s) and then died")
        print("-" * 70)
        print(_header(render_markdown(state, build_payload(state))))
        print()
        print(f"skipped decisions recorded: {len(state.skipped_decisions)}")
        for row in state.skipped_decisions[:10]:
            print(f"  - {row.kind}: {row.item} ({row.reason})")
        before = _totals(state)
        print(f"totals after run 1: {before}")

        db = root / "run" / "run.db"
        result = reask(db, ai=working, out_dir=root / "run")
        print()
        print("=" * 70)
        print(f"reask: {result.summary()}")
        print("-" * 70)
        with StateStore(db) as store:
            after_state = store.load()
        print(_header(render_markdown(after_state, build_payload(after_state))))
        print()
        after = _totals(after_state)
        print(f"totals after reask: {after}")
        print(f"changed: {[k for k in after if after[k] != before[k]] or 'nothing'}")
        print(f"report rewritten: {result.report_path}")
        return 0
    finally:
        site.shutdown()
        model.shutdown()


if __name__ == "__main__":
    raise SystemExit(main(*sys.argv[1:]))
