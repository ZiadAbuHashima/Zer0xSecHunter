"""End-to-end proof: the whole pipeline, against the fixture, through real code.

What is real here: the eleven stages, the scope gate, the rate limiter, the
budget, the governed HTTP client (a real socket to a real server), the tool
runner (which really tries to execute katana and falls back when it is not
installed), the advisory matching, the scoring, the report writer, and the model
client (a real POST to a server that speaks the same REST shape).

What is not real: the target (a loopback fixture), and the model's answers (a
stub). Both are labelled in the report. Nothing here reaches a third party.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from pathlib import Path

from .apikey import ApiConfig
from .fixture import start_model_stub, start_site, write_site
from .runner import AutoCheckpoint, GeminiClient, RunConfig, run_pipeline
from .state import Authorization, Budgets, RunState, ScanProfile, TargetScope


@dataclass
class SelfTestResult:
    state: RunState
    workdir: Path
    report_path: Path
    payload_path: Path
    site_url: str
    model_url: str
    notes: list[str]


def run_self_test(workdir: str | Path, *, keep_servers: bool = False,
                  ai_single_shot: bool = False, console=None) -> SelfTestResult:
    workdir = Path(workdir)
    from .cleaner import write_run_marker

    write_run_marker(workdir, kind="selftest")
    site_root = workdir / "site"
    write_site(site_root)
    site, site_port = start_site(site_root)
    model, model_port = start_model_stub()
    notes: list[str] = [f"fixture site on http://127.0.0.1:{site_port}", f"model stub on http://127.0.0.1:{model_port}"]
    try:
        config = ApiConfig.create(
            api_key="stub-key-for-the-self-test-0001",
            model="stub-model",
            source="self-test",
            base_url=f"http://127.0.0.1:{model_port}",
        )
        client = GeminiClient(config, timeout_s=10.0)
        run_config = RunConfig(
            apex=f"127.0.0.1:{site_port}",
            authorization=Authorization(
                program="self-test (loopback fixture)",
                source_url="",
                authorized_by="operator",
                scope_text=f"127.0.0.1:{site_port} only; a local fixture, no third party",
                issued_on=date.today(),
            ),
            workdir=workdir / "run",
            profile=ScanProfile(ai_single_shot=ai_single_shot, explain_enabled=True),
            ai_single_shot=ai_single_shot,
            # Loopback fixture: no politeness rate limit needed (real runs keep
            # the 2 rps/host default); seeded-page + builtin-crawl requests
            # would otherwise make the proof take a minute of sleeping.
            budgets=Budgets(max_ai_calls=20, max_ai_tokens=200_000,
                            shallow_pages_per_host=25,
                            rps_per_host=50.0, global_rps=200.0),
            scope=TargetScope(
                apex=f"127.0.0.1:{site_port}",
                allowed_domains=[f"127.0.0.1:{site_port}"],
                fixture_mode=True,
            ),
        )
        state, ctx = run_pipeline(
            run_config, ai=client, checkpoint=AutoCheckpoint(), resume=False,
            console=console,
        )
        report_path = workdir / "run" / f"report-{state.run_id}.md"
        payload_path = workdir / "run" / f"report-{state.run_id}.json"
        if not report_path.exists() or not payload_path.exists():
            raise RuntimeError("the run finished without writing a report")
        notes.append(f"model calls: {client.calls}")
        return SelfTestResult(
            state=state,
            workdir=workdir / "run",
            report_path=report_path,
            payload_path=payload_path,
            site_url=f"http://127.0.0.1:{site_port}",
            model_url=f"http://127.0.0.1:{model_port}",
            notes=notes,
        )
    finally:
        if not keep_servers:
            site.shutdown()
            model.shutdown()
