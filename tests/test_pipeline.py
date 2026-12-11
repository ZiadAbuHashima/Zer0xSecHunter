from datetime import date
from pathlib import Path

import pytest

from zer0x.interfaces import (
    Artifact,
    ArtifactKind,
    ArtifactMismatch,
    AwaitingReview,
    Budget,
    Environment,
    HostRateLimiter,
    ManualCheckpoint,
    PipelineRunner,
    ScopeGate,
    StageContext,
)
from zer0x.state import (
    Authorization,
    Budgets,
    PipelineStage,
    RunState,
    StageStatus,
    StateStore,
    TargetScope,
)


class FakeToolRunner:
    def run(self, argv, *, host=None, timeout_s=120.0, group=None):
        raise AssertionError("no tool should run in this test")


class FakeStage:
    def __init__(self, name, outputs, *, touches=False, fail=None, returns=None):
        self.name = name
        self.outputs = outputs
        self.touches_target = touches
        self.calls = 0
        self._fail = fail
        self._returns = returns or outputs

    def run(self, ctx):
        self.calls += 1
        if self._fail:
            raise self._fail
        return Artifact(kind=self._returns, stage=self.name, count=3, digest="d0")


def build(tmp_path, stages, answers=None):
    state = RunState(
        authorization=Authorization(
            program="example", scope_text="*.example.com", issued_on=date(2026, 12, 1)
        ),
        scope=TargetScope(apex="example.com"),
        budgets=Budgets(max_hosts_crawl=5),
    )
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    ctx = StageContext(
        state=state,
        store=store,
        gate=ScopeGate(state.scope),
        limiter=HostRateLimiter(rps_per_host=100),
        budget=Budget(state.budgets),
        tools=FakeToolRunner(),
        env=Environment(),
        workdir=tmp_path,
    )
    runner = PipelineRunner(
        store=store, ctx=ctx, stages=stages, checkpoint=ManualCheckpoint(answers or {})
    )
    return runner, store


def test_target_touching_stage_stops_for_review(tmp_path):
    crawl = FakeStage(PipelineStage.CRAWL, ArtifactKind.URLS, touches=True)
    js = FakeStage(PipelineStage.JS_ANALYSIS, ArtifactKind.JS_FILES)
    runner, store = build(tmp_path, [crawl, js])

    with pytest.raises(AwaitingReview):
        runner.run()

    # The checkpoint is asked BEFORE the stage touches the target, so a
    # decline means the stage never ran (and can be skipped instead).
    assert crawl.calls == 0
    assert js.calls == 0
    assert store.last_stage_status(PipelineStage.CRAWL) is not StageStatus.DONE
    assert store.checkpoint_status(PipelineStage.CRAWL) == "declined"


def test_granted_checkpoint_continues(tmp_path):
    crawl = FakeStage(PipelineStage.CRAWL, ArtifactKind.URLS, touches=True)
    js = FakeStage(PipelineStage.JS_ANALYSIS, ArtifactKind.JS_FILES)
    runner, store = build(tmp_path, [crawl, js], {PipelineStage.CRAWL: True})
    runner.run()
    assert js.calls == 1
    assert store.checkpoint_status(PipelineStage.CRAWL) == "granted"


def test_resume_does_not_rescan(tmp_path):
    crawl = FakeStage(PipelineStage.CRAWL, ArtifactKind.URLS, touches=True)
    js = FakeStage(PipelineStage.JS_ANALYSIS, ArtifactKind.JS_FILES)
    runner, store = build(tmp_path, [crawl, js])
    with pytest.raises(AwaitingReview):
        runner.run()

    resumed = FakeStage(PipelineStage.CRAWL, ArtifactKind.URLS, touches=True)
    runner2, _ = build(tmp_path, [resumed, js], {PipelineStage.CRAWL: True})
    runner2.run()
    assert resumed.calls == 1  # declined before running last time, so it runs now
    assert js.calls == 1


def test_stage_failure_stops_the_run(tmp_path):
    boom = FakeStage(PipelineStage.CRAWL, ArtifactKind.URLS, fail=RuntimeError("katana crashed"))
    js = FakeStage(PipelineStage.JS_ANALYSIS, ArtifactKind.JS_FILES)
    runner, store = build(tmp_path, [boom, js])
    with pytest.raises(RuntimeError):
        runner.run()
    assert store.last_stage_status(PipelineStage.CRAWL) is StageStatus.FAILED
    assert js.calls == 0


def test_artifact_must_match_declaration(tmp_path):
    lying = FakeStage(PipelineStage.CRAWL, ArtifactKind.URLS, returns=ArtifactKind.FINDINGS)
    runner, _ = build(tmp_path, [lying])
    with pytest.raises(ArtifactMismatch):
        runner.run()


def test_out_of_order_stages_refused(tmp_path):
    js = FakeStage(PipelineStage.JS_ANALYSIS, ArtifactKind.JS_FILES)
    crawl = FakeStage(PipelineStage.CRAWL, ArtifactKind.URLS)
    runner, _ = build(tmp_path, [js, crawl])
    with pytest.raises(ValueError):
        runner.run()
