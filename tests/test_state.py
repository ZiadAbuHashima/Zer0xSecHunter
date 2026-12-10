from datetime import date

import pytest

from zer0x.state import (
    AssetState,
    Authorization,
    Host,
    IllegalTransition,
    PipelineStage,
    RunState,
    StageRun,
    StageStatus,
    StateStore,
    TargetScope,
    utcnow,
)


def make_state(tmp_path):
    state = RunState(
        authorization=Authorization(
            program="HackerOne — example",
            scope_text="*.example.com, no third-party services",
            issued_on=date(2026, 12, 1),
        ),
        scope=TargetScope(apex="example.com", deny_suffixes=["stripe.com"]),
    )
    store = StateStore(tmp_path / "run.db")
    store.initialise(state)
    store.upsert_host(Host(host="api.example.com"))
    return state, store


def test_illegal_transition_is_refused(tmp_path):
    _, store = make_state(tmp_path)
    store.transition("api.example.com", AssetState.NXDOMAIN, reason="no A record")
    with pytest.raises(IllegalTransition):
        store.transition("api.example.com", AssetState.ALIVE, reason="wishful thinking")


def test_transition_needs_a_reason(tmp_path):
    _, store = make_state(tmp_path)
    with pytest.raises(ValueError):
        store.transition("api.example.com", AssetState.RESOLVED, reason="  ")


def test_timeout_is_not_death(tmp_path):
    _, store = make_state(tmp_path)
    host = store.transition(
        "api.example.com", AssetState.FILTERED, reason="tcp connect timeout on 443"
    )
    assert host.state is AssetState.FILTERED
    # filtered hosts stay in the run and can be re-probed later
    assert store.hosts_in_state(AssetState.FILTERED)


def test_state_survives_reload(tmp_path):
    _, store = make_state(tmp_path)
    store.transition("api.example.com", AssetState.RESOLVED, reason="A 93.184.216.34")
    store.transition("api.example.com", AssetState.ALIVE, reason="200 text/html")
    store.close()

    with StateStore(tmp_path / "run.db") as reopened:
        loaded = reopened.load()
        assert loaded.hosts["api.example.com"].state is AssetState.ALIVE
        assert loaded.host_counts() == {"alive": 1}


def test_stage_run_records_and_resumes(tmp_path):
    _, store = make_state(tmp_path)
    store.record_stage(
        StageRun(stage=PipelineStage.ENUMERATE, status=StageStatus.RUNNING, started_at=utcnow())
    )
    store.record_stage(
        StageRun(stage=PipelineStage.ENUMERATE, status=StageStatus.DONE, count=12, artifact_digest="abc")
    )
    assert store.last_stage_status(PipelineStage.ENUMERATE) is StageStatus.DONE
    assert store.last_stage_run(PipelineStage.ENUMERATE).count == 12
    assert store.last_stage_status(PipelineStage.CRAWL) is None


def test_checkpoint_status_is_last_wins(tmp_path):
    _, store = make_state(tmp_path)
    store.decline_checkpoint(PipelineStage.CRAWL, note="operator declined")
    assert store.checkpoint_status(PipelineStage.CRAWL) == "declined"
    store.grant_checkpoint(PipelineStage.CRAWL, note="reviewed 18 hosts")
    assert store.checkpoint_status(PipelineStage.CRAWL) == "granted"


def test_authorization_needs_scope_text():
    with pytest.raises(ValueError):
        Authorization(program="x", scope_text="   ", issued_on=date(2026, 12, 1))


def test_scope_normalises_domains():
    scope = TargetScope(apex="Example.COM.", allowed_domains=["API.example.com", "example.com"])
    assert scope.allowed_domains == ["api.example.com", "example.com"]
