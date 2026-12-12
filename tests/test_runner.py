import json

import pytest

from zer0x.ai import AiRequest
from zer0x.actions import DecisionKind
from zer0x.apikey import ApiConfig
from zer0x.runner import (
    AutoCheckpoint,
    GeminiClient,
    OfflineAiClient,
    SubprocessToolRunner,
    build_stages,
)
from zer0x.state import PipelineStage


def test_a_missing_binary_is_a_result_not_an_exception(tmp_path):
    runner = SubprocessToolRunner(tmp_path)
    result = runner.run(["definitely-not-a-binary", "--x"])
    assert result.exit_code == 127
    assert "command not found" in result.stderr_tail


def test_a_real_binary_writes_its_output_to_a_file(tmp_path):
    runner = SubprocessToolRunner(tmp_path)
    result = runner.run(["echo", "hello"])
    assert result.exit_code == 0
    assert "hello" in open(result.stdout_path, encoding="utf-8").read()


def test_a_hanging_binary_is_cut_off(tmp_path):
    runner = SubprocessToolRunner(tmp_path)
    result = runner.run(["sleep", "5"], timeout_s=0.2)
    assert result.exit_code == 124


def config(model="gemini-3.5-flash-lite") -> ApiConfig:
    return ApiConfig.create(api_key="test-key-0000000000000000", model=model, source="test")


def request(kind=DecisionKind.SECRET_TRIAGE, packets=None):
    packets = packets or [{"summary": "candidate password entropy=4.2", "bytes": 100}]
    return AiRequest(kind=kind, items=[f"item-{i}" for i in range(len(packets))], packets=packets)


def test_the_key_never_travels_in_the_url():
    seen = {}

    def transport(url, payload):
        seen["url"] = url
        return {"candidates": [{"content": {"parts": [{"text": '[{"action": "keep_result"}]'}]}}]}

    client = GeminiClient(config(), transport=transport)
    answers = client.decide(request())
    assert answers[0]["action"] == "keep_result"
    assert answers[0]["item_id"] == "secret_triage:item-0"
    assert "test-key" not in seen["url"]
    assert seen["url"].endswith(":generateContent")


def test_a_fenced_json_answer_is_parsed():
    def transport(url, payload):
        text = '```json\n[{"action": "drop_result"}]\n```'
        return {"candidates": [{"content": {"parts": [{"text": text}]}}]}

    answers = GeminiClient(config(), transport=transport).decide(request())
    assert [a["action"] for a in answers] == ["drop_result"]


def test_a_garbage_answer_becomes_empty_answers_not_an_exception():
    def transport(url, payload):
        return {"candidates": [{"content": {"parts": [{"text": "I think it is fine"}]}}]}

    client = GeminiClient(config(), transport=transport)
    assert client.decide(request()) == [{}]


def test_an_unexpected_response_shape_is_an_empty_answer():
    def transport(url, payload):
        return {"error": "quota"}

    client = GeminiClient(config(), transport=transport)
    assert client.decide(request()) == [{}]
    assert client.last_error


def test_the_offline_client_produces_no_prose():
    client = OfflineAiClient()
    answers = client.decide(
        AiRequest(kind=DecisionKind.EXPLAIN, items=["fnd_1"], packets=[{"summary": "x", "bytes": 10}])
    )
    # No prose: the item echoes its id with no action, so validation
    # records it pending instead of treating {} as an answer.
    assert answers[0]["item_id"] == "explain:fnd_1"
    assert "action" not in answers[0]
    assert client.remedy({"tool": "nmap"}) is None


def test_the_offline_client_still_triages_a_candidate():
    client = OfflineAiClient()
    answers = client.decide(
        AiRequest(
            kind=DecisionKind.SECRET_TRIAGE,
            items=["c1", "c2"],
            packets=[
                {"summary": "candidate password entropy=4.1", "bytes": 10},
                {"summary": "candidate unknown entropy=3.6", "bytes": 10},
            ],
        )
    )
    assert answers[0]["action"] == "keep_result"
    assert answers[1]["action"] == "drop_result"


def test_the_stages_are_in_the_declared_order():
    stages = build_stages()
    assert [s.name for s in stages] == [s for s in PipelineStage]
    assert len(stages) == 11


def test_the_checkpoint_answers_without_removing_the_record():
    checkpoint = AutoCheckpoint()
    assert checkpoint.confirm(PipelineStage.CRAWL, None, "continue?") == "run"


def test_a_second_run_into_the_same_directory_really_runs(tmp_path):
    """The regression that made a fresh run look finished in 0.4 seconds."""
    from datetime import date

    from zer0x.fixture import start_site, write_site
    from zer0x.runner import RunConfig, run_pipeline
    from zer0x.state import Authorization, Budgets, TargetScope

    site_root = tmp_path / "site"
    write_site(site_root)
    server, port = start_site(site_root)
    try:
        apex = f"127.0.0.1:{port}"
        for attempt in (1, 2):
            config = RunConfig(
                apex=apex,
                authorization=Authorization(
                    program="self-test", scope_text=apex, issued_on=date(2026, 12, 1)
                ),
                workdir=tmp_path / "run",
                budgets=Budgets(max_ai_calls=2),
                scope=TargetScope(apex=apex, allowed_domains=[apex], fixture_mode=True),
            )
            state, _ctx = run_pipeline(config, ai=None, checkpoint=AutoCheckpoint())
            assert len(state.stage_runs) == 11, f"attempt {attempt} skipped stages"
            assert state.hosts, f"attempt {attempt} found no host"
    finally:
        server.shutdown()
