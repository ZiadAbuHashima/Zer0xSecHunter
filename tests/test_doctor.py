"""doctor has to be trustworthy itself: no false failures, no fake call counts."""

from __future__ import annotations

import json

from zer0x import calllog, doctor


def test_the_call_log_ignores_a_stub_transport(tmp_path, monkeypatch):
    from zer0x.apikey import ApiConfig
    from zer0x.runner import GeminiClient

    path = tmp_path / "calls.jsonl"
    monkeypatch.setenv("ZER0X_CALL_LOG", str(path))
    client = GeminiClient(
        ApiConfig.create(api_key="k" * 30, model="m"), timeout_s=1.0,
        transport=lambda url, payload: {"candidates": [{"content": {"parts": [{"text": "[]"}]}}]},
    )
    client._generate("hello", kind="host_kind")
    assert calllog.read(path) == []


def test_a_real_call_is_logged_with_both_token_counts(tmp_path, monkeypatch):
    from zer0x.apikey import ApiConfig
    from zer0x.runner import GeminiClient

    path = tmp_path / "calls.jsonl"
    monkeypatch.setenv("ZER0X_CALL_LOG", str(path))
    client = GeminiClient(
        ApiConfig.create(api_key="k" * 30, model="m"), timeout_s=1.0,
        transport=lambda url, payload: {
            "candidates": [{"content": {"parts": [{"text": "[]"}]}}],
            "usageMetadata": {"promptTokenCount": 111, "totalTokenCount": 130},
        },
    )
    client.transport = None
    client._post_json_override = None
    monkeypatch.setattr(
        "zer0x.runner._post_json",
        lambda *a, **k: {"candidates": [{"content": {"parts": [{"text": "[]"}]}}],
                         "usageMetadata": {"promptTokenCount": 111, "totalTokenCount": 130}},
    )
    client._generate("hello", kind="secret_triage")
    rows = calllog.read(path)
    assert len(rows) == 1
    assert rows[0]["kind"] == "secret_triage"
    assert rows[0]["provider_tokens"] == 111
    assert rows[0]["status"] == "ok"
    assert rows[0]["prompt_tokens"] > 0


def test_summarise_counts_today_and_failures():
    rows = [
        {"ts": "2026-12-10T10:00:00+00:00", "kind": "host_kind", "status": "ok",
         "prompt_tokens": 100, "provider_tokens": 110},
        {"ts": "2026-12-10T11:00:00+00:00", "kind": "host_kind", "status": "error:model HTTP 429",
         "prompt_tokens": 50, "provider_tokens": 0},
        {"ts": "2026-12-09T11:00:00+00:00", "kind": "explain", "status": "ok",
         "prompt_tokens": 10, "provider_tokens": 11},
    ]
    summary = calllog.summarise(rows, today="2026-12-10")
    assert summary["calls"] == 3
    assert summary["calls_today"] == 2
    assert summary["by_kind"] == {"explain": 1, "host_kind": 2}
    assert summary["provider_tokens"] == 121
    assert summary["by_status"]["error:model HTTP 429"] == 1


def test_a_python_httpx_stub_is_a_hard_failure(monkeypatch):
    monkeypatch.setattr(doctor.shutil, "which", lambda name: "/usr/bin/httpx")
    monkeypatch.setattr(
        doctor.subprocess, "run",
        lambda *a, **k: type("P", (), {"stdout": "The httpx command line client could not run", "stderr": ""})(),
    )
    status = doctor.tool_status("httpx", "projectdiscovery", optional=False)
    assert status["ok"] is False
    assert "is not httpx" in status["note"]


def test_the_real_binary_passes_with_a_banner_before_the_version(monkeypatch):
    monkeypatch.setattr(doctor.shutil, "which", lambda name: "/tmp/pd/bin/katana")
    banner = ("  __  __\n [INF] Current Version: v1.9.0\n"
              " katana is a next-generation crawling and spidering framework.\n"
              " https://github.com/projectdiscovery/katana\n")
    monkeypatch.setattr(
        doctor.subprocess, "run",
        lambda *a, **k: type("P", (), {"stdout": banner, "stderr": ""})(),
    )
    status = doctor.tool_status("katana", "projectdiscovery", optional=False)
    assert status["ok"] is True
    assert status["version"] == "1.9.0"


def test_check_config_parses_a_real_config_file(tmp_path):
    from zer0x.config import ToolConfig

    path = tmp_path / "config.json"
    path.write_text(json.dumps(ToolConfig().template()), encoding="utf-8")
    result = doctor.check_config(path)
    assert result["ok"] is True


def test_check_config_reports_a_missing_file_as_defaults(tmp_path):
    result = doctor.check_config(tmp_path / "absent.json")
    assert result["ok"] is True


def test_doctor_offline_counts_zero_probes(tmp_path):
    report = doctor.run_doctor(api_config=str(tmp_path / "nope.yaml"),
                               config=str(tmp_path / "nope.json"), probe=False)
    assert report["probe_calls"] == 0
    assert any("probes" in line for line in doctor.render(report))
