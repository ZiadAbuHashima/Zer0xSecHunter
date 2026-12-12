"""The command line, exercised the way the operator will use it.

Every subcommand is run as a real process, with real arguments, and the exit
code and the output are checked. A flag that exists and does nothing shows up
here as an assertion about its effect, not as a line in `--help`.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def run_cli(*args, cwd=None, env=None, timeout=120):
    environment = dict(os.environ)
    environment["PYTHONPATH"] = str(ROOT)
    environment.setdefault("ZER0X_TOKENIZER", "heuristic")
    environment.update(env or {})
    return subprocess.run(
        [sys.executable, "-m", "zer0x", *args],
        capture_output=True,
        text=True,
        cwd=str(cwd or ROOT),
        env=environment,
        timeout=timeout,
    )


# -- the surface ------------------------------------------------------------ #


@pytest.mark.parametrize(
    "command",
    ["export", "summary", "scan-js", "crawl-plan", "config-check", "run", "self-test", "report", "config-init"],
)
def test_every_subcommand_has_help(command):
    result = run_cli(command, "--help")
    assert result.returncode == 0, result.stderr
    assert "usage:" in result.stdout


def test_no_arguments_is_a_usage_error():
    result = run_cli()
    assert result.returncode == 2
    assert "usage:" in result.stderr


def test_an_unknown_subcommand_is_a_usage_error():
    result = run_cli("frobnicate")
    assert result.returncode == 2


def test_run_requires_a_target_flag():
    result = run_cli("run", "--no-ai")
    assert result.returncode == 2
    assert "-d" in result.stderr and "-s" in result.stderr


def test_run_refuses_two_target_flags():
    result = run_cli("run", "-d", "example.com", "-s", "example.com", "--no-ai")
    assert result.returncode == 2
    assert "exactly one" in result.stderr


# -- config-init and config-check ------------------------------------------- #


def test_config_init_writes_both_templates(tmp_path):
    result = run_cli("config-init", "-o", str(tmp_path / "config.json"), "--api-out", str(tmp_path / "config.yaml"))
    assert result.returncode == 0, result.stderr
    tool_config = json.loads((tmp_path / "config.json").read_text(encoding="utf-8"))
    assert set(tool_config) == {"wordlists", "kiterunner", "auth", "nmap", "portscan", "tools", "_hints"}
    assert tool_config["kiterunner"]["enabled"] is False
    assert tool_config["auth"] == {
        "authorization": "",
        "cookie": "",
        "_comment": (
            "Optional, only for authorised targets: the Authorization and/or "
            "Cookie header sent on every crawl request so authenticated areas "
            "are crawled. Values are never stored in run.db and never printed "
            "in full (masked in reports). Leave both empty for unauthenticated runs."
        ),
    }
    api_config = (tmp_path / "config.yaml").read_text(encoding="utf-8")
    assert "api_key" in api_config and "model" in api_config


def test_config_check_reports_missing_pieces_and_exits_nonzero(tmp_path):
    result = run_cli("config-check", "--api-config", str(tmp_path / "absent.yaml"), cwd=tmp_path)
    assert result.returncode == 1
    assert "MISSING" in result.stdout
    assert "kiterunner dir" in result.stdout


def test_config_check_with_a_key_still_reports_the_wordlists(tmp_path):
    (tmp_path / "config.yaml").write_text("api_key: test-key-0123456789\nmodel: gemini-3.5-flash-lite\n", encoding="utf-8")
    result = run_cli("config-check", "--api-config", str(tmp_path / "config.yaml"), cwd=tmp_path)
    assert result.returncode == 1  # no SecLists on this machine, and it says so
    assert "api: " in result.stdout
    assert "seclists_root" in result.stdout


# -- scan-js ---------------------------------------------------------------- #


def test_scan_js_finds_a_key_and_shows_it_by_default(tmp_path):
    target = tmp_path / "bundle.js"
    target.write_text('var k = "' + "AK" + "IAQZ7XK2LMN4P3RTUV" + '"; var url = "postgres://u:p@db.example/x";\n', encoding="utf-8")
    plain = run_cli("scan-js", str(target))
    assert plain.returncode == 0, plain.stderr
    assert "hits" in plain.stdout
    assert "…" not in plain.stdout

    masked = run_cli("scan-js", str(target), "--mask")
    assert masked.returncode == 0, masked.stderr
    assert "AKIA" not in masked.stdout.replace("AKIA…", "")


def test_scan_js_on_a_missing_file_is_a_clean_error(tmp_path):
    result = run_cli("scan-js", str(tmp_path / "nope.js"))
    assert result.returncode == 1
    assert "zer0x:" in result.stderr
    assert "Traceback" not in result.stderr


# -- the pipeline, through the CLI ------------------------------------------ #


@pytest.fixture(scope="module")
def finished_run(tmp_path_factory):
    out = tmp_path_factory.mktemp("selftest")
    result = run_cli("self-test", "--out", str(out), "--quiet", timeout=180)
    assert result.returncode == 0, result.stderr
    return out


def test_self_test_writes_a_report_and_a_payload(finished_run):
    assert list(finished_run.glob("run/report-*.md"))
    payload = json.loads(next(finished_run.glob("run/report-*.json")).read_text(encoding="utf-8"))
    assert payload["totals"]["hosts"] >= 1
    assert payload["coverage"]["ai_used"] is True
    assert payload["coverage"]["ai_calls"] >= 1
    assert payload["coverage"]["ai_tokens"] > 0
    assert payload["coverage"]["ai_token_counter"]


def test_every_read_command_works_on_a_finished_run(finished_run):
    db = next(finished_run.glob("run/run.db"))
    summary = run_cli("summary", str(db))
    assert summary.returncode == 0, summary.stderr
    assert "alive" in summary.stdout

    plan = run_cli("crawl-plan", str(db))
    assert plan.returncode == 0, plan.stderr
    assert "cap=" in plan.stdout

    exported = run_cli("export", str(db), "-o", str(finished_run / "export.json"))
    assert exported.returncode == 0, exported.stderr
    data = json.loads((finished_run / "export.json").read_text(encoding="utf-8"))
    assert "hosts" in data

    rebuilt = run_cli("report", str(db), "-o", str(finished_run / "rebuilt"))
    assert rebuilt.returncode == 0, rebuilt.stderr
    assert list((finished_run / "rebuilt").glob("report-*.md"))


def test_a_missing_run_database_is_a_clean_error(tmp_path):
    result = run_cli("summary", str(tmp_path / "absent.db"))
    assert result.returncode == 1
    assert "zer0x:" in result.stderr
    assert "Traceback" not in result.stderr


def test_export_can_mask_secrets(finished_run):
    db = next(finished_run.glob("run/run.db"))
    result = run_cli("export", str(db), "-o", str(finished_run / "masked.json"), "--mask-secrets")
    assert result.returncode == 0, result.stderr
    text = (finished_run / "masked.json").read_text(encoding="utf-8")
    assert "fixture_pass_9f2" not in text


# -- the run command -------------------------------------------------------- #


def test_run_refuses_a_loopback_target(tmp_path):
    """The scope gate refuses private addresses, and the CLI says so cleanly."""
    result = run_cli(
        "run",
        "-d", "127.0.0.1:9",
        "--out", str(tmp_path / "run1"),
        "--no-ai",
        "--yes",
    )
    assert result.returncode == 1
    assert "private_address" in result.stderr
    assert "Traceback" not in result.stderr


def test_the_run_command_wires_the_target_and_the_checkpoint(monkeypatch, tmp_path):
    import zer0x.__main__ as cli
    import zer0x.runner as runner_mod
    from zer0x.runner import AutoCheckpoint, ManualCheckpoint, OfflineAiClient
    from zer0x.state import RunState

    captured = {}

    def fake_run_pipeline(config, **kwargs):
        captured["config"] = config
        captured.update(kwargs)
        return RunState(authorization=config.authorization, scope=config.scope), None

    monkeypatch.setattr(runner_mod, "run_pipeline", fake_run_pipeline)

    def call(*extra):
        return cli.main(
            [
                "run",
                "-s", "example.com",
                "--domain", "api.example.com",
                "--out", str(tmp_path / "run"),
                "--no-ai",
                *extra,
            ]
        )

    assert call("--yes") == 0
    config = captured["config"]
    assert config.apex == "example.com"
    assert config.scope.scope_only is False
    assert "example.com" in config.authorization.scope_text
    assert config.scope.max_hosts == 200
    assert "api.example.com" in config.scope.allowed_domains
    assert isinstance(captured["checkpoint"], AutoCheckpoint)
    assert isinstance(captured["ai"], OfflineAiClient)

    assert call() == 0
    assert isinstance(captured["checkpoint"], ManualCheckpoint)


def test_domain_only_sets_scope_only(monkeypatch, tmp_path):
    import zer0x.__main__ as cli
    import zer0x.runner as runner_mod
    from zer0x.state import RunState

    captured = {}

    def fake_run_pipeline(config, **kwargs):
        captured["config"] = config
        return RunState(authorization=config.authorization, scope=config.scope), None

    monkeypatch.setattr(runner_mod, "run_pipeline", fake_run_pipeline)
    assert cli.main(["run", "-d", "example.com", "--out", str(tmp_path / "run"), "--no-ai", "--yes"]) == 0
    assert captured["config"].scope.scope_only is True
    assert captured["config"].apex == "example.com"
    # The deprecated --apex alias means the same as -d.
    assert cli.main(["run", "--apex", "example.com", "--out", str(tmp_path / "run2"), "--no-ai", "--yes"]) == 0
    assert captured["config"].scope.scope_only is True


def test_a_missing_api_config_does_not_stop_a_run(monkeypatch, tmp_path):
    import zer0x.__main__ as cli
    import zer0x.runner as runner_mod
    from zer0x.runner import OfflineAiClient
    from zer0x.state import RunState

    captured = {}

    def fake_run_pipeline(config, **kwargs):
        captured.update(kwargs)
        return RunState(authorization=config.authorization, scope=config.scope), None

    monkeypatch.setattr(runner_mod, "run_pipeline", fake_run_pipeline)
    code = cli.main(
        [
            "run",
            "-d", "example.com",
            "--config", str(tmp_path / "absent.yaml"),
            "--out", str(tmp_path / "run"),
            "--yes",
        ]
    )
    assert code == 0
    assert isinstance(captured["ai"], OfflineAiClient)


def test_run_prints_the_authorization_reminder(monkeypatch, tmp_path, capsys):
    import zer0x.__main__ as cli
    import zer0x.runner as runner_mod
    from zer0x.state import RunState

    def fake_run_pipeline(config, **kwargs):
        return RunState(authorization=config.authorization, scope=config.scope), None

    monkeypatch.setattr(runner_mod, "run_pipeline", fake_run_pipeline)
    assert cli.main(["run", "-d", "example.com", "--out", str(tmp_path / "run"), "--no-ai", "--yes"]) == 0
    assert "authorised to test" in capsys.readouterr().out
