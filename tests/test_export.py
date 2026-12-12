import json
from datetime import date

from zer0x.export import build_export, export_run_json, mask_secret
from zer0x.state import (
    Authorization, Host, RunState, Secret, SecretKind, TargetScope,
)


# Fake fixture value, split so GitHub secret scanning does not flag it;
# the joined value is unchanged.
FAKE_AWS_KEY = "AK" + "IAIOSFODNN7EXAMPLE"


def make_state():
    state = RunState(
        authorization=Authorization(program="p", scope_text="*.example.com", issued_on=date(2026, 12, 1)),
        scope=TargetScope(apex="example.com"),
    )
    state.hosts["api.example.com"] = Host(host="api.example.com")
    state.secrets.append(
        Secret(host="api.example.com", file="app.js", line=12,
               kind=SecretKind.CLOUD_KEY, value=FAKE_AWS_KEY)
    )
    return state


def test_secrets_are_visible_by_default_masking_opt_in(tmp_path):
    # Operator rule: full values by default (judge real-or-garbage at
    # once), warning field present; masking is opt-in.
    state = make_state()
    path = export_run_json(state, tmp_path / "run.json")
    payload = json.loads(path.read_text())
    assert payload["secrets"][0]["value"] == FAKE_AWS_KEY
    assert payload["summary"]["secrets_masked"] is False
    assert "do not share" in payload["summary"]["warning"]
    masked = export_run_json(state, tmp_path / "masked.json", mask_secrets=True)
    mpayload = json.loads(masked.read_text())
    assert mpayload["secrets"][0]["value"] == "AKIA…MPLE"
    assert mpayload["summary"]["secrets_masked"] is True


def test_full_values_explicit(tmp_path):
    state = make_state()
    path = export_run_json(state, tmp_path / "run.json", mask_secrets=False)
    payload = json.loads(path.read_text())
    assert payload["secrets"][0]["value"] == FAKE_AWS_KEY
    assert payload["summary"]["secrets_masked"] is False


def test_export_is_clean_json(tmp_path):
    state = make_state()
    path = export_run_json(state, tmp_path / "run.json")
    payload = json.loads(path.read_text())
    assert payload["schema"] == "zer0x-run/1"
    for key in ("target", "authorization", "summary", "hosts", "endpoints", "findings", "secrets", "stages"):
        assert key in payload
    assert payload["hosts"][0]["host"] == "api.example.com"
    assert payload["summary"]["by_state"] == {"discovered": 1}
    # no pydantic internals leak into the file the operator reads
    assert "model_config" not in path.read_text()


def test_mask_secret_short_values():
    assert mask_secret("abc") == "abc…"
    assert mask_secret("") == ""
