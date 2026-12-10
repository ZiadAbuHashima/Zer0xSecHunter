"""Keep the test suite out of the operator's real model-call log."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _isolated_call_log(tmp_path, monkeypatch):
    monkeypatch.setenv("ZER0X_CALL_LOG", str(tmp_path / "model-calls.jsonl"))
