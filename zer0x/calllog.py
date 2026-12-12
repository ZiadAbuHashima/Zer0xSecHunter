"""An append-only log of every model call, written by the client itself.

The point is a number the operator can open and audit. Reconstructing "how many
calls did this key make today" from saved run files is guesswork; one JSON line
per call is not. Nothing here ever holds the key or a prompt: kind, model,
counts, status and the run it belonged to.

A logging failure never breaks a run: this is bookkeeping, not the scan.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

#: One file per user, next to the run directories. ZER0X_CALL_LOG overrides it.
DEFAULT_LOG_PATH = Path.home() / ".zer0x" / "model-calls.jsonl"


def log_path() -> Path:
    override = os.environ.get("ZER0X_CALL_LOG")
    return Path(override) if override else DEFAULT_LOG_PATH


def record(entry: dict, *, path: str | Path | None = None) -> bool:
    """Append one call record. Returns False when it could not be written."""
    row = dict(entry)
    row.setdefault("ts", datetime.now(timezone.utc).isoformat(timespec="seconds"))
    target = Path(path) if path else log_path()
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
        return True
    except Exception:
        return False


def read(path: str | Path | None = None) -> list[dict]:
    """Every record in the log, oldest first. A malformed line is skipped."""
    target = Path(path) if path else log_path()
    rows: list[dict] = []
    if not target.exists():
        return rows
    try:
        for line in target.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict):
                rows.append(row)
    except OSError:
        return rows
    return rows


def _int(row: dict, *keys: str) -> int:
    for key in keys:
        value = row.get(key)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    return 0


def summarise(rows: list[dict], *, today: str | None = None) -> dict:
    """Counts the operator can check: calls, failures, tokens, per kind.

    Unified accounting (phase-3 point 18): every row is one model call
    with purpose/kinds/stage/model; provider-reported token totals are
    summed apart from local estimates, never blended into one number
    that looks measured. Legacy rows (prompt_tokens/provider_tokens
    only) still summarise, as estimates/provider-prompt respectively.
    """
    day = today or datetime.now(timezone.utc).date().isoformat()
    by_kind: dict[str, int] = {}
    by_status: dict[str, int] = {}
    by_model: dict[str, int] = {}
    by_purpose: dict[str, int] = {}
    by_stage: dict[str, int] = {}
    prompt = provider = 0
    cached = thoughts = 0
    latency_ms = 0.0
    todays = 0
    totals = {
        "input_tokens_estimated": 0,
        "output_tokens_estimated": 0,
        "total_tokens_estimated": 0,
        "input_tokens_provider": 0,
        "output_tokens_provider": 0,
        "total_tokens_provider": 0,
        "charged_tokens": 0,
        "provider_calls": 0,
        "estimated_only_calls": 0,
        "generate_calls": 0,
        "count_token_calls": 0,
    }
    for row in rows:
        kind = str(row.get("kind") or "unknown")
        status = str(row.get("status") or "unknown")
        model = str(row.get("model") or "unknown")
        purpose = str(row.get("purpose") or kind)
        stage = str(row.get("stage") or "")
        by_kind[kind] = by_kind.get(kind, 0) + 1
        by_status[status] = by_status.get(status, 0) + 1
        by_model[model] = by_model.get(model, 0) + 1
        by_purpose[purpose] = by_purpose.get(purpose, 0) + 1
        if stage:
            by_stage[stage] = by_stage.get(stage, 0) + 1
        prompt += int(row.get("prompt_tokens") or 0)
        provider += _int(row, "provider_tokens", "input_tokens_provider",
                         "prompt_tokens_provider")
        cached += int(row.get("cached_tokens") or 0)
        thoughts += int(row.get("thoughts_tokens") or 0)
        latency_ms += float(row.get("latency_ms") or 0)
        if str(row.get("ts") or "").startswith(day):
            todays += 1
        totals["input_tokens_estimated"] += _int(
            row, "input_tokens_estimated", "prompt_tokens")
        totals["output_tokens_estimated"] += _int(
            row, "output_tokens_estimated", "output_tokens_counted")
        total_est = _int(row, "total_tokens_estimated")
        if not total_est:
            total_est = (_int(row, "input_tokens_estimated", "prompt_tokens")
                         + _int(row, "output_tokens_estimated",
                                "output_tokens_counted"))
        totals["total_tokens_estimated"] += total_est
        totals["input_tokens_provider"] += _int(
            row, "input_tokens_provider", "prompt_tokens_provider",
            "provider_tokens")
        totals["output_tokens_provider"] += _int(row, "output_tokens_provider")
        totals["total_tokens_provider"] += _int(row, "total_tokens_provider")
        charged = _int(row, "charged_tokens")
        if not charged and purpose != "count_tokens":
            charged = (_int(row, "input_tokens_estimated", "prompt_tokens")
                       + _int(row, "output_reserve_tokens", "output_cap"))
        totals["charged_tokens"] += charged
        if row.get("tokens_source") == "provider" or _int(
                row, "total_tokens_provider", "input_tokens_provider",
                "prompt_tokens_provider", "provider_tokens"):
            totals["provider_calls"] += 1
        else:
            totals["estimated_only_calls"] += 1
        if purpose == "count_tokens":
            totals["count_token_calls"] += 1
        else:
            totals["generate_calls"] += 1
    return {
        "calls": len(rows),
        "calls_today": todays,
        "by_kind": dict(sorted(by_kind.items())),
        "by_status": dict(sorted(by_status.items())),
        "by_model": dict(sorted(by_model.items())),
        "by_purpose": dict(sorted(by_purpose.items())),
        "by_stage": dict(sorted(by_stage.items())),
        "prompt_tokens": prompt,
        "provider_tokens": provider,
        "cached_tokens": cached,
        "thoughts_tokens": thoughts,
        "latency_ms": round(latency_ms, 1),
        "first": rows[0].get("ts") if rows else "",
        "last": rows[-1].get("ts") if rows else "",
        **totals,
    }
