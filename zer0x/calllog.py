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


def summarise(rows: list[dict], *, today: str | None = None) -> dict:
    """Counts the operator can check: calls, failures, tokens, per kind."""
    day = today or datetime.now(timezone.utc).date().isoformat()
    by_kind: dict[str, int] = {}
    by_status: dict[str, int] = {}
    by_model: dict[str, int] = {}
    prompt = provider = 0
    cached = thoughts = 0
    latency_ms = 0.0
    todays = 0
    for row in rows:
        kind = str(row.get("kind") or "unknown")
        status = str(row.get("status") or "unknown")
        model = str(row.get("model") or "unknown")
        by_kind[kind] = by_kind.get(kind, 0) + 1
        by_status[status] = by_status.get(status, 0) + 1
        by_model[model] = by_model.get(model, 0) + 1
        prompt += int(row.get("prompt_tokens") or 0)
        provider += int(row.get("provider_tokens") or 0)
        cached += int(row.get("cached_tokens") or 0)
        thoughts += int(row.get("thoughts_tokens") or 0)
        latency_ms += float(row.get("latency_ms") or 0)
        if str(row.get("ts") or "").startswith(day):
            todays += 1
    return {
        "calls": len(rows),
        "calls_today": todays,
        "by_kind": dict(sorted(by_kind.items())),
        "by_status": dict(sorted(by_status.items())),
        "by_model": dict(sorted(by_model.items())),
        "prompt_tokens": prompt,
        "provider_tokens": provider,
        "cached_tokens": cached,
        "thoughts_tokens": thoughts,
        "latency_ms": round(latency_ms, 1),
        "first": rows[0].get("ts") if rows else "",
        "last": rows[-1].get("ts") if rows else "",
    }
