"""Persistent cache for model decisions, so a re-run does not re-pay.

A decision is cached on (model, schema, decision kind, item, packet hash):
the same question about the same evidence, asked of the same model under
the same answer schema, gets the same answer, in this run and in later
runs against the same target. The model is part of the key on purpose: a
Flash-Lite answer is not a Flash answer, and a key that ignores the model
would reuse one for the other. A cache hit costs no model call and no
tokens, and the run log says so (`ai_cached` events).

What is cached is only the model's answer object (an action from the closed
set, plus a version string or group label). Packets are already redacted
before they are built (`ai.build_packet` strips bodies, headers, secret
values and long tokens), and answers never contain a secret value, so the
cache file holds no credentials. It lives next to the run (`ai-cache.json`)
and is gitignored. Delete it to force fresh answers, or pass `--no-ai-cache`.

Only an answer that was actually applied is stored (see
`decide.run_requests`): an answer the closed action set refused is not a
decision worth reusing. Keys from an older cache format simply miss —
the file is a cache, not a record.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

#: The answer schema version. Bump it when an answer's shape changes, so
#: answers cached under the old shape are never reused as if they were new.
SCHEMA_VERSION = "v2"  # v2: answers echo item_id/index/evidence_ids (point 12)


def cache_key(kind: str, item: str, packet: dict, *, model: str = "", schema: str = SCHEMA_VERSION) -> str:
    """Stable key: kind + item + a hash of model + schema + the packet sent.

    The packet is normalised before hashing (`sort_keys`, and `build_packet`
    already dedups and redacts), so the same question hashes the same way
    in every run. `model` defaults to "" for callers that do not know it —
    those callers get the old behaviour of one key per question — but
    `decide.run_requests` always passes the model that will answer.
    """
    blob = json.dumps(
        {"model": model, "schema": schema, "packet": packet},
        ensure_ascii=False, sort_keys=True, default=str,
    )
    digest = hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]
    return f"{kind}::{item}::{digest}"


class AiCache:
    """A small JSON file cache. Failures are silent: a cache that cannot be
    read or written is treated as empty, never as a reason to stop a run."""

    def __init__(self, path: str | Path | None) -> None:
        self.path = Path(path) if path else None
        self.enabled = self.path is not None
        self._data: dict[str, dict] = {}
        self.hits = 0
        self.misses = 0
        #: The model whose answers this cache holds. Set by the runner
        #: (`runner.run_pipeline`) so `decide` can key on it.
        self.model = ""
        if self.path is not None:
            try:
                if self.path.is_file():
                    loaded = json.loads(self.path.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        self._data = {k: v for k, v in loaded.items() if isinstance(v, dict)}
            except Exception:
                self._data = {}

    def get(self, key: str) -> dict | None:
        answer = self._data.get(key)
        if answer is None:
            self.misses += 1
            return None
        self.hits += 1
        return dict(answer)

    def put(self, key: str, answer: dict) -> None:
        if not self.enabled or not answer:
            return
        self._data[key] = dict(answer)
        self.save()

    def save(self) -> None:
        if not self.enabled or self.path is None:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self._data, ensure_ascii=False, indent=1), encoding="utf-8")
            from .perms import secure_file

            secure_file(tmp)
            tmp.replace(self.path)
            secure_file(self.path)
        except Exception:
            pass
