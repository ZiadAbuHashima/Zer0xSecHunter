"""Per-stage manifest: what ran, on what, and how complete it was.

Adopted from the established recon tools (reconFTW checkpoint markers +
report.json, Osmedeus run/step records, katana stats/error log; see
QA.md "Research adoption"): a stage result is not just a count. The
manifest records, per stage, the tools actually invoked (name, version,
redacted command, exit code), counts in/out, and a completeness verdict
- complete | partial | truncated | skipped | failed - with the reason.
Headline counts are presented as "X of Y checked" wherever the stage
has a meaningful denominator, so partial results are never read as
complete and a fast-but-incomplete stage cannot masquerade as success.

Nothing here decides anything: it records what the stages already did.
Commands are redacted before they are stored - auth headers and
key-shaped values never reach run.db or the report.
"""

from __future__ import annotations

import inspect
import re
import shlex
from pathlib import Path

#: Note markers that mean the stage did not check everything it was
#: given. Truncation (a cap fired) outranks partial (a fallback ran).
_TRUNCATED_MARKERS = ("truncated", "output cap", "cap reached", "capped at")
_PARTIAL_MARKERS = (
    "did not run", "timed out", "incomplete", "not checked", "unchecked",
    "only the apex", "falling back", "fallback", "host skipped",
    "no fetcher", "not installed", "excluded", "refused by the scope gate",
)

_SECRET_VALUE_RE = re.compile(
    r"(?i)(authorization|cookie|api[-_ ]?key|token|secret|password)\s*[:=]\s*\S+"
)
_KEY_SHAPED_RE = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{8,}|AIza[A-Za-z0-9_-]{10,}|ghp_[A-Za-z0-9]{10,})\b")


def redact_command(argv) -> str:
    """One command line, safe to store: header values and keys masked.

    Auth headers reach katana as `-H "Name: value"` arguments (visible
    in the local process list while it runs); they must not also land
    in run.db / report.json. The header NAME is kept - which headers
    were sent is a coverage fact - the value is not.
    """
    parts: list[str] = []
    args = [str(a) for a in (argv or [])]
    index = 0
    while index < len(args):
        arg = args[index]
        if arg in ("-H", "--header") and index + 1 < len(args):
            name = args[index + 1].split(":", 1)[0].strip() or "header"
            parts.append(f"{arg} {name}: <redacted>")
            index += 2
            continue
        arg = _SECRET_VALUE_RE.sub(lambda m: f"{m.group(1)}: <redacted>", arg)
        arg = _KEY_SHAPED_RE.sub("<redacted>", arg)
        parts.append(arg)
        index += 1
    if parts:
        # Binary as its bare name: the full path is machine-local noise,
        # the name (e.g. httpz) is the fact worth recording.
        parts[0] = Path(parts[0]).name or parts[0]
    return shlex.join(parts)


def snapshot_counts(state) -> dict[str, int]:
    """Collection sizes at a point in the run (manifest counts in/out)."""
    return {
        "hosts": len(getattr(state, "hosts", {}) or {}),
        "pages": len(getattr(state, "pages", {}) or {}),
        "endpoints": len(getattr(state, "endpoints", {}) or {}),
        "findings": len(getattr(state, "findings", []) or []),
        "secrets": len(getattr(state, "secrets", []) or []),
        "js_assets": len(getattr(state, "js_assets", {}) or {}),
        "files": len(getattr(state, "files", {}) or {}),
        "api_surfaces": len(getattr(state, "api_surfaces", {}) or {}),
        "security_checks": len(getattr(state, "security_checks", []) or []),
    }


def completeness(status: str, notes, error: str = "") -> tuple[str, str]:
    """(verdict, reason) for one stage run.

    complete | partial | truncated | skipped | failed. The reason is
    the first note that proves the verdict, so the report can quote it
    instead of asking the operator to trust a label.
    """
    status = str(status or "").lower()
    if status == "skipped":
        return "skipped", (notes[0] if notes else "skipped by operator")
    if status in ("failed", "budget_exhausted"):
        return "failed", error or (notes[0] if notes else status)
    lowered = [(note, note.lower()) for note in (notes or [])]
    for note, low in lowered:
        if any(marker in low for marker in _TRUNCATED_MARKERS):
            return "truncated", note
    for note, low in lowered:
        # "0 excluded" is a complete stage saying so, not a partial one.
        if "0 excluded" in low:
            low = low.replace("0 excluded", "")
        if any(marker in low for marker in _PARTIAL_MARKERS):
            return "partial", note
    if status == "running":
        return "partial", "stage still running when this was recorded"
    return "complete", ""


def checked_summary(stage: str, *, input_count: int, output_count: int,
                    summary: str = "") -> str:
    """'X of Y checked' where the stage has a real denominator.

    The stage's own summary wins when it already says it (liveness:
    "2 alive, 7 wildcard_suspect of 9 checked"). Host-funnel stages
    (wildcard/resolve/liveness/portscan) check hosts, so hosts-in is
    the denominator; for the rest a fabricated ratio would be worse
    than none, so only the counts are recorded.
    """
    if summary and "checked" in summary:
        return summary
    if stage in ("wildcard", "resolve", "liveness", "portscan") and input_count:
        return f"{output_count} of {input_count} hosts checked"
    return ""


class RecordingToolRunner:
    """Wraps the real tool runner and records every invocation.

    The record lands on `ctx.tool_invocations`; PipelineRunner slices
    it per stage into the manifest. Only kwargs the wrapped runner
    actually accepts are forwarded, so test fakes with narrower
    signatures keep working exactly as before.
    """

    def __init__(self, inner, invocations: list, versions: dict | None = None):
        self.inner = inner
        self.invocations = invocations
        self.versions = versions or {}

    def run(self, argv, *, host=None, timeout_s=120.0, group=None,
            max_output_bytes=None, progress_callback=None,
            stall_timeout_s=None):
        kwargs = {"host": host, "timeout_s": timeout_s, "group": group,
                  "max_output_bytes": max_output_bytes,
                  "progress_callback": progress_callback,
                  "stall_timeout_s": stall_timeout_s}
        try:
            params = inspect.signature(self.inner.run).parameters
            if not any(p.kind is inspect.Parameter.VAR_KEYWORD
                       for p in params.values()):
                # timeout_s=None is meaningful ("no deadline", crawl):
                # stripping it re-applied the runner's 300s default and
                # clock-truncated a 16k-URL crawl at 300s. Forward it.
                kwargs = {k: v for k, v in kwargs.items()
                          if k in params and (v is not None or k == "timeout_s")}
        except (TypeError, ValueError):
            kwargs = {k: v for k, v in kwargs.items()
                      if v is not None or k == "timeout_s"}
        result = self.inner.run(list(argv), **kwargs)
        from .toolpaths import logical_name

        binary = str(argv[0]) if argv else ""
        tool = logical_name(binary) if binary else ""
        self.invocations.append({
            "tool": tool,
            "binary": Path(binary).name if binary else "",
            "version": self.versions.get(tool, ""),
            "command": redact_command(argv),
            "exit_code": int(getattr(result, "exit_code", 0) or 0),
            "duration_s": round(float(getattr(result, "duration_s", 0.0) or 0.0), 3),
            "truncated": bool(getattr(result, "truncated", False)),
            "host": host or "",
        })
        return result

    def __getattr__(self, name):
        return getattr(self.inner, name)
