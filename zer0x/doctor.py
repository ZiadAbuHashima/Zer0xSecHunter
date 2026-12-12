"""`zer0x doctor`: is this install able to run, and what exactly will it spend?

Four questions, in the order they cost an operator time:

1. Is the key there, and does the model in the config actually answer? A retired
   model name answers 404 on every decision, and finding that out on the first
   decision of a real engagement is the wrong moment.
2. Are the external tools the real ones? `httpx` on PATH can be the Python
   library's CLI stub, which passes a `which` check and then fails.
3. Is the config readable, and what is it about to do?
4. What has this key actually spent? Answered from the append-only call log
   rather than from memory.

Nothing here prints the key or a prompt.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

#: tool -> identity word for the table. Verification is per-tool in
#: toolpaths._verified: subfinder's real -version banner does not say
#: "projectdiscovery", so it is accepted by name+semver; httpx is not
#: (Python httpx must stay rejected). A binary with the right name and
#: the wrong identity is worse than a missing one.
TOOLS: dict[str, tuple[str, bool]] = {
    # tool: (word its own -version output must contain, optional?)
    "httpx": ("projectdiscovery", False),
    "katana": ("projectdiscovery", False),
    "subfinder": ("projectdiscovery", True),
    "dnsx": ("projectdiscovery", True),
    "naabu": ("projectdiscovery", True),
    "nmap": ("nmap", True),
}

VERSION_RE = re.compile(r"v?(\d+\.\d+\.\d+[\w.\-]*)")


def tool_status(name: str, expected: str, optional: bool = False, override: str = "") -> dict:
    """Present, and the right binary. A same-named stranger is a hard failure.

    Alternative names are tried (httpxz, httpx-pd, ...) and every candidate
    is verified by its -version output; a config override wins and is
    verified the same way. See toolpaths.py.
    """
    from .toolpaths import resolve_tool

    status = resolve_tool(name, override, which=shutil.which, runner=subprocess.run)
    if status["missing"] and not override:
        note = status["note"]
        note += " (optional: the run falls back)" if optional else ": install it before a real run"
        status = {**status, "note": note}
    return {**status, "ok": bool(status["ok"] or (optional and status["missing"])),
            "optional": optional}


def check_tools(overrides: dict | None = None) -> list[dict]:
    overrides = overrides or {}
    return [tool_status(name, expected, optional, str(overrides.get(name, "") or ""))
            for name, (expected, optional) in TOOLS.items()]


INSTALL_HINTS: dict[str, str] = {
    # ProjectDiscovery tools are Go binaries; nmap comes from the OS.
    "httpx": "go install github.com/projectdiscovery/httpx/cmd/httpx@latest",
    "katana": "go install github.com/projectdiscovery/katana/cmd/katana@latest",
    "subfinder": "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    "dnsx": "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
    "naabu": "go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",
    "nmap": "sudo apt install nmap   (macOS: brew install nmap)",
}


def check_api(config_path: str | Path, *, probe: bool = True) -> dict:
    """The key loads, and the configured model answers. Names a working model if not.

    `probe_calls` counts every generateContent call this check made (each is
    a 4-output-token probe): 1 when the configured model answers, 1 + up to
    2 model-recommendation probes when it does not. They are not run
    decisions, so they do not spend a run's budget, but each is recorded
    in the call log (purpose=probe) so the spend is auditable. One
    `countTokens` call (free, outside the inference quota, recorded
    charged 0) is made when the probe answers, so the local counter can
    be checked against the provider's own count.
    """
    from .ai import MODEL_CLASSIFY, MODEL_SYNTHESIS, RETIRED_MODELS
    from .apikey import ApiKeyError, load_api_config
    from .runner import _post_json, recommend_model

    try:
        config = load_api_config(config_path)
    except ApiKeyError as exc:
        return {"ok": False, "model": "", "working": "", "note": str(exc), "probe_calls": 0}
    out = {
        "ok": True,
        "model": config.model,
        "synthesis_model": config.synthesis_model or MODEL_SYNTHESIS,
        "retired": config.model in RETIRED_MODELS,
        "working": "",
        "note": "",
        "probe_calls": 0,
        "count_tokens": None,
    }
    if out["retired"]:
        out["note"] = (
            f"Model {config.model!r} was shut down by Google on 1 June 2026. "
            f"Set `model:` to {MODEL_CLASSIFY!r} in config.yaml."
        )
    if not probe:
        out["note"] = (out["note"] + " " if out["note"] else "") + "probe skipped"
        return out
    base = config.base_url or "https://generativelanguage.googleapis.com"
    #: Probes go through GeminiClient so each one lands in the usage
    #: accounting and call log (purpose=probe) instead of bypassing
    #: every count (phase-3 point 18). No extra calls are made.
    from .runner import GeminiClient

    client = GeminiClient(config, base_url=base, timeout_s=25.0)
    try:
        client.probe(purpose="probe")
        out["working"] = config.model
        out["probe_calls"] = 1
        provider = client.count_tokens("ok")
        if provider is not None:
            from . import tokens as tokencount

            out["count_tokens"] = {
                "provider": provider,
                "local": tokencount.count("ok"),
                "counter": tokencount.counter_name(),
            }
        out["usage"] = [dict(row) for row in client.usage]
        return out
    except Exception as exc:
        out["ok"] = False
        out["note"] = (out["note"] + " " if out["note"] else "") + str(exc)
        out["probe_calls"] = 1
    working, probes = recommend_model(
        base, config.key_header(), recorder=client._record_probe)
    out["usage"] = [dict(row) for row in client.usage]
    out["probe_calls"] += probes
    out["working"] = working
    if working:
        out["note"] = f"{out['note']}. A model this key answered with: {working}. Set `model:` to it."
    return out


def probe_limits(config_path: str | Path) -> dict:
    """What Google's own answer says about this key's allowance.

    The docs do not publish per-model free-tier RPM/RPD and the API sends no
    rate-limit headers, so nothing here is asserted from memory: a 429 carries a
    QuotaFailure (which names the tier and the limit) and a RetryInfo (how long
    until it resets), and those are what get reported.
    """
    import urllib.error
    import urllib.request

    from .apikey import ApiKeyError, load_api_config

    try:
        config = load_api_config(config_path)
    except ApiKeyError as exc:
        return {"known": False, "note": str(exc)}
    base = config.base_url or "https://generativelanguage.googleapis.com"
    body = json.dumps(
        {"contents": [{"parts": [{"text": "ok"}]}], "generationConfig": {"maxOutputTokens": 4}}
    ).encode("utf-8")
    request = urllib.request.Request(
        f"{base}/v1beta/models/{config.model}:generateContent",
        data=body, method="POST",
        headers={"Content-Type": "application/json", **config.key_header()},
    )
    def _record(status: str) -> None:
        # A real generateContent probe: record it like every other
        # model call (point 18), estimates labelled as estimates.
        from . import calllog
        from . import tokens as tokencount

        base = config.base_url or "https://generativelanguage.googleapis.com"
        if "generativelanguage.googleapis.com" not in base:
            return
        calllog.record({
            "kind": "probe", "kinds": [], "purpose": "probe", "stage": "",
            "model": config.model, "items": 0,
            "input_tokens_estimated": tokencount.count("ok"),
            "output_tokens_estimated": 0,
            "total_tokens_estimated": tokencount.count("ok"),
            "input_tokens_provider": None, "output_tokens_provider": None,
            "total_tokens_provider": None, "tokens_source": "estimate",
            "charged_tokens": tokencount.count("ok") + 4,
            "output_reserve_tokens": 4, "output_cap": 4,
            "prompt_tokens": tokencount.count("ok"), "provider_tokens": None,
            "status": status, "counter": tokencount.counter_name(),
        })

    try:
        with urllib.request.urlopen(request, timeout=25) as response:
            response.read()
        _record("ok")
        return {"known": True, "model": config.model, "status": 200, "tier": "", "retry_after_s": None,
                "note": "the model answers; Google publishes no per-model free-tier RPM/RPD in the docs "
                        "and sends no rate-limit headers, so the allowance is only visible in AI Studio"}
    except urllib.error.HTTPError as exc:
        _record(f"error:HTTP {exc.code}")
        payload = {}
        try:
            payload = json.loads(exc.read())
        except Exception:
            payload = {}
        error = payload.get("error", {}) if isinstance(payload, dict) else {}
        tier = ""
        limit_text = ""
        retry_after = None
        for detail in error.get("details", []) or []:
            text = json.dumps(detail)
            if "QuotaFailure" in text:
                for violation in detail.get("violations", []) or []:
                    description = str(violation.get("description") or "")
                    if "Free Tier" in description:
                        tier = "free"
                    elif "Tier" in description:
                        tier = description.split("Tier")[0].strip() or "paid"
                    limit_text = description or violation.get("quotaId", "")
            if "RetryInfo" in text:
                raw = str(detail.get("retryDelay") or "").rstrip("s")
                try:
                    retry_after = float(raw)
                except ValueError:
                    retry_after = None
        return {
            "known": True, "model": config.model, "status": exc.code, "tier": tier,
            "retry_after_s": retry_after,
            "note": limit_text or str(error.get("message") or "")[:200],
        }
    except Exception as exc:
        return {"known": False, "note": f"{type(exc).__name__}: {exc}"}


def preflight(client) -> dict:
    """Run this before the first decision call, not after it fails.

    The probe goes through the client's own accounting (`probe()` ->
    usage row + call log, purpose=preflight); a duck-typed client
    without one falls back to the direct call.
    """
    from . import tokens as tokencount
    from .runner import _post_json

    model = getattr(getattr(client, "config", None), "model", "")
    base = getattr(client, "base_url", "") or "https://generativelanguage.googleapis.com"
    try:
        probe = getattr(client, "probe", None)
        if callable(probe):
            probe(purpose="preflight")
        else:
            _post_json(
                f"{base}/v1beta/models/{model}:generateContent",
                {"contents": [{"parts": [{"text": "ok"}]}], "generationConfig": {"maxOutputTokens": 4}},
                timeout_s=25.0, headers=client.config.key_header(), retries=0,
            )
        out: dict = {"ok": True, "model": model, "note": ""}
        #: One free `countTokens` call on the same probe text, so the
        #: run can say whether the local counter agrees with the provider.
        count_tokens = getattr(client, "count_tokens", None)
        if callable(count_tokens):
            provider = count_tokens("ok")
            if provider is not None:
                out["count_tokens"] = {
                    "provider": provider,
                    "local": tokencount.count("ok"),
                    "counter": tokencount.counter_name(),
                }
        return out
    except Exception as exc:
        return {"ok": False, "model": model, "note": str(exc)}


def check_config(path: str | Path) -> dict:
    target = Path(path)
    if not target.exists():
        return {"path": str(target), "ok": True, "note": "no config file: the built-in defaults are in use"}
    try:
        from .config import ToolConfig

        ToolConfig.load(target)
        return {"path": str(target), "ok": True, "note": "config parsed"}
    except Exception as exc:
        return {"path": str(target), "ok": False, "note": f"{type(exc).__name__}: {exc}"}


def check_call_log() -> dict:
    from . import calllog

    rows = calllog.read()
    summary = calllog.summarise(rows)
    summary["path"] = str(calllog.log_path())
    return summary


def render(report: dict) -> list[str]:
    lines: list[str] = []
    api = report["api"]
    lines.append(f"model  : {api['model'] or '—'} → " + ("answers" if api["ok"] else "DOES NOT ANSWER"))
    if api.get("retired"):
        lines.append("         RETIRED: that model was shut down by Google on 1 June 2026 — "
                     "set `model:` to 'gemini-3.5-flash-lite' in config.yaml")
    if api.get("synthesis_model"):
        lines.append(f"         synthesis (explain only): {api['synthesis_model']}")
    if api.get("count_tokens"):
        counts = api["count_tokens"]
        lines.append(
            f"         countTokens: provider {counts['provider']} vs local "
            f"{counts['local']} ({counts['counter']}) on the probe text"
        )
    if not api["ok"] and api["note"]:
        lines.append(f"         {api['note']}")
    for tool in report["tools"]:
        if tool["ok"] and tool.get("missing"):
            mark = "skip"
        else:
            mark = "ok  " if tool["ok"] else "FAIL"
        where = ""
        if tool.get("path"):
            where = f" ({tool.get('binary') or tool['name']} at {tool['path']})"
        lines.append(f"{mark}   : {tool['name']:<10} {tool['version'] or '—'}{where}")
        if tool["note"]:
            lines.append(f"         {tool['note']}")
    config = report["config"]
    lines.append(f"config : {config['path']} → " + ("ok" if config["ok"] else "BROKEN"))
    if config["note"]:
        lines.append(f"         {config['note']}")
    probes = report.get("probe_calls", 0)
    lines.append(
        f"probes : {probes} model probe call(s) made by this check "
        "(4 output tokens each; recorded in the call log, not run decisions)"
    )
    for tool in report["tools"]:
        if tool.get("missing") and tool["name"] in INSTALL_HINTS:
            lines.append(f"         install {tool['name']:<10} {INSTALL_HINTS[tool['name']]}")
    log = report["call_log"]
    lines.append(
        f"calls  : {log['calls']} logged ({log['calls_today']} today) · "
        f"estimated total {log.get('total_tokens_estimated', log['prompt_tokens'])} · "
        f"provider total {log.get('total_tokens_provider', 0)} · "
        f"charged {log.get('charged_tokens', 0)} · {log['path']}"
    )
    limits = report.get("limits") or {}
    if limits.get("known"):
        state_text = "answers" if limits.get("status") == 200 else f"HTTP {limits.get('status')}"
        tier = f" · tier: {limits['tier']}" if limits.get("tier") else ""
        reset = (f" · resets in {limits['retry_after_s'] / 3600:.1f}h"
                 if limits.get("retry_after_s") else "")
        lines.append(f"limits : {state_text}{tier}{reset}")
        if limits.get("note"):
            lines.append(f"         {limits['note']}")
    for kind, count in log["by_kind"].items():
        lines.append(f"         {kind:<18} {count}")
    if log["by_status"]:
        lines.append("         status: " + ", ".join(f"{k}={v}" for k, v in log["by_status"].items()))
    problems = [line for line in lines if "FAIL" in line or "DOES NOT ANSWER" in line or "BROKEN" in line]
    lines.append("")
    lines.append("verdict: " + ("ready" if not problems else f"{len(problems)} problem(s) to fix above"))
    return lines


def run_doctor(*, api_config: str | Path = "config.yaml", config: str | Path = "config.json", probe: bool = True) -> dict:
    api = check_api(api_config, probe=probe)
    probe_calls = int(api.get("probe_calls", 0))
    # One probe call is enough when the model answers: a second call just to
    # learn the rate limit would spend allowance for information Google does
    # not publish anyway. The limits probe only runs when the first probe
    # failed, where a 429 body is the only source of tier/limit facts.
    if probe and not api["ok"]:
        limits = probe_limits(api_config)
        probe_calls += 1
    else:
        limits = {"known": False,
                  "note": "no second probe call was made: the model answers, and Google "
                          "publishes no per-model free-tier RPM/RPD — the allowance is "
                          "only visible in AI Studio"}
    overrides: dict = {}
    try:
        from .config import ToolConfig

        if Path(config).is_file():
            overrides = ToolConfig.load(config).tools
    except Exception:
        overrides = {}
    report = {
        "api": api,
        "limits": limits,
        "tools": check_tools(overrides),
        "config": check_config(config),
        "call_log": check_call_log(),
        "probe_calls": probe_calls,
    }
    report["ok"] = bool(report["api"]["ok"] and report["config"]["ok"]
                        and all(t["ok"] for t in report["tools"]))
    return report
