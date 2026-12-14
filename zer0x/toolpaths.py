"""Finding the real external binaries, whatever they are called on this box.

On the operator's Kali the tools are his own PATH symlinks, several
with a z suffix (ProjectDiscovery httpx is ``httpz``, subfinder a
z-name too), while plain ``httpx`` is the Python library's CLI stub. Looking only for ``httpx`` therefore both
misses the real tool *and* risks invoking the wrong one. Discovery here:

* tries alternative names for each tool (plain, z-suffix and shortened
  z names: ``httpx``/``httpz``, ``subfinder``/``subfinderz``/``subfindz``,
  ``dnsx``/``dnsxz``/``dnsz``, ``katana``/``katanaz``, ``naabu``/``naabuz``),
  resolved through PATH only - never an assumed ~/go/bin,
* verifies every candidate by its ``-version`` output before it may
  be used (``projectdiscovery``, or for subfinder/katana/dnsx/naabu a
  banner naming the tool with a semver - subfinder's real banner has
  no "projectdiscovery" in it; httpx still requires it, so the Python
  httpx stub is rejected) — a same-named stranger is never invoked,
* honours a config.json override (``tools.httpx = "httpxz"`` or a full
  path) so the operator can point at his exact binary; an override is
  verified the same way and is never silently replaced by a different
  binary when it fails.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from functools import lru_cache
from pathlib import Path

#: logical tool -> candidate binary names, in preference order.
# The operator symlinks his tools on PATH himself, several with a z
# suffix (httpx is `httpz`, subfinder a z-name too): "just type the
# name and it works". Discovery therefore only ever asks PATH
# (shutil.which) - it never assumes ~/go/bin or any install directory -
# and tries the plain name, the z-suffix name, and the shortened
# httpz-style name for every tool.
ALTERNATIVES: dict[str, tuple[str, ...]] = {
    "httpx": ("httpx", "httpz", "httpxz", "httpx-pd", "pd-httpx"),
    "katana": ("katana", "katanaz", "katana-pd", "pd-katana"),
    "subfinder": ("subfinder", "subfinderz", "subfindz", "subfinder-pd", "pd-subfinder"),
    "dnsx": ("dnsx", "dnsxz", "dnsz", "dnsx-pd", "pd-dnsx"),
    "naabu": ("naabu", "naabuz", "naabu-pd", "pd-naabu"),
    "nmap": ("nmap", "nmapz"),
    "kr": ("kr", "krz", "kiterunner", "kiterunnerz"),
    "subzy": ("subzy",),
    "waybackurls": ("waybackurls", "waybackurlz"),
    "gau": ("gau", "gauz"),
    "searchsploit": ("searchsploit", "searchsploitz"),
}

#: logical tool -> word its -version output must contain ("" = presence only).
#: Kept for the doctor table; verification itself is _verified() below,
#: because not every real banner says "projectdiscovery": subfinder
#: 2.17.0 on the operator's Kali answers `-version` without that word,
#: and rejecting it silently reduced enumeration to the apex alone.
EXPECTED: dict[str, str] = {
    "httpx": "projectdiscovery",
    "katana": "projectdiscovery",
    "subfinder": "projectdiscovery",
    "dnsx": "projectdiscovery",
    "naabu": "projectdiscovery",
    "nmap": "nmap",
    "kr": "kiterunner",
    "subzy": "subzy",
}

#: Tools whose real -version banner may name only themselves (with a
#: semver) instead of ProjectDiscovery. httpx is deliberately NOT in
#: this set: the Python httpx CLI also names itself with a version,
#: and accepting that is exactly the wrong-binary failure discovery
#: exists to prevent. httpx still requires "projectdiscovery".
_SELF_NAMING_TOOLS = frozenset({"subfinder", "katana", "dnsx", "naabu", "kr", "subzy"})
_SELF_NAMES = {"kr": ("kiterunner", "kr"), "subzy": ("subzy",)}


def _verified(logical: str, blob: str) -> bool:
    """Is this -version output really `logical`?

    Evidence-based per tool: "projectdiscovery" always passes; for
    subfinder/katana/dnsx/naabu a banner naming the tool itself with a
    semver also passes (their real banners vary by release). A random
    wrong binary - no projectdiscovery, no tool name, no semver -
    never passes, and Python httpx never passes for httpx.
    """
    lowered = blob.lower()
    if "projectdiscovery" in lowered:
        return True
    if logical in _SELF_NAMING_TOOLS:
        names = _SELF_NAMES.get(logical, (logical,))
        return any(name in lowered for name in names) and bool(VERSION_RE.search(blob))
    expected = EXPECTED.get(logical, "")
    return expected.lower() in lowered if expected else bool(blob)

VERSION_RE = re.compile(r"v?(\d+\.\d+\.\d+[\w.\-]*)")

#: Tools resolved once per real run and handed to the stages.
RESOLVED_TOOLS = ("httpx", "katana", "subfinder", "dnsx", "naabu", "nmap", "kr", "subzy")


def logical_name(binary: str) -> str:
    """Map an invoked binary (path or alternative name) back to its tool."""
    base = Path(str(binary)).name
    for logical, candidates in ALTERNATIVES.items():
        if base in candidates:
            return logical
    return base


#: Documented version probe per tool: ProjectDiscovery tools take
#: `-version`; nmap takes `--version`/`-V`; subzy's is the `version`
#: subcommand (PentestPad/subzy README). Probing subzy/nmap with
#: `-version` only ever read their error/help text.
_VERSION_PROBE = {"nmap": ["--version"], "subzy": ["version"]}


def _version_output(path: str, runner=None, logical: str = "") -> str:
    run = runner or subprocess.run
    probe = _VERSION_PROBE.get(logical, ["-version"])
    try:
        proc = run([path, *probe], capture_output=True, text=True, timeout=25)
    except Exception:
        return ""
    return ((getattr(proc, "stdout", "") or "") + "\n" + (getattr(proc, "stderr", "") or "")).strip()


def _check_candidate(logical: str, candidate: str, *, which, runner) -> dict | None:
    """One candidate: None if absent, else a status dict (ok may be False)."""
    path = candidate if "/" in candidate else which(candidate)
    if not path:
        return None
    if "/" in candidate and not Path(candidate).exists():
        return {"binary": candidate, "path": "", "version": "", "ok": False,
                "note": f"{candidate} does not exist"}
    blob = _version_output(path, runner, logical)
    found = VERSION_RE.search(blob)
    version = found.group(1) if found else ""
    ok = _verified(logical, blob)
    note = "" if ok else (
        f"{path} is not {logical} (its -version output does not identify "
        f"it as {logical}/projectdiscovery)"
        if blob else f"{path} did not answer -version"
    )
    return {"binary": Path(path).name, "path": path, "version": version,
            "ok": ok, "note": note}


def resolve_tool(name: str, override: str = "", *, which=None, runner=None) -> dict:
    """Resolve one logical tool to a verified binary.

    Returns a dict: name, binary (the name found, e.g. ``httpxz``), path,
    version, ok, missing, source (``config``/``path``/``alternative``),
    note. ``ok`` is True only for a verified binary; a wrong-identity
    candidate (Python httpx) is reported, never selected.
    """
    which = which or shutil.which
    override = (override or "").strip()
    if override:
        checked = _check_candidate(name, override, which=which, runner=runner)
        if checked is None:
            return {"name": name, "binary": override, "path": "", "version": "",
                    "ok": False, "missing": True, "source": "config",
                    "note": f"{name}: config tools.{name}={override!r} not found on PATH"}
        return {"name": name, "missing": not checked["path"], "source": "config", **checked}
    rejected: list[dict] = []
    for candidate in ALTERNATIVES.get(name, (name,)):
        checked = _check_candidate(name, candidate, which=which, runner=runner)
        if checked is None:
            continue
        if checked["ok"]:
            return {"name": name, "missing": False,
                    "source": "path" if candidate == name else "alternative", **checked}
        rejected.append(checked)
    if rejected:
        first = rejected[0]
        tried = ", ".join(ALTERNATIVES.get(name, (name,)))
        return {"name": name, "missing": False, "source": "path", **first,
                "note": f"{first['note']}; tried {tried} — set tools.{name} in "
                        f"config.json to the real binary name"}
    return {"name": name, "binary": "", "path": "", "version": "", "ok": False,
            "missing": True, "source": "path",
            "note": f"{name} not found on PATH (tried {', '.join(ALTERNATIVES.get(name, (name,)))})"}


@lru_cache(maxsize=64)
def _resolve_cached(name: str, override: str) -> tuple[str, str, str]:
    status = resolve_tool(name, override)
    return (status["path"] if status["ok"] else "", status["binary"], status["note"])


def resolve_all(overrides: dict | None = None) -> dict[str, dict]:
    """Status for every tool a run may invoke, honouring config overrides."""
    overrides = overrides or {}
    return {name: resolve_tool(name, str(overrides.get(name, "") or ""))
            for name in RESOLVED_TOOLS}


def resolved_maps(overrides: dict | None = None) -> tuple[dict[str, str], dict[str, str]]:
    """(binary paths, versions) from ONE resolution pass.

    The manifest records the version of every tool a stage invoked;
    resolving twice would probe `-version` twice for the same fact.
    """
    statuses = resolve_all(overrides)
    paths = {name: (status["path"] if status["ok"] else "")
             for name, status in statuses.items()}
    versions = {name: status["version"] for name, status in statuses.items()
                if status["ok"] and status["version"]}
    return paths, versions


def binary_map(overrides: dict | None = None) -> dict[str, str]:
    """logical tool -> verified binary path, or "" when missing/unverified.

    "" is the explicit missing marker: stages fall back to the built-in
    path instead of invoking a wrong-identity binary.
    """
    return {name: (status["path"] if status["ok"] else "")
            for name, status in resolve_all(overrides).items()}


def binary_for(ctx, name: str) -> str | None:
    """The binary a stage should invoke for ``name``, or None to fall back.

    A context built by hand in unit tests has no ``tool_binaries`` entry:
    the logical name is used, exactly as before. A real run's context
    carries the resolved map, where "" means missing/unverified.
    """
    binaries = getattr(ctx, "tool_binaries", None) or {}
    if name not in binaries:
        return name
    return binaries[name] or None
