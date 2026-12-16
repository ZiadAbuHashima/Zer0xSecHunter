"""Paths the operator fills in once, checked before a run starts.

Wordlists are configuration, never hardcoded and never downloaded:

  * SecLists ships with Kali at `/usr/share/seclists`. The root is a default;
    every list under it is named by the operator. No filename is assumed here,
    because the names he actually prefers are his call and a guessed filename
    that silently resolves to the wrong list is worse than an empty field.
  * The Kiterunner wordlist lives in `/usr/share/wordlists` on his box. He does
    not remember the exact filename, so `config-check` lists the `.txt` files it
    finds there and he picks one by name.
  * A configured path that does not exist is an error that names the path and
    the stage. Nothing here fetches anything from the network.
"""

from __future__ import annotations

import json
import warnings
from pathlib import Path

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, model_validator

#: Where Kali puts SecLists, and where his Kiterunner wordlist sits.
SECLISTS_DEFAULT = "/usr/share/seclists"
KITERUNNER_DIR_DEFAULT = "/usr/share/wordlists"

#: Documentation only: where these lists usually live inside SecLists. Never
#: used to resolve a path, so a rename upstream cannot break a run silently.
SECLISTS_SUGGESTIONS = {
    "subdomains": "Discovery/DNS/subdomains-top1million-5000.txt",
    "dns_resolvers": "Discovery/DNS/resolvers.txt",
    "directories": "Discovery/Web-Content/raft-medium-directories.txt",
    "files": "Discovery/Web-Content/raft-medium-files.txt",
    "api_endpoints": "Discovery/Web-Content/api/api-endpoints.txt",
    "parameters": "Discovery/Web-Content/burp-parameter-names.txt",
}

LIST_NAMES = (*SECLISTS_SUGGESTIONS.keys(), "kiterunner")


class WordlistMissing(RuntimeError):
    """A path the run needs is not there. Always names the path and the stage."""

    def __init__(self, stage: str, path: str, *, setting: str = "", hint: str = "") -> None:
        where = f" ({setting})" if setting else ""
        tail = f"; suggestion: {hint}" if hint else ""
        super().__init__(f"{stage}: wordlist not found at {path!r}{where}{tail}")
        self.stage = stage
        self.path = path


class Wordlists(BaseModel):
    model_config = ConfigDict(extra="forbid")

    seclists_root: str = SECLISTS_DEFAULT
    kiterunner_dir: str = KITERUNNER_DIR_DEFAULT
    subdomains: str = ""
    dns_resolvers: str = ""
    directories: str = ""
    files: str = ""
    api_endpoints: str = ""
    parameters: str = ""
    kiterunner: str = ""          # a bare filename is joined to kiterunner_dir
    extra: dict[str, str] = Field(default_factory=dict)

    # -- resolution --------------------------------------------------------- #

    def path_for(self, name: str) -> str:
        """The configured path, or "" when the operator has not set it.

        A bare filename for `kiterunner` is joined to `kiterunner_dir`, which is
        how he will pick it from the listing rather than typing a full path.
        """
        if name not in LIST_NAMES and name not in self.extra:
            raise KeyError(f"unknown wordlist {name!r}")
        raw = (getattr(self, name, "") or self.extra.get(name, "")).strip()
        if not raw:
            return ""
        path = Path(raw)
        if path.is_absolute():
            return str(path)
        if name == "kiterunner":
            return str(Path(self.kiterunner_dir) / raw)
        return str(Path(self.seclists_root) / raw)

    def suggested(self, name: str) -> str:
        rel = SECLISTS_SUGGESTIONS.get(name)
        return str(Path(self.seclists_root) / rel) if rel else ""

    def resolve(self, name: str, *, stage: str = "") -> Path:
        raw = self.path_for(name)
        if not raw:
            raise WordlistMissing(stage or name, "", setting=name, hint=self.suggested(name))
        path = Path(raw)
        if not path.exists():
            raise WordlistMissing(stage or name, str(path), setting=name, hint=self.suggested(name))
        return path

    # -- inspection --------------------------------------------------------- #

    def configured(self) -> dict[str, str]:
        return {name: self.path_for(name) for name in LIST_NAMES if self.path_for(name)}

    def unset(self) -> list[str]:
        return [name for name in LIST_NAMES if not self.path_for(name)]

    def kiterunner_candidates(self) -> list[Path]:
        """The .txt files in the Kiterunner directory, so he can pick by name."""
        root = Path(self.kiterunner_dir)
        if not root.is_dir():
            return []
        return sorted(p for p in root.glob("*.txt") if p.is_file())

    def problems(self, *, require_kiterunner: bool = False) -> list[str]:
        """Real problems only. An unset list is reported separately, not as an error."""
        found: list[str] = []
        if not Path(self.seclists_root).exists():
            found.append(f"seclists_root does not exist: {self.seclists_root}")
        for name, path in self.configured().items():
            if name == "kiterunner":
                continue
            if not Path(path).exists():
                found.append(f"{name}: configured path does not exist: {path}")
        if require_kiterunner:
            path = self.path_for("kiterunner")
            if not path:
                found.append("kiterunner: no wordlist configured (set wordlists.kiterunner)")
            elif not Path(path).exists():
                found.append(f"kiterunner: not found at {path}")
        return found


class AuthSettings(BaseModel):
    """Optional credentials for authenticated crawling, from config.json only.

    Only for authorised targets: the operator puts the header here when the
    authorisation covers the authenticated area, and the crawl then sends
    it on every request (built-in crawler via the HTTP transport, katana
    via ``-H``). Rules:

      * ``authorization`` is the full ``Authorization`` header value
        (e.g. ``Bearer <token>``); ``cookie`` is the full ``Cookie``
        header value. Either or both may be set.
      * The values are never written to ``run.db``, never written to the
        report or the export, and never printed in full: ``masked()``
        shows only the scheme and the last four characters.
      * They are never put in a URL and never logged: katana receives
        them as ``-H`` arguments (visible to the local process list
        while katana runs — the operator accepts that by setting them).
    """

    model_config = ConfigDict(extra="forbid")

    authorization: str = ""
    cookie: str = ""

    @property
    def is_set(self) -> bool:
        return bool(self.authorization.strip() or self.cookie.strip())

    def headers(self) -> dict[str, str]:
        """The headers to send, or {} when no auth is configured."""
        out: dict[str, str] = {}
        if self.authorization.strip():
            out["Authorization"] = self.authorization.strip()
        if self.cookie.strip():
            out["Cookie"] = self.cookie.strip()
        return out

    def masked(self) -> dict[str, str]:
        """The headers with every value masked, for notes and reports."""
        from .discovery import mask_auth_headers

        return mask_auth_headers(self.headers())


class KiterunnerSettings(BaseModel):
    """Bruteforce, so it is off unless asked for and capped when it runs."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    max_requests: int = 2000        # the cap is the point: bruteforce is how an IP gets banned
    rate: int = 50                  # requests per second
    methods: list[str] = Field(default_factory=lambda: ["GET"])
    wordlist: str = ""              # overrides Wordlists.kiterunner when set

    @model_validator(mode="after")
    def _enabled_needs_a_cap(self) -> "KiterunnerSettings":
        if self.enabled and self.max_requests <= 0:
            raise ValueError("kiterunner: enabled needs an explicit max_requests > 0")
        return self

    def check(self, wordlists: Wordlists) -> list[str]:
        if not self.enabled:
            return []
        found: list[str] = []
        if self.max_requests <= 0:
            found.append("kiterunner: max_requests must be > 0")
        chosen = self.wordlist or wordlists.kiterunner
        if not chosen:
            found.append("kiterunner: no wordlist configured (set wordlists.kiterunner)")
            return found
        path = Path(chosen)
        if not path.is_absolute():
            path = Path(wordlists.kiterunner_dir) / chosen
        if not path.exists():
            found.append(f"kiterunner: not found at {path}")
        return found


class NmapSettings(BaseModel):
    """nmap fingerprinting settings from config.json (point 16).

    ``{"nmap": {"profile": "service", "extra_args": ["-T4"]}}`` - the
    state-field spellings ``nmap_profile`` / ``nmap_extra_args`` are
    accepted as aliases. Both fields default to None = "not set", so
    an absent section leaves the state profile / safe default exactly
    as it was. Validation (profile name, extra-args allowlist) happens
    at load: a dangerous extra arg is a clear config error before any
    target is touched, never a surprise mid-stage.
    """

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    profile: str | None = Field(
        default=None, validation_alias=AliasChoices("profile", "nmap_profile"))
    extra_args: list[str] | None = Field(
        default=None,
        validation_alias=AliasChoices("extra_args", "nmap_extra_args"))
    top_ports: int | None = Field(default=None, ge=1, le=65535)

    @model_validator(mode="after")
    def _valid_nmap(self) -> "NmapSettings":
        from .toolargs import validate_nmap_extra_args, validate_nmap_profile

        if self.profile is not None:
            self.profile = validate_nmap_profile(self.profile)
        if self.extra_args is not None:
            self.extra_args = validate_nmap_extra_args(self.extra_args)
        return self


class PortscanSettings(BaseModel):
    """Port scanner choice. nmap is primary by default; naabu only
    when explicitly configured here: {"portscan": {"scanner": "naabu"}}."""

    model_config = ConfigDict(extra="forbid")

    scanner: str | None = None

    @model_validator(mode="after")
    def _valid_scanner(self) -> "PortscanSettings":
        if self.scanner is not None and self.scanner not in ("nmap", "naabu"):
            raise ValueError(
                f"portscan.scanner {self.scanner!r}: use 'nmap' (default, "
                "primary) or 'naabu' (opt-in)")
        return self


class ToolConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    wordlists: Wordlists = Field(default_factory=Wordlists)
    kiterunner: KiterunnerSettings = Field(default_factory=KiterunnerSettings)
    auth: AuthSettings = Field(default_factory=AuthSettings)
    nmap: NmapSettings = Field(default_factory=NmapSettings)
    portscan: PortscanSettings = Field(default_factory=PortscanSettings)
    #: Binary name/path overrides per tool, e.g. {"httpx": "httpxz"} when
    #: ProjectDiscovery httpx is installed under another name. Empty/absent
    #: means auto-discovery (alternative names, identity-verified).
    tools: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _known_tools_only(self) -> "ToolConfig":
        from .toolpaths import ALTERNATIVES

        unknown = sorted(set(self.tools) - set(ALTERNATIVES))
        if unknown:
            raise ValueError(
                f"tools: unknown tool(s) {', '.join(unknown)}; "
                f"known: {', '.join(sorted(ALTERNATIVES))}")
        return self

    @classmethod
    def load(cls, path: str | Path) -> "ToolConfig":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        raw.pop("_hints", None)  # documentation, not configuration
        # Deprecated dead settings (v1.17): accepted for backward
        # compatibility with a load-time warning, then dropped.
        # Every JS bundle is read and katana -jc is always on, so
        # neither setting can change behaviour. New config templates
        # do not contain them.
        _dead = [name for name in ("max_js_per_host", "js_crawl")
                 if name in raw]
        if isinstance(raw.get("profile"), dict):
            _dead += [f"profile.{name}"
                      for name in ("max_js_per_host", "js_crawl")
                      if name in raw["profile"]]
            for name in ("max_js_per_host", "js_crawl"):
                raw["profile"].pop(name, None)
            if not raw["profile"]:
                raw.pop("profile", None)
        for name in ("max_js_per_host", "js_crawl"):
            raw.pop(name, None)
        if _dead:
            warnings.warn(
                "deprecated config setting(s) " + ", ".join(_dead)
                + " ignored: every JS bundle is read and katana "
                  "-jc is always on; remove them from config.json",
                DeprecationWarning, stacklevel=2)
        if isinstance(raw.get("auth"), dict):
            raw["auth"].pop("_comment", None)  # template documentation, not a setting
        if isinstance(raw.get("tools"), dict):
            raw["tools"].pop("_comment", None)
        if isinstance(raw.get("nmap"), dict):
            raw["nmap"].pop("_comment", None)
        if isinstance(raw.get("portscan"), dict):
            raw["portscan"].pop("_comment", None)
        return cls.model_validate(raw)

    def template(self) -> dict:
        """Empty where he must choose, with the usual SecLists location as a hint."""
        return {
            "wordlists": {
                "seclists_root": SECLISTS_DEFAULT,
                "kiterunner_dir": KITERUNNER_DIR_DEFAULT,
                **{name: "" for name in SECLISTS_SUGGESTIONS},
                "kiterunner": "",
                "extra": {},
            },
            "kiterunner": {"enabled": False, "max_requests": 2000, "rate": 50, "methods": ["GET"], "wordlist": ""},
            "auth": {
                "authorization": "",
                "cookie": "",
                "_comment": (
                    "Optional, only for authorised targets: the Authorization and/or "
                    "Cookie header sent on every crawl request so authenticated areas "
                    "are crawled. Values are never stored in run.db and never printed "
                    "in full (masked in reports). Leave both empty for unauthenticated runs."
                ),
            },
            "nmap": {
                "profile": None,
                "extra_args": None,
                "_comment": (
                    "Optional nmap fingerprinting settings. profile: safe "
                    "(default, -sV --version-light on open ports only) | "
                    "service (deeper version detection) | vuln_opt_in "
                    "(adds --script vuln probes). extra_args is an "
                    "allowlist of tuning flags only (e.g. [\"-T4\", "
                    "\"--max-retries\", \"1\"]); output/input/script/"
                    "port/target flags are rejected at load. null = "
                    "not set, defaults unchanged."
                ),
            },
            "portscan": {
                "scanner": None,
                "_comment": (
                    "Port scanner: null/nmap = nmap primary (discovery + "
                    "service versions, --top-ports from nmap.top_ports, "
                    "default 1000, no -Pn; CDN targets 80,443 only). 'naabu' = "
                    "opt-in naabu discovery + nmap fingerprinting. "
                    "Builtin connect scan only if nmap is missing."
                ),
            },
            "tools": {
                "httpx": "",
                "_comment": (
                    "Optional binary name/path per tool, e.g. \"httpx\": \"httpxz\" "
                    "when ProjectDiscovery httpx is installed under another name. "
                    "Empty means auto-discovery: alternative names are tried and "
                    "verified by -version before use."
                ),
            },
            "_hints": {"seclists_suggestions": SECLISTS_SUGGESTIONS},
        }

    def check(self, *, require_kiterunner: bool = False) -> list[str]:
        problems = self.wordlists.problems(
            require_kiterunner=require_kiterunner or self.kiterunner.enabled
        )
        problems += self.kiterunner.check(self.wordlists)
        return problems
