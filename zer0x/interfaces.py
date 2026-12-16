"""Module contracts: what a stage is, what it may do, and who stops it.

The rule this file enforces: a stage gets a typed input, returns a typed
artifact, and never decides on its own to keep going. Any stage that touches a
live target hands control back to the operator before the next one starts.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import shutil
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from enum import Enum
from pathlib import Path
from typing import Callable, Iterable, Protocol, Sequence, runtime_checkable
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field

from .export import export_run_json
from .state import (
    AssetState,
    CrawlPhase,
    Budgets,
    PipelineStage,
    RunState,
    ScanProfile,
    StageRun,
    StageStatus,
    StateStore,
    TargetScope,
    utcnow,
)


def _digest(obj: object) -> str:
    return hashlib.sha256(repr(obj).encode("utf-8")).hexdigest()[:16]


# --------------------------------------------------------------------------- #
# Artifacts: the only thing that crosses a stage boundary
# --------------------------------------------------------------------------- #


class ArtifactKind(str, Enum):
    SCOPE = "scope"
    HOSTS = "hosts"
    PORTS = "ports"
    URLS = "urls"
    JS_FILES = "js_files"
    ENDPOINTS = "endpoints"
    SECRETS = "secrets"
    FINDINGS = "findings"
    REPORT = "report"


class Artifact(BaseModel):
    """A stage's output. Carries a count and a digest, not the payload itself.

    The payload stays in the store, addressed by the digest. That is what stops
    the next stage from quietly going back to the raw tool output.
    """

    model_config = ConfigDict(extra="forbid")

    kind: ArtifactKind
    stage: PipelineStage
    count: int = 0
    digest: str = ""
    created_at: datetime = Field(default_factory=utcnow)
    notes: list[str] = Field(default_factory=list)
    #: One-line validated result for the stage-done line, e.g. liveness
    #: "2 alive, 7 filtered/wildcard of 9 checked" - so "9 items" can
    #: never be read as "9 working".
    summary: str = ""

    @classmethod
    def of(cls, kind: ArtifactKind, stage: PipelineStage, items: Sequence[object], notes: Sequence[str] = (), summary: str = "") -> "Artifact":
        return cls(
            kind=kind,
            stage=stage,
            count=len(items),
            digest=_digest([getattr(i, "key", getattr(i, "host", i)) for i in items]),
            notes=list(notes),
            summary=summary,
        )


class ArtifactMismatch(RuntimeError):
    pass


# --------------------------------------------------------------------------- #
# Scope gate: every URL and host passes through this before any request
# --------------------------------------------------------------------------- #

_METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),  # AWS/GCP/Azure IMDS
    ipaddress.ip_address("169.254.170.2"),    # ECS task metadata
    ipaddress.ip_address("fd00:ec2::254"),
}
_BAD_SUFFIXES = (".local", ".localhost", ".internal", ".home.arpa", ".invalid", ".test")


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    host: str
    reason: str

    def __bool__(self) -> bool:
        return self.allowed


class ScopeGate:
    """Allowlist by suffix, with explicit refusals that no stage can bypass."""

    def __init__(self, scope: TargetScope) -> None:
        self.scope = scope

    def check(self, value: str) -> ScopeDecision:
        raw = (value or "").strip()
        if not raw:
            return ScopeDecision(False, "", "empty")
        candidate = raw if "//" in raw else f"//{raw}"
        try:
            parts = urlsplit(candidate)
            host = (parts.hostname or "").lower().rstrip(".")
        except ValueError:
            return ScopeDecision(False, "", "malformed")
        if parts.username or parts.password:
            return ScopeDecision(False, host, "credentials_in_url")
        if not host:
            return ScopeDecision(False, "", "malformed")

        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None

        if ip is not None:
            if ip in _METADATA_IPS:
                return ScopeDecision(False, host, "cloud_metadata")
            if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
                # The self-test fixture is the one case where a loopback target is
                # legitimate, and TargetScope only allows the flag for a loopback apex.
                if self.scope.fixture_mode and ip.is_loopback:
                    return ScopeDecision(True, host, "fixture")
                return ScopeDecision(False, host, "private_address")
            if not self.scope.allow_raw_ips:
                return ScopeDecision(False, host, "raw_ip_not_allowed")
            if host in self.scope.allowed_ips:
                return ScopeDecision(True, host, "allowed_ip")
            return ScopeDecision(False, host, "ip_not_in_scope")

        if host == "localhost" or host.endswith(_BAD_SUFFIXES):
            if not (self.scope.fixture_mode and host.endswith(".localhost")):
                return ScopeDecision(False, host, "local_name")
        if self.scope.fixture_mode and not (
                host == "localhost" or host.endswith(".localhost")):
            return ScopeDecision(False, host, "fixture_loopback_only")
        for suffix in self.scope.deny_suffixes:
            if host == suffix or host.endswith("." + suffix):
                return ScopeDecision(False, host, "denied_suffix")
        if self.scope.scope_only:
            # -d/--domain-only: the apex alone. A subdomain is out of scope even
            # though it would be allowed by the suffix rule below.
            if host == self.scope.apex_host:
                return ScopeDecision(True, host, "scope_only_apex")
            return ScopeDecision(False, host, "scope_only")
        for domain in self.scope.allowed_domains:
            # An apex may carry a port (127.0.0.1:8080); the host never does.
            domain_host = domain.split(":")[0]
            if host == domain_host:
                return ScopeDecision(True, host, "apex" if domain == self.scope.apex else "allowed_domain")
            if host.endswith("." + domain_host):
                return ScopeDecision(True, host, "subdomain")
        return ScopeDecision(False, host, "outside_scope")


# --------------------------------------------------------------------------- #
# Rate limiting: per host, with a shared cooldown for a shared edge
# --------------------------------------------------------------------------- #


class HostBlocked(RuntimeError):
    def __init__(self, host: str, reason: str, until: float | None = None) -> None:
        super().__init__(f"{host} blocked: {reason}")
        self.host, self.reason, self.until = host, reason, until


class ResponseVerdict(str, Enum):
    OK = "ok"
    SLOW_DOWN = "slow_down"
    HARD_BLOCK = "hard_block"
    CHALLENGE = "challenge"


@dataclass
class _Throttle:
    interval: float
    next_at: float = 0.0
    consecutive_blocks: int = 0
    hard_blocked: bool = False
    reason: str = ""
    tool_calls: dict[str, int] = field(default_factory=dict)


def parse_retry_after(value: str | None, *, now: datetime | None = None) -> int | None:
    """Retry-After is either delta-seconds or an HTTP-date. Both appear in the wild."""
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return int(value)
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when is None:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    delta = (when - (now or datetime.now(timezone.utc))).total_seconds()
    return max(0, int(delta))


class HostRateLimiter:
    """Per-host token bucket plus a circuit breaker.

    Two things this must do that a single global number does not:
      * one slow or hostile host cannot stall the others;
      * hosts behind the same edge (same /24 or same CDN group) share the
        cooldown the edge just handed us, otherwise every sibling host
        re-earns the same 429.
    """

    def __init__(
        self,
        *,
        rps_per_host: float,
        global_rps: float | None = None,
        max_retries_per_tool: int = 2,
        block_after_consecutive: int = 3,
        retry_after_cap_s: int = 300,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if rps_per_host <= 0:
            raise ValueError("rps_per_host must be positive")
        self.base_interval = 1.0 / rps_per_host
        self.max_interval = max(self.base_interval * 16, 10.0)
        self.global_interval = 1.0 / global_rps if global_rps else 0.0
        self.max_retries_per_tool = max_retries_per_tool
        self.block_after_consecutive = block_after_consecutive
        self.retry_after_cap_s = retry_after_cap_s
        self._clock = clock
        self._sleep = sleep
        self._hosts: dict[str, _Throttle] = {}
        self._groups: dict[str, float] = {}
        self._global_next = 0.0
        #: Adaptive-rate record (reconFTW-style: halve on 429/503,
        #: recover x1.2 per success, bounded): every backoff/recovery
        #: that changed a host's interval, for the report. A run that
        #: slowed down must be able to say where and why.
        self.adaptive_events: list[dict] = []
        #: Probes run in a thread pool now; slot reservation must be atomic
        #: or two threads take the same slot. The sleep itself happens
        #: outside the lock, so waiting hosts do not block the others.
        self._lock = threading.Lock()

    def _throttle(self, host: str) -> _Throttle:
        return self._hosts.setdefault(host, _Throttle(interval=self.base_interval))

    def acquire(self, host: str, *, group: str | None = None) -> float:
        """Block until this host may be hit. Returns seconds waited.

        The slot is reserved under the lock (next_at moves before the
        sleep), so parallel probes queue behind each other instead of
        all waking at the same instant.
        """
        with self._lock:
            t = self._throttle(host)
            if t.hard_blocked:
                raise HostBlocked(host, t.reason)
            now = self._clock()
            ready_at = max(now, t.next_at)
            if group and group in self._groups:
                ready_at = max(ready_at, self._groups[group])
            if self.global_interval:
                ready_at = max(ready_at, self._global_next)
            t.next_at = ready_at + t.interval
            if self.global_interval:
                self._global_next = ready_at + self.global_interval
            waited = ready_at - now
        if waited > 0:
            self._sleep(waited)
        return waited

    def allow_tool_call(self, host: str, tool: str) -> bool:
        """Max N attempts per (host, tool), so a broken tool cannot loop forever."""
        with self._lock:
            t = self._throttle(host)
            used = t.tool_calls.get(tool, 0)
            if used >= self.max_retries_per_tool:
                return False
            t.tool_calls[tool] = used + 1
            return True

    def note_response(
        self,
        host: str,
        status_code: int | None,
        *,
        retry_after: str | None = None,
        challenge: bool = False,
        group: str | None = None,
    ) -> ResponseVerdict:
        """A fixed rule, not a model decision: 429/503 back off, 403 only counts
        as a block when the response is a challenge or it keeps happening."""
        with self._lock:
            return self._note_response_locked(host, status_code,
                                              retry_after=retry_after,
                                              challenge=challenge, group=group)

    def _note_response_locked(self, host, status_code, *, retry_after=None,
                              challenge=False, group=None) -> ResponseVerdict:
        t = self._throttle(host)
        now = self._clock()

        if status_code == 403 and challenge:
            t.hard_blocked = True
            t.reason = "waf_challenge"
            t.next_at = now + self.retry_after_cap_s
            self._mark_group(group, now + self.retry_after_cap_s)
            return ResponseVerdict.CHALLENGE

        if status_code in (429, 503) or status_code == 403:
            t.consecutive_blocks += 1
            hinted = parse_retry_after(retry_after) if retry_after else None
            backoff = min(self.base_interval * (2 ** t.consecutive_blocks), self.max_interval)
            cooldown = min(hinted if hinted is not None else backoff, self.retry_after_cap_s)
            before = t.interval
            t.interval = min(t.interval * 2, self.max_interval)
            if t.interval != before:
                self.adaptive_events.append({
                    "host": host, "status": status_code, "action": "backoff",
                    "interval_before_s": round(before, 4),
                    "interval_after_s": round(t.interval, 4),
                    "cooldown_s": round(cooldown, 3),
                })
            t.next_at = now + cooldown
            self._mark_group(group, now + cooldown)
            if t.consecutive_blocks >= self.block_after_consecutive:
                t.hard_blocked = True
                t.reason = f"http_{status_code}_x{t.consecutive_blocks}"
                return ResponseVerdict.HARD_BLOCK
            return ResponseVerdict.SLOW_DOWN

        t.consecutive_blocks = 0
        # Gradual recovery (x1.2 per success, reconFTW-style), not an
        # instant reset: a host that just rate-limited us earns its
        # rate back, it does not get hammered again on the next reply.
        if t.interval > self.base_interval:
            before = t.interval
            t.interval = max(self.base_interval, t.interval / 1.2)
            self.adaptive_events.append({
                "host": host, "status": status_code, "action": "recover",
                "interval_before_s": round(before, 4),
                "interval_after_s": round(t.interval, 4),
                "cooldown_s": 0.0,
            })
        return ResponseVerdict.OK

    def _mark_group(self, group: str | None, until: float) -> None:
        if group:
            self._groups[group] = max(self._groups.get(group, 0.0), until)

    def is_blocked(self, host: str) -> bool:
        with self._lock:
            return self._hosts.get(host, _Throttle(self.base_interval)).hard_blocked


# --------------------------------------------------------------------------- #
# Budget: a run that cannot finish is a failed run
# --------------------------------------------------------------------------- #


class BudgetExhausted(RuntimeError):
    pass


class ConcurrencyGate:
    """`global_concurrency`: how many requests may be in flight at once.

    A semaphore around the network call, with a peak counter so a test can prove
    the cap bound rather than trusting the setting. The limiter decides *when* a
    request may go; this decides *how many* may be out at the same time.
    """

    def __init__(self, limit: int) -> None:
        import threading

        self.limit = max(1, int(limit))
        self._sem = threading.BoundedSemaphore(self.limit)
        self._lock = threading.Lock()
        self.active = 0
        self.peak = 0
        self.waited = 0

    @contextmanager
    def slot(self):
        acquired = self._sem.acquire(blocking=False)
        if not acquired:
            self.waited += 1
            self._sem.acquire()
        with self._lock:
            self.active += 1
            self.peak = max(self.peak, self.active)
        try:
            yield
        finally:
            with self._lock:
                self.active -= 1
            self._sem.release()


def _locked(fn):
    """Budget counters are charged from probe threads now: make each
    charge atomic so two threads cannot both pass the same cap check."""
    import functools

    @functools.wraps(fn)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return fn(self, *args, **kwargs)

    return wrapper


class Budget:
    def __init__(self, limits: Budgets, *, clock: Callable[[], float] = time.monotonic) -> None:
        self.limits = limits
        self._clock = clock
        self._started = clock()
        self.hosts = 0
        self.pages: dict[tuple[str, CrawlPhase], int] = {}
        self.wayback: dict[str, int] = {}
        self.ai_calls = 0
        self.ai_tokens = 0
        self._api_probes = 0
        self._spec_probes = 0
        self._kiterunner = 0
        self._wall_warned: set[str] = set()
        self._lock = threading.Lock()

    def elapsed_s(self) -> float:
        return max(0.0, self._clock() - self._started)

    def wall_clock_exceeded(self) -> bool:
        limit = self.limits.max_wall_clock_s
        return bool(limit and limit > 0 and self.elapsed_s() > limit)

    def wall_clock_warning(self, context: str = "") -> str:
        """Advisory wall-clock warning, once per context (v1.17).

        The 1h budget is a reporting threshold, never a truncator
        (operator boundary): crossing it does not stop nmap/crawl,
        does not shorten any timeout, and does not skip remaining
        targets. Callers surface the returned line in stage notes /
        the report and keep going with partials preserved. Returns
        "" when not exceeded or already warned for this context.
        """
        if not self.wall_clock_exceeded():
            return ""
        key = context or "run"
        if key in self._wall_warned:
            return ""
        self._wall_warned.add(key)
        where = f" during {context}" if context else ""
        return (
            f"wall-clock advisory: run exceeded "
            f"{self.limits.max_wall_clock_s}s budget{where} "
            f"({self.elapsed_s():.0f}s elapsed) - continuing without "
            "truncation; no remaining target is skipped or deferred "
            "by the clock, partial results are preserved")

    def check(self) -> str:
        """Advisory only: returns the warning line or "".

        Historically this raised BudgetExhausted, which let the clock
        silently cut a stage (and, via take_page/take_host, a crawl).
        That traded coverage for a clock, which the operator forbids.
        Hard caps (hosts/pages/probes/AI) still raise in their own
        take_* methods; the wall clock never does.
        """
        return self.wall_clock_warning()

    @_locked
    def take_host(self) -> None:
        self.check()
        if self.hosts >= self.limits.max_hosts_crawl:
            raise BudgetExhausted(f"host limit {self.limits.max_hosts_crawl} reached")
        self.hosts += 1

    @_locked
    def take_page(self, host: str, phase: CrawlPhase = CrawlPhase.SHALLOW) -> None:
        self.check()
        cap = (
            self.limits.shallow_pages_per_host
            if phase is CrawlPhase.SHALLOW
            else self.limits.deep_pages_per_host
        )
        key = (host, phase)
        used = self.pages.get(key, 0)
        if cap > 0 and used >= cap:
            raise BudgetExhausted(f"{host}: {phase.value} page limit {cap} reached")
        self.pages[key] = used + 1

    def pages_used(self, host: str) -> int:
        return sum(n for (h, _), n in self.pages.items() if h == host)

    @_locked
    def take_wayback(self, host: str) -> None:
        used = self.wayback.get(host, 0)
        if used >= self.limits.max_wayback_urls_per_host:
            raise BudgetExhausted(f"{host}: wayback limit reached")
        self.wayback[host] = used + 1

    @_locked
    def take_api_probe(self) -> None:
        """One discovered-endpoint probe. Spec attempts never land here."""
        if self._api_probes >= self.limits.max_api_probes:
            raise BudgetExhausted(f"api probes exhausted at {self.limits.max_api_probes}")
        self._api_probes += 1

    @property
    def api_probes_used(self) -> int:
        return self._api_probes

    def api_probes_remaining(self) -> int:
        return max(0, self.limits.max_api_probes - self._api_probes)

    @_locked
    def take_spec_probe(self) -> None:
        """One OpenAPI spec attempt, on its own budget (v1.17).

        Separate from take_api_probe so 50 hosts x spec paths can
        never consume the endpoint-probe budget: discovered
        endpoints keep their full max_api_probes allowance even
        when no spec exists anywhere.
        """
        cap = self.limits.max_spec_probes
        if self._spec_probes >= cap:
            raise BudgetExhausted(f"spec probes exhausted at {cap}")
        self._spec_probes += 1

    @property
    def spec_probes_used(self) -> int:
        return self._spec_probes

    def spec_probes_remaining(self) -> int:
        cap = self.limits.max_spec_probes
        return max(0, cap - self._spec_probes)

    @_locked
    def take_kiterunner(self, requests: int = 1) -> None:
        """Charge `requests` estimated Kiterunner requests against the cap.

        One call per scan, charged with the scan's whole estimate
        (wordlist lines x methods): the cap is a request cap, so a scan
        that would push the run past it is refused before it starts
        (the stage checks the same number first and notes the refusal).
        """
        cap = self.limits.max_kiterunner_requests
        if cap <= 0:
            raise BudgetExhausted("kiterunner is off: max_kiterunner_requests is 0")
        if requests < 1:
            requests = 1
        if self._kiterunner + requests > cap:
            raise BudgetExhausted(f"kiterunner request cap {cap} reached")
        self._kiterunner += requests

    @property
    def kiterunner_used(self) -> int:
        """Estimated Kiterunner requests charged so far."""
        return self._kiterunner

    def kiterunner_remaining(self) -> int:
        return max(0, self.limits.max_kiterunner_requests - self._kiterunner)

    @_locked
    def take_ai(self, tokens: int = 0) -> None:
        if self.ai_calls >= self.limits.max_ai_calls:
            raise BudgetExhausted(f"ai call cap {self.limits.max_ai_calls} reached")
        if self.ai_tokens + tokens > self.limits.max_ai_tokens:
            raise BudgetExhausted(
                f"ai token cap {self.limits.max_ai_tokens} reached "
                f"({self.ai_tokens} used, {tokens} more requested)"
            )
        self.ai_calls += 1
        self.ai_tokens += tokens


# --------------------------------------------------------------------------- #
# Human checkpoints
# --------------------------------------------------------------------------- #


class AwaitingReview(RuntimeError):
    def __init__(self, stage: PipelineStage, artifact: Artifact | None, question: str) -> None:
        super().__init__(f"{stage.value} awaiting review: {question}")
        self.stage, self.artifact, self.question = stage, artifact, question


@runtime_checkable
class Checkpoint(Protocol):
    def confirm(self, stage: PipelineStage, artifact: Artifact, question: str) -> str:
        """Return "run" or "skip"; raise AwaitingReview to stop the run."""
        ...


class ManualCheckpoint:
    """Asks before a target-touching stage runs: run it, skip it, or stop.

    Three choices, because two were not enough: `y` runs this stage,
    `s` skips THIS stage only and the remaining stages still run (skip
    a slow portscan, keep the crawl), `n` stops the whole run. The
    prompt is asked *before* the stage touches the target — asking
    afterwards could not skip anything. Non-interactive runs (cron, CI)
    must supply a pre-answered map, which is the operator's recorded
    decision rather than a default.
    """

    def __init__(
        self,
        answers: dict[PipelineStage, bool] | None = None,
        *,
        ask: Callable[[str], str] | None = None,
        stream=None,
        console=None,
    ) -> None:
        self.answers = answers or {}
        self._ask = ask or input
        self._ask_injected = ask is not None
        self._stream = stream or sys.stderr
        self._console = console

    def confirm(self, stage: PipelineStage, artifact: Artifact, question: str) -> str:
        if stage in self.answers:
            answer = self.answers[stage]
            if answer == "skip":
                return "skip"
            if not answer:
                raise AwaitingReview(stage, artifact, "operator declined")
            return "run"
        if not self._ask_injected and not sys.stdin.isatty():
            raise AwaitingReview(stage, artifact, f"{question} (no interactive operator)")
        # One clear line: which stage, how many items, three choices.
        count = artifact.count if artifact is not None else 0
        if self._console is not None:
            label = self._console.paint(f"[{stage.value}]", "\033[33m", "\033[1m")
        else:
            label = f"[{stage.value}]"
        prompt = (
            f"{label} {count} items ready — run this stage? "
            "[y]es / [s]kip stage / [n]o stop: "
        )
        while True:
            reply = self._ask(prompt).strip().lower()
            if reply in {"y", "yes"}:
                return "run"
            if reply in {"s", "skip"}:
                return "skip"
            if reply in {"n", "no", ""}:
                raise AwaitingReview(stage, artifact, "operator declined")
            prompt = "please answer y (run), s (skip this stage) or n (stop): "


# --------------------------------------------------------------------------- #
# Tools
# --------------------------------------------------------------------------- #


class ToolResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    argv: list[str]
    exit_code: int
    duration_s: float = 0.0
    stdout_path: str = ""
    stderr_tail: str = ""
    parsed_ok: bool = False
    note: str = ""
    #: True when the output ceiling or the timeout cut the tool off:
    #: stdout_path holds a partial result, never a complete one.
    truncated: bool = False
    output_bytes: int = 0


@runtime_checkable
class ToolRunner(Protocol):
    """Runs an external binary and keeps its output on disk.

    Stages never read a tool's text output themselves: they hand the file to a
    parser. Text output changes between versions; XML and JSONL do not.
    """

    def run(
        self,
        argv: Sequence[str],
        *,
        host: str | None = None,
        timeout_s: float = 120.0,
        group: str | None = None,
        max_output_bytes: int | None = None,
    ) -> ToolResult: ...


@runtime_checkable
class UrlFetcher(Protocol):
    """A single GET, kept separate from ToolRunner so a stage can be tested
    without a network and so every fetch goes through the rate limiter."""

    def get(
        self, url: str, *, max_bytes: int = 2_000_000
    ) -> tuple[int, dict[str, str], str, str]: ...  # status, headers, content_type, body


class ToolMissing(RuntimeError):
    pass


class Environment(BaseModel):
    """What this machine can actually do, decided once, before stage one."""

    model_config = ConfigDict(extra="forbid")

    os_name: str = os.name
    is_windows: bool = os.name == "nt"
    is_root: bool = False
    nmap: bool = False
    subfinder: bool = False
    katana: bool = False
    httpx: bool = False
    nmap_can_use_raw_sockets: bool = False

    def nmap_args(self, profile: ScanProfile) -> list[str]:
        """Profile flags (no port list) via the one resolver (point 16).

        Deterministic flag selection, not something to hand to a model
        mid-run. The stage itself resolves with the open ports via
        ``toolargs.resolve_nmap_args``; this stays for callers that
        only need the profile shape. Extra args are allowlist-validated
        here too - the old raw append let config inject -oN/--script.
        """
        from .toolargs import _nmap_profile_args, validate_nmap_extra_args, \
            validate_nmap_profile

        name = validate_nmap_profile(profile.nmap_profile)
        return [*_nmap_profile_args(
                    name, can_use_raw_sockets=self.nmap_can_use_raw_sockets),
                *validate_nmap_extra_args(profile.nmap_extra_args)]


def probe_environment(overrides: dict | None = None) -> Environment:
    # Identity-verified discovery, alternative names included: plain
    # `httpx` on PATH can be the Python stub, and the real ProjectDiscovery
    # binary may be called httpxz. Presence of a name proves nothing.
    from .toolpaths import resolve_tool

    overrides = overrides or {}
    env = Environment(
        nmap=resolve_tool("nmap", str(overrides.get("nmap", "") or ""))["ok"],
        subfinder=resolve_tool("subfinder", str(overrides.get("subfinder", "") or ""))["ok"],
        katana=resolve_tool("katana", str(overrides.get("katana", "") or ""))["ok"],
        httpx=resolve_tool("httpx", str(overrides.get("httpx", "") or ""))["ok"],
    )
    if hasattr(os, "geteuid"):
        env.is_root = os.geteuid() == 0
    env.nmap_can_use_raw_sockets = env.nmap and (env.is_root or not env.is_windows)
    return env


# --------------------------------------------------------------------------- #
# Stages and the runner
# --------------------------------------------------------------------------- #


@dataclass
class StageContext:
    state: RunState
    store: StateStore
    gate: ScopeGate
    limiter: HostRateLimiter
    budget: Budget
    tools: ToolRunner
    env: Environment
    workdir: Path
    fetcher: "UrlFetcher | None" = None
    #: The model client, when one is configured. Every call still goes through
    #: ai.plan's quotas and the run budget; a stage may not call it directly.
    ai: object | None = None
    #: Executor: tool retries with the known-error table, one AI remedy for an
    #: unknown error. Built in runner.build_context, absent in unit tests.
    executor: object | None = None
    #: Persistent model-decision cache (`zer0x/aicache.py`). None when the
    #: operator passed `--no-ai-cache`, or in unit tests that build a context
    #: by hand: a missing cache means "ask every time", never an error.
    ai_cache: object | None = None
    #: Single-shot mode (`--ai-single-shot`): the stages make no model
    #: calls at all. Host kind / crawl depth fall back to the rule-based
    #: defaults, tool remedies fall back to the deterministic error table,
    #: and every remaining question is asked once at the end of the run
    #: (`zer0x/singleshot.py`). A stage that asks anyway is a bug.
    single_shot: bool = False
    #: The provider's AI limit was hit during this run (429 / quota
    #: exhausted). Set by `zer0x/decide.py` the first time a model call
    #: fails that way, and by `runner.run_pipeline` when the preflight
    #: already finds the limit spent. While it is set the run keeps going
    #: on the offline rule-based client (`zer0x resume` / `zer0x reask`
    #: asks the pending decisions again later), and an item the offline
    #: client cannot answer is recorded as pending instead of silently
    #: dropped.
    ai_limit_hit: bool = False
    #: Scan configuration (`config.json`: wordlists + Kiterunner settings),
    #: when the run loaded one. None in unit tests and in runs without a
    #: config file: Kiterunner then stays off, exactly as its default says.
    tool_config: object | None = None
    #: Terminal console (`zer0x/console.py`): banner, colours, live stage
    #: progress. None in unit tests that build a context by hand — stages
    #: then print nothing, exactly as before.
    console: object | None = None
    #: logical tool -> verified binary path ("" = missing/unverified, fall
    #: back). Empty in hand-built unit contexts: logical names are used.
    tool_binaries: dict = field(default_factory=dict)
    #: Manifest recording (zer0x/manifest.py): every external tool
    #: invocation in this run, appended by RecordingToolRunner;
    #: PipelineRunner slices it per stage. Empty in hand-built contexts.
    tool_invocations: list = field(default_factory=list)
    #: logical tool -> verified version string, for the manifest.
    tool_versions: dict = field(default_factory=dict)
    #: Shared HTML response feature cache for this run (v1.17):
    #: crawl seed/homepage, JS harvest and API form reads of the
    #: same exact URL reuse one fetch's extracted links/forms/
    #: config signals instead of re-downloading the page per stage.
    #: In-memory only, bounded LRU; a miss/eviction refetches, so
    #: coverage never depends on the cache. See zer0x/htmlcache.py.
    html_cache: object = field(
        default_factory=lambda: __import__(
            "zer0x.htmlcache", fromlist=["HtmlCache"]).HtmlCache())

    def kiterunner_wordlist(self) -> str:
        """The configured Kiterunner wordlist path, or "" when there is none."""
        config = self.tool_config
        if config is None:
            return ""
        try:
            chosen = config.kiterunner.wordlist or config.wordlists.kiterunner
        except AttributeError:
            return ""
        if not chosen:
            return ""
        from pathlib import Path as _Path

        path = _Path(chosen)
        if path.is_absolute():
            return str(path)
        return str(_Path(config.wordlists.kiterunner_dir) / chosen)

    def note(self, message: str) -> None:
        self.store.append_event("note", reason=message)

    def set_state(self, host: str, to: AssetState, *, reason: str, evidence: str = ""):
        """Transition in the store *and* in memory.

        The store returns a fresh model; leaving the in-memory copy stale is how
        a stage silently keeps working on a host it just moved.
        """
        updated = self.store.transition(host, to, reason=reason, evidence=evidence)
        self.state.hosts[host] = updated
        return updated


@runtime_checkable
class Stage(Protocol):
    name: PipelineStage
    touches_target: bool
    outputs: ArtifactKind

    def run(self, ctx: StageContext) -> Artifact: ...


class PipelineRunner:
    """Runs stages in order, resumes finished ones, and stops at a checkpoint."""

    def __init__(
        self,
        *,
        store: StateStore,
        ctx: StageContext,
        stages: Sequence[Stage],
        checkpoint: Checkpoint,
    ) -> None:
        self.store = store
        self.ctx = ctx
        self.stages = list(stages)
        self.checkpoint = checkpoint
        self._names = [s.name for s in self.stages]
        if len(set(self._names)) != len(self._names):
            raise ValueError("duplicate stage names in pipeline")

    def _order_ok(self) -> None:
        expected = [s.value for s in PipelineStage if s in self._names]
        actual = [s.value for s in self._names]
        if actual != expected:
            raise ValueError(f"stages out of order: {actual} vs {expected}")

    def _fill_manifest(self, run: StageRun, *, counts_in: dict,
                       invocations_from: int, summary: str = "") -> None:
        """Manifest fields for one stage run (zer0x/manifest.py).

        Counts in/out, completeness verdict + reason, the "X of Y
        checked" headline, and the tool invocations this stage made.
        Recording only - it never changes what the stage did.
        """
        from .manifest import checked_summary, completeness, snapshot_counts

        run.counts_in = dict(counts_in)
        run.counts_out = snapshot_counts(self.ctx.state)
        run.input_count = int(counts_in.get("hosts", 0))
        run.output_count = int(run.count)
        verdict, reason = completeness(run.status.value, run.notes, run.error)
        run.completeness = verdict
        run.completeness_reason = reason
        run.checked_summary = checked_summary(
            run.stage.value, input_count=run.input_count,
            output_count=run.output_count, summary=summary)
        invocations = getattr(self.ctx, "tool_invocations", []) or []
        run.tools = [dict(row) for row in invocations[invocations_from:]]

    def run(self) -> list[Artifact]:
        self._order_ok()
        state = self.ctx.state
        # Point 17 (REJECTED by operator decision): no authorization
        # paperwork gate. He explicitly removed --program/--issued/
        # --scope-text and wants simple -d/-s; a stale expiry date in
        # an old saved state is noted informationally (scope-stage
        # note + report) and the run proceeds. Never block here.
        if not state.authorization.covers(utcnow().date()):
            console0 = getattr(self.ctx, "console", None)
            if console0 is not None:
                console0.warn(
                    "saved state carries an authorization expiry date "
                    f"in the past ({state.authorization.expires_on}): "
                    "informational only, run proceeds")
            try:
                self.store.append_event(
                    "authorization_expiry_informational",
                    reason=f"expires_on={state.authorization.expires_on} "
                           "in the past; informational only, run proceeds")
            except Exception:
                pass
        artifacts: list[Artifact] = []
        console = getattr(self.ctx, "console", None)
        total = len([s for s in PipelineStage])
        for stage in self.stages:
            last_status = self.store.last_stage_status(stage.name)
            if last_status in (StageStatus.DONE, StageStatus.SKIPPED):
                # Resume: a finished or operator-skipped stage is not
                # re-run and not re-asked. The one legacy case is a stage
                # that finished under the old after-stage checkpoint and
                # was declined there: ask once more before continuing.
                if (last_status is StageStatus.DONE and stage.touches_target
                        and self.store.checkpoint_status(stage.name) == "declined"):
                    previous = self.store.last_stage_run(stage.name)
                    self._ask(
                        stage,
                        Artifact(
                            kind=stage.outputs,
                            stage=stage.name,
                            count=previous.count if previous else 0,
                            digest=previous.artifact_digest if previous else "",
                        ),
                    )
                if console is not None:
                    word = "skipped by operator" if last_status is StageStatus.SKIPPED else "done"
                    console.line(f"[{stage.name.value}] {word} (resumed, not re-run)")
                continue
            _wall = ""
            try:
                _wall = self.ctx.budget.wall_clock_warning(
                    f"before {stage.name.value}")
            except Exception:
                _wall = ""
            if _wall:
                # Advisory: warn + record, then run the stage anyway.
                # Remaining stages/targets are never skipped by clock.
                if console is not None:
                    console.warn(_wall)
                try:
                    self.store.append_event(
                        "wall_clock_advisory", reason=_wall)
                except Exception:
                    pass
            if stage.touches_target:
                # The checkpoint is BEFORE the stage touches the target:
                # y runs it, s skips only this stage (the rest still
                # run), n stops the whole run. Asking afterwards, as
                # before, could not skip anything.
                ready = Artifact(
                    kind=stage.outputs, stage=stage.name,
                    count=len(state.hosts),
                )
                if self._ask(stage, ready) == "skip":
                    from .manifest import snapshot_counts

                    run = StageRun(
                        stage=stage.name, status=StageStatus.SKIPPED,
                        started_at=utcnow(), finished_at=utcnow(), count=0,
                        notes=["skipped by operator at checkpoint"],
                    )
                    self._fill_manifest(
                        run, counts_in=snapshot_counts(state),
                        invocations_from=len(
                            getattr(self.ctx, "tool_invocations", []) or []))
                    self.store.record_stage(run)
                    self.ctx.state.stage_runs.append(run)
                    artifacts.append(Artifact(
                        kind=stage.outputs, stage=stage.name, count=0,
                        notes=["skipped by operator at checkpoint"],
                    ))
                    if console is not None:
                        console.warn(f"[{stage.name.value}] skipped by operator")
                    continue
            from .manifest import snapshot_counts

            counts_in = snapshot_counts(state)
            invocations_from = len(
                getattr(self.ctx, "tool_invocations", []) or [])
            run = StageRun(stage=stage.name, status=StageStatus.RUNNING, started_at=utcnow())
            self.store.record_stage(run)
            index = list(PipelineStage).index(stage.name) + 1
            if console is not None:
                console.stage_start(stage.name.value, index=index, total=total)
            started = time.monotonic()
            try:
                if console is not None:
                    with console.heartbeat(stage.name.value):
                        artifact = stage.run(self.ctx)
                else:
                    artifact = stage.run(self.ctx)
            except BudgetExhausted as exc:
                run.status = StageStatus.BUDGET_EXHAUSTED
                run.error = str(exc)
                run.finished_at = utcnow()
                self._fill_manifest(run, counts_in=counts_in,
                                    invocations_from=invocations_from)
                self.store.record_stage(run)
                if console is not None:
                    console.stage_failed(stage.name.value,
                                         seconds=time.monotonic() - started,
                                         error=str(exc))
                raise
            except Exception as exc:  # a stage failure stops the run, it does not skip
                run.status = StageStatus.FAILED
                run.error = f"{type(exc).__name__}: {exc}"
                run.finished_at = utcnow()
                self._fill_manifest(run, counts_in=counts_in,
                                    invocations_from=invocations_from)
                self.store.record_stage(run)
                self.ctx.state.stage_runs.append(run)
                try:  # state saved, so a re-run resumes instead of restarting
                    self.store.save(state)
                except Exception:
                    pass
                if console is not None:
                    console.stage_failed(stage.name.value,
                                         seconds=time.monotonic() - started,
                                         error=run.error)
                raise
            if artifact.stage is not stage.name or artifact.kind is not stage.outputs:
                run.status = StageStatus.FAILED
                run.error = "stage returned an artifact it did not declare"
                run.finished_at = utcnow()
                self._fill_manifest(run, counts_in=counts_in,
                                    invocations_from=invocations_from)
                self.store.record_stage(run)
                raise ArtifactMismatch(f"{stage.name.value} returned {artifact.kind.value}")
            run.status = StageStatus.DONE
            run.count = artifact.count
            _notes = list(artifact.notes)
            try:
                _wall_after = self.ctx.budget.wall_clock_warning(
                    stage.name.value)
            except Exception:
                _wall_after = ""
            if _wall_after:
                _notes.insert(0, _wall_after)
                if console is not None:
                    console.warn(_wall_after)
            run.notes = _notes[:24]
            run.artifact_digest = artifact.digest
            run.finished_at = utcnow()
            self._fill_manifest(run, counts_in=counts_in,
                                invocations_from=invocations_from,
                                summary=artifact.summary)
            self.store.record_stage(run)
            self.ctx.state.stage_runs.append(run)
            artifacts.append(artifact)
            if console is not None:
                # A fast-but-incomplete stage must not read as
                # fast-and-complete: if its notes record a fallback,
                # timeout, truncation or unchecked items, the result
                # line says INCOMPLETE with the first such note.
                markers = ("did not run", "timed out", "incomplete",
                           "truncated", "not checked", "unchecked",
                           "only the apex", "falling back", "fallback")
                warning = next(
                    (note for note in artifact.notes
                     if any(marker in note.lower() for marker in markers)),
                    "")
                parts = [artifact.summary] if artifact.summary else []
                if run.checked_summary and run.checked_summary not in parts:
                    parts.append(run.checked_summary)
                if warning:
                    parts.append(f"INCOMPLETE: {warning[:140]}")
                console.stage_done(
                    stage.name.value, count=artifact.count,
                    seconds=time.monotonic() - started,
                    note="; ".join(parts))
        # A finished run always leaves a clean JSON behind, next to the report.
        export_run_json(state, self.ctx.workdir / f"run-{state.run_id}.json")
        return artifacts

    def _ask(self, stage: Stage, artifact: Artifact) -> str:
        """Ask the checkpoint; return "run" or "skip", raise to stop."""
        question = (
            f"{artifact.count} items ready. Run the {stage.name.value} stage, "
            "skip only this stage, or stop the run?"
        )
        try:
            decision = self.checkpoint.confirm(stage.name, artifact, question)
        except AwaitingReview:
            self.store.decline_checkpoint(stage.name, note=question)
            raise
        if decision == "skip":
            self.store.skip_checkpoint(stage.name, note=f"{artifact.count} items")
            return "skip"
        self.store.grant_checkpoint(stage.name, note=f"{artifact.count} items")
        return "run"
