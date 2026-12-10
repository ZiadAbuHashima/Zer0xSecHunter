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

    @classmethod
    def of(cls, kind: ArtifactKind, stage: PipelineStage, items: Sequence[object], notes: Sequence[str] = ()) -> "Artifact":
        return cls(
            kind=kind,
            stage=stage,
            count=len(items),
            digest=_digest([getattr(i, "key", getattr(i, "host", i)) for i in items]),
            notes=list(notes),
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
                if self.scope.fixture_mode and (ip.is_loopback or ip.is_private):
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

    def _throttle(self, host: str) -> _Throttle:
        return self._hosts.setdefault(host, _Throttle(interval=self.base_interval))

    def acquire(self, host: str, *, group: str | None = None) -> float:
        """Block until this host may be hit. Returns seconds waited."""
        t = self._throttle(host)
        if t.hard_blocked:
            raise HostBlocked(host, t.reason)
        waited = 0.0
        while True:
            now = self._clock()
            ready_at = t.next_at
            if group and group in self._groups:
                ready_at = max(ready_at, self._groups[group])
            if self.global_interval:
                ready_at = max(ready_at, self._global_next)
            if ready_at <= now:
                break
            delay = ready_at - now
            self._sleep(delay)
            waited += delay
        now = self._clock()
        t.next_at = now + t.interval
        if self.global_interval:
            self._global_next = now + self.global_interval
        return waited

    def allow_tool_call(self, host: str, tool: str) -> bool:
        """Max N attempts per (host, tool), so a broken tool cannot loop forever."""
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
            t.interval = min(t.interval * 2, self.max_interval)
            t.next_at = now + cooldown
            self._mark_group(group, now + cooldown)
            if t.consecutive_blocks >= self.block_after_consecutive:
                t.hard_blocked = True
                t.reason = f"http_{status_code}_x{t.consecutive_blocks}"
                return ResponseVerdict.HARD_BLOCK
            return ResponseVerdict.SLOW_DOWN

        t.consecutive_blocks = 0
        t.interval = self.base_interval
        return ResponseVerdict.OK

    def _mark_group(self, group: str | None, until: float) -> None:
        if group:
            self._groups[group] = max(self._groups.get(group, 0.0), until)

    def is_blocked(self, host: str) -> bool:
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
        self._kiterunner = 0

    def check(self) -> None:
        if self._clock() - self._started > self.limits.max_wall_clock_s:
            raise BudgetExhausted("wall clock limit reached")

    def take_host(self) -> None:
        self.check()
        if self.hosts >= self.limits.max_hosts_crawl:
            raise BudgetExhausted(f"host limit {self.limits.max_hosts_crawl} reached")
        self.hosts += 1

    def take_page(self, host: str, phase: CrawlPhase = CrawlPhase.SHALLOW) -> None:
        self.check()
        cap = (
            self.limits.shallow_pages_per_host
            if phase is CrawlPhase.SHALLOW
            else self.limits.deep_pages_per_host
        )
        key = (host, phase)
        used = self.pages.get(key, 0)
        if used >= cap:
            raise BudgetExhausted(f"{host}: {phase.value} page limit {cap} reached")
        self.pages[key] = used + 1

    def pages_used(self, host: str) -> int:
        return sum(n for (h, _), n in self.pages.items() if h == host)

    def take_wayback(self, host: str) -> None:
        used = self.wayback.get(host, 0)
        if used >= self.limits.max_wayback_urls_per_host:
            raise BudgetExhausted(f"{host}: wayback limit reached")
        self.wayback[host] = used + 1

    def take_api_probe(self) -> None:
        if self._api_probes >= self.limits.max_api_probes:
            raise BudgetExhausted(f"api probes exhausted at {self.limits.max_api_probes}")
        self._api_probes += 1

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
    def confirm(self, stage: PipelineStage, artifact: Artifact, question: str) -> None: ...


class ManualCheckpoint:
    """Prints what the stage produced and waits for a typed yes.

    A stage that touches a live target does not advance on its own. Non-
    interactive runs (cron, CI) must supply a pre-answered map, which is the
    operator's recorded decision rather than a default.
    """

    def __init__(
        self,
        answers: dict[PipelineStage, bool] | None = None,
        *,
        ask: Callable[[str], str] | None = None,
        stream=None,
    ) -> None:
        self.answers = answers or {}
        self._ask = ask or input
        self._stream = stream or sys.stderr

    def confirm(self, stage: PipelineStage, artifact: Artifact, question: str) -> None:
        if stage in self.answers:
            if not self.answers[stage]:
                raise AwaitingReview(stage, artifact, "operator declined")
            return
        if not sys.stdin.isatty():
            raise AwaitingReview(stage, artifact, f"{question} (no interactive operator)")
        print(f"\n[{stage.value}] {artifact.kind.value}: {artifact.count} items", file=self._stream)
        print(question, file=self._stream)
        reply = self._ask("continue? [y/N] ").strip().lower()
        if reply not in {"y", "yes"}:
            raise AwaitingReview(stage, artifact, "operator declined")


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
        """Deterministic flag selection: ICMP-refused and Windows cases are rules,
        not something to hand to a model mid-run."""
        args = ["-Pn", "-T3", "--max-retries", "2"]
        if profile.nmap_profile == "service":
            args += ["-sV", "--version-light"]
        elif profile.nmap_profile == "vuln_opt_in":
            args += ["-sV", "--script", "vuln"]
        if self.nmap_can_use_raw_sockets and profile.nmap_profile != "safe":
            args += ["-O", "--osscan-limit"]
        args += profile.nmap_extra_args
        return args


def probe_environment() -> Environment:
    env = Environment(
        nmap=shutil.which("nmap") is not None,
        subfinder=shutil.which("subfinder") is not None,
        katana=shutil.which("katana") is not None,
        httpx=shutil.which("httpx") is not None,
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

    def run(self) -> list[Artifact]:
        self._order_ok()
        state = self.ctx.state
        if not state.authorization.covers(utcnow().date()):
            raise PermissionError("authorization expired: refusing to run")
        artifacts: list[Artifact] = []
        for stage in self.stages:
            if self.store.last_stage_status(stage.name) is StageStatus.DONE:
                # A finished target-touching stage still needs its checkpoint on
                # resume, but it must not scan the target a second time.
                if stage.touches_target and self.store.checkpoint_status(stage.name) != "granted":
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
                continue
            self.ctx.budget.check()
            run = StageRun(stage=stage.name, status=StageStatus.RUNNING, started_at=utcnow())
            self.store.record_stage(run)
            try:
                artifact = stage.run(self.ctx)
            except BudgetExhausted as exc:
                run.status = StageStatus.BUDGET_EXHAUSTED
                run.error = str(exc)
                run.finished_at = utcnow()
                self.store.record_stage(run)
                raise
            except Exception as exc:  # a stage failure stops the run, it does not skip
                run.status = StageStatus.FAILED
                run.error = f"{type(exc).__name__}: {exc}"
                run.finished_at = utcnow()
                self.store.record_stage(run)
                raise
            if artifact.stage is not stage.name or artifact.kind is not stage.outputs:
                run.status = StageStatus.FAILED
                run.error = "stage returned an artifact it did not declare"
                run.finished_at = utcnow()
                self.store.record_stage(run)
                raise ArtifactMismatch(f"{stage.name.value} returned {artifact.kind.value}")
            run.status = StageStatus.DONE
            run.count = artifact.count
            run.notes = list(artifact.notes)[:24]
            run.artifact_digest = artifact.digest
            run.finished_at = utcnow()
            self.store.record_stage(run)
            self.ctx.state.stage_runs.append(run)
            artifacts.append(artifact)

            if stage.touches_target:
                self._ask(stage, artifact)
        # A finished run always leaves a clean JSON behind, next to the report.
        export_run_json(state, self.ctx.workdir / f"run-{state.run_id}.json")
        return artifacts

    def _ask(self, stage: Stage, artifact: Artifact) -> None:
        question = f"{artifact.count} items ready. Continue to the next stage?"
        try:
            self.checkpoint.confirm(stage.name, artifact, question)
        except AwaitingReview:
            self.store.decline_checkpoint(stage.name, note=question)
            raise
        self.store.grant_checkpoint(stage.name, note=f"{artifact.count} items")
