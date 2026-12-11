"""One governed door for every outbound request.

Before this module existed, each stage called a fetcher directly, so the scope
gate, the rate limiter and the budget were conventions a stage had to remember.
Now there is exactly one path out:

    url -> scope gate -> rate limiter -> budget -> transport -> record

A stage cannot spend a request the run has not budgeted, cannot reach a host the
gate refuses, and cannot fetch without leaving a record. The transport is a
protocol so tests never touch the network.
"""

from __future__ import annotations

import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol, runtime_checkable
from urllib.parse import urlsplit

from .interfaces import BudgetExhausted, HostRateLimiter, ScopeGate, parse_retry_after
from .state import utcnow

DEFAULT_MAX_BYTES = 2_000_000
DEFAULT_TIMEOUT_S = 20.0


@dataclass(frozen=True)
class Response:
    url: str
    status: int
    headers: dict[str, str]
    content_type: str
    body: str
    bytes: int = 0

    def as_tuple(self) -> tuple[int, dict[str, str], str, str]:
        return self.status, self.headers, self.content_type, self.body


@dataclass
class RequestRecord:
    url: str
    host: str
    purpose: str
    status: int = 0
    bytes: int = 0
    error: str = ""
    at: datetime = field(default_factory=utcnow)


class ScopeRefusal(RuntimeError):
    def __init__(self, url: str, reason: str) -> None:
        super().__init__(f"{url}: refused by the scope gate ({reason})")
        self.url = url
        self.reason = reason


@runtime_checkable
class HttpTransport(Protocol):
    def get(self, url: str, *, timeout_s: float, max_bytes: int) -> Response: ...


class UrllibTransport:
    """Standard library only: nothing to install on his Kali box.

    `user_agents` is the operator's rotation, from the profile. Empty means the
    tool's own name, which is honest: an empty list must not silently become a
    fake browser string.
    """

    def __init__(
        self,
        user_agents: list[str] | None = None,
        *,
        default_user_agent: str = "zer0x/1.3",
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.user_agents = [ua for ua in (user_agents or []) if ua and ua.strip()]
        self.default_user_agent = default_user_agent
        #: Authenticated crawling: headers from config only (ToolConfig.auth).
        #: Sent on every request this transport makes. The values live only
        #: in memory here — never written to run.db, never logged — and the
        #: report masks them. See `config.AuthSettings`.
        self.extra_headers = dict(extra_headers or {})
        self.used_user_agents: list[str] = []
        self._next = 0
        self._lock = threading.Lock()

    def _user_agent(self) -> str:
        if not self.user_agents:
            return self.default_user_agent
        with self._lock:
            agent = self.user_agents[self._next % len(self.user_agents)]
            self._next += 1
            return agent

    def get(self, url: str, *, timeout_s: float = DEFAULT_TIMEOUT_S, max_bytes: int = DEFAULT_MAX_BYTES) -> Response:
        agent = self._user_agent()
        self.used_user_agents.append(agent)
        headers = {"User-Agent": agent}
        headers.update(self.extra_headers)
        request = urllib.request.Request(url, method="GET", headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=timeout_s) as raw:
                body = raw.read(max_bytes)
                text = body.decode("utf-8", errors="replace")
                headers = {k.lower(): v for k, v in raw.headers.items()}
                return Response(
                    url=url,
                    status=getattr(raw, "status", 0) or 0,
                    headers=headers,
                    content_type=headers.get("content-type", ""),
                    body=text,
                    bytes=len(body),
                )
        except urllib.error.HTTPError as exc:  # 4xx/5xx still carries a body and headers
            body = exc.read(max_bytes) if hasattr(exc, "read") else b""
            text = body.decode("utf-8", errors="replace")
            headers = {k.lower(): v for k, v in (exc.headers or {}).items()}
            return Response(
                url=url,
                status=exc.code,
                headers=headers,
                content_type=headers.get("content-type", ""),
                body=text,
                bytes=len(body),
            )


class GovernedClient:
    """The only object a stage may use to touch the network."""

    def __init__(
        self,
        transport: HttpTransport,
        *,
        gate: ScopeGate,
        limiter: HostRateLimiter | None = None,
        budget=None,
        max_bytes: int = DEFAULT_MAX_BYTES,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        concurrency=None,
        respect_retry_after: bool = True,
        retry_after_cap_s: float = 300.0,
        retry_after_retries: int = 1,
        sleep=time.sleep,
    ) -> None:
        self.transport = transport
        self.gate = gate
        self.limiter = limiter
        self.budget = budget
        self.max_bytes = max_bytes
        self.timeout_s = timeout_s
        self.records: list[RequestRecord] = []
        self._records_lock = threading.Lock()
        self.concurrency = concurrency
        self.respect_retry_after = respect_retry_after
        self.retry_after_cap_s = retry_after_cap_s
        self.retry_after_retries = retry_after_retries
        self.sleep = sleep
        self.retry_after_waits: list[float] = []

    # -- public, intent-specific ---------------------------------------- #

    def page(self, url: str) -> tuple[int, dict[str, str], str, str]:
        """A crawled page. Costs one page from the host's crawl budget."""
        host = self._host(url)
        self._charge(lambda: self.budget.take_page(host))
        return self._get(url, purpose="page").as_tuple()

    def script(self, url: str) -> tuple[int, dict[str, str], str, str]:
        """A JS bundle. Counted per host by the stage, not as a crawled page."""
        return self._get(url, purpose="script").as_tuple()

    def api(self, url: str) -> tuple[int, dict[str, str], str, str]:
        """A spec document or one endpoint probe. Costs one probe."""
        self._charge(lambda: self.budget.take_api_probe())
        return self._get(url, purpose="api").as_tuple()

    #: Third-party passive sources: querying them does not touch the
    #: target. Only these hosts, only GET, still recorded + limited.
    PASSIVE_HOSTS = frozenset({"crt.sh", "web.archive.org"})

    def passive(self, url: str, *, max_bytes: int | None = None,
                timeout_s: float | None = None) -> tuple[int, dict[str, str], str, str]:
        host = self._host(url)
        if host not in self.PASSIVE_HOSTS:
            raise ScopeRefusal(url, "passive_host_not_allowlisted")
        return self._get(url, purpose="passive", max_bytes=max_bytes,
                         timeout_s=timeout_s, passive=True).as_tuple()

    def raw(self, url: str, *, purpose: str = "raw", max_bytes: int | None = None) -> Response:
        return self._get(url, purpose=purpose, max_bytes=max_bytes)

    def probe(self, url: str, *, max_bytes: int | None = None,
              timeout_s: float | None = None) -> tuple[int, dict[str, str], str, str]:
        """A liveness check. Gate, limiter and record apply; no crawl budget.

        A probe is not a crawled page: charging it against the page cap would let
        a host with a slow HTTP server eat the crawl budget it needs later.
        `timeout_s` overrides the page timeout: a filtered host must fail
        in seconds (ScanProfile.probe_timeout_s), not sit out 15s twice.
        """
        return self._get(url, purpose="probe", max_bytes=max_bytes,
                         timeout_s=timeout_s).as_tuple()

    def get(self, url: str, *, max_bytes: int | None = None,
            timeout_s: float | None = None) -> tuple[int, dict[str, str], str, str]:
        """`UrlFetcher` shape. Same as probe: a plain GET is a probe here."""
        return self.probe(url, max_bytes=max_bytes, timeout_s=timeout_s)

    # -- internals ------------------------------------------------------ #

    def _host(self, url: str) -> str:
        return (urlsplit(url).hostname or "").lower()

    def _charge(self, charge) -> None:
        if self.budget is not None:
            charge()

    def _get(self, url: str, *, purpose: str, max_bytes: int | None = None,
             timeout_s: float | None = None, passive: bool = False) -> Response:
        decision = self.gate.check(url)
        if passive and self._host(url) in self.PASSIVE_HOSTS:
            # crt.sh / Wayback CDX: read-only third-party query about
            # the apex, no request reaches the target. Scope gate
            # still applies to everything else.
            from .interfaces import ScopeDecision
            decision = ScopeDecision(True, self._host(url), "passive_source")
        if not decision.allowed:
            raise ScopeRefusal(url, decision.reason)
        if urlsplit(url).scheme not in ("http", "https"):
            raise ScopeRefusal(url, "scheme")
        host = decision.host or self._host(url)
        attempt = 0
        while True:
            if self.limiter is not None:
                if self.limiter.is_blocked(host):
                    raise ScopeRefusal(url, "host_blocked")
                self.limiter.acquire(host)
            try:
                effective_timeout = timeout_s if timeout_s is not None else self.timeout_s
                if self.concurrency is not None:
                    with self.concurrency.slot():
                        response = self.transport.get(
                            url, timeout_s=effective_timeout, max_bytes=max_bytes or self.max_bytes
                        )
                else:
                    response = self.transport.get(
                        url, timeout_s=effective_timeout, max_bytes=max_bytes or self.max_bytes
                    )
            except Exception as exc:
                with self._records_lock:
                    self.records.append(RequestRecord(url=url, host=host, purpose=purpose,
                                                      error=f"{type(exc).__name__}: {exc}"))
                raise
            with self._records_lock:
                self.records.append(
                    RequestRecord(url=url, host=host, purpose=purpose, status=response.status, bytes=response.bytes)
                )
            # Adaptive rate (reconFTW-style): 429/503 halves this
            # host's rate via the limiter, success recovers it x1.2.
            # Only 429/503 are wired here - a plain 403 is often a
            # real app answer, not a rate signal, and hard-blocking
            # on it would lose coverage. Events are recorded on the
            # limiter and surfaced in the report.
            if self.limiter is not None and response.status in (429, 503):
                self.limiter.note_response(
                    host, response.status,
                    retry_after=response.headers.get("retry-after"))
            elif self.limiter is not None and 200 <= response.status < 400:
                self.limiter.note_response(host, response.status)
            if (
                self.respect_retry_after
                and attempt < self.retry_after_retries
                and response.status in (429, 503)
            ):
                wait = parse_retry_after(response.headers.get("retry-after", ""))
                if wait:
                    wait = min(float(wait), float(self.retry_after_cap_s))
                    self.retry_after_waits.append(wait)
                    self.sleep(wait)
                    attempt += 1
                    continue
            return response

    # -- reporting ------------------------------------------------------ #

    def summary(self) -> dict:
        by_purpose: dict[str, int] = {}
        for record in self.records:
            by_purpose[record.purpose] = by_purpose.get(record.purpose, 0) + 1
        return {
            "requests": len(self.records),
            "by_purpose": dict(sorted(by_purpose.items())),
            "bytes": sum(r.bytes for r in self.records),
            "errors": sum(1 for r in self.records if r.error),
            "retry_after_waits_s": round(sum(self.retry_after_waits), 3),
        }
