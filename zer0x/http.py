"""One governed door for every outbound request.

Before this module existed, each stage called a fetcher directly, so the scope
gate, the rate limiter and the budget were conventions a stage had to remember.
Now there is exactly one path out:

    url -> scope gate -> rate limiter -> budget -> transport -> record

A stage cannot spend a request the run has not budgeted, cannot reach a host the
gate refuses, and cannot fetch without leaving a record. The transport is a
protocol so tests never touch the network.

Two policies are enforced here, not left to stages (phase-1 audit, points
1/2/7):

* **Auth never leaves the target.**  Authorization/Cookie headers from config
  are target credentials.  They are sent only on the first, in-scope request
  (and same-host redirects); passive third-party sources (crt.sh, Wayback)
  use a separate external transport and an explicitly empty header set, and
  a redirect that changes host or downgrades https->http strips them.
* **Redirects are revalidated hop by hop.**  The transport never follows a
  redirect itself (urllib's default handler would forward auth headers to
  whatever host the target named).  This client follows manually: every hop
  is scope-checked before it is requested, a hop that would leave scope (or
  leave the passive allowlist) is NOT requested - the 3xx response itself is
  returned with the chain recorded - and the chain is capped.
* **Size limits are explicit and truncation is recorded.**  Every response
  carries bytes read, the limit applied, whether it was truncated and its
  content type, so a cut-off JS bundle or spec is partial on the record,
  never silently incomplete.
"""

from __future__ import annotations

import inspect
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Protocol, runtime_checkable
from urllib.parse import urljoin, urlsplit

from .interfaces import BudgetExhausted, HostRateLimiter, ScopeGate, parse_retry_after
from .state import utcnow

DEFAULT_MAX_BYTES = 2_000_000
DEFAULT_TIMEOUT_S = 20.0
#: Redirect hops followed before giving up (the chain is still recorded).
MAX_REDIRECTS = 10
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


@dataclass(frozen=True)
class Response:
    url: str
    status: int
    headers: dict[str, str]
    content_type: str
    body: str
    bytes: int = 0
    #: Final URL after followed redirects (== url when none were followed).
    final_url: str = ""
    #: One dict per redirect hop seen: {from, to, status, followed,
    #: auth_stripped, reason}.  A refused hop is recorded, not requested.
    redirect_chain: tuple = ()
    #: Response-size metadata: the limit applied and whether the body was
    #: cut at it.  `bytes` is the bytes kept/read.
    max_bytes: int = 0
    truncated: bool = False
    #: e.g. "max_redirects" / "redirect_out_of_scope" when following stopped.
    redirect_error: str = ""

    def as_tuple(self) -> tuple[int, dict[str, str], str, str]:
        return self.status, self.headers, self.content_type, self.body

    @property
    def bytes_read(self) -> int:
        return self.bytes


@dataclass
class RequestRecord:
    url: str
    host: str
    purpose: str
    status: int = 0
    bytes: int = 0
    error: str = ""
    at: datetime = field(default_factory=utcnow)
    final_url: str = ""
    redirect_chain: tuple = ()
    max_bytes: int = 0
    truncated: bool = False
    content_type: str = ""


class ScopeRefusal(RuntimeError):
    def __init__(self, url: str, reason: str) -> None:
        super().__init__(f"{url}: refused by the scope gate ({reason})")
        self.url = url
        self.reason = reason


@runtime_checkable
class HttpTransport(Protocol):
    def get(self, url: str, *, timeout_s: float, max_bytes: int,
            headers: dict[str, str] | None = None,
            method: str = "GET") -> Response: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never auto-follow: a 3xx is returned to the governed client, which
    scope-checks each hop and strips auth before following.  Returning None
    makes urllib raise HTTPError for the 3xx, carrying status + Location."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


class UrllibTransport:
    """Standard library only: nothing to install on his Kali box.

    `user_agents` is the operator's rotation, from the profile. Empty means the
    tool's own name, which is honest: an empty list must not silently become a
    fake browser string.

    `extra_headers` are the target auth headers (config only).  They are the
    default for a bare `get()` (direct callers), but the governed client
    always passes an explicit per-request `headers` set - the auth headers
    for an in-scope target request, `{}` for passive/external/redirected
    requests - so target credentials can never ride along to a third party.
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
        #: The values live only in memory here — never written to run.db,
        #: never logged.  See `config.AuthSettings`.
        self.extra_headers = dict(extra_headers or {})
        self.used_user_agents: list[str] = []
        self._next = 0
        self._lock = threading.Lock()
        self._opener = urllib.request.build_opener(_NoRedirect)

    def _user_agent(self) -> str:
        if not self.user_agents:
            return self.default_user_agent
        with self._lock:
            agent = self.user_agents[self._next % len(self.user_agents)]
            self._next += 1
            return agent

    def _read(self, raw, url: str, status: int, headers: dict[str, str],
              max_bytes: int) -> Response:
        # Read one byte past the limit so truncation is a fact, not a guess
        # from "body length == limit" (an exact-fit body is complete).
        body = raw.read(max_bytes + 1) if hasattr(raw, "read") else b""
        truncated = len(body) > max_bytes
        if not truncated:
            declared = headers.get("content-length", "")
            if declared.isdigit() and int(declared) > max_bytes:
                truncated = True
        body = body[:max_bytes]
        return Response(
            url=url,
            status=status,
            headers=headers,
            content_type=headers.get("content-type", ""),
            body=body.decode("utf-8", errors="replace"),
            bytes=len(body),
            final_url=url,
            max_bytes=max_bytes,
            truncated=truncated,
        )

    def get(self, url: str, *, timeout_s: float = DEFAULT_TIMEOUT_S,
            max_bytes: int = DEFAULT_MAX_BYTES,
            headers: dict[str, str] | None = None,
            method: str = "GET") -> Response:
        agent = self._user_agent()
        self.used_user_agents.append(agent)
        sent = {"User-Agent": agent}
        sent.update(self.extra_headers if headers is None else headers)
        request = urllib.request.Request(url, method=method.upper(), headers=sent)
        try:
            with self._opener.open(request, timeout=timeout_s) as raw:
                raw_headers = {k.lower(): v for k, v in raw.headers.items()}
                return self._read(raw, url, getattr(raw, "status", 0) or 0,
                                  raw_headers, max_bytes)
        except urllib.error.HTTPError as exc:
            # 3xx (redirects are not followed here), 4xx and 5xx all still
            # carry a status, headers (Location!) and a body.
            raw_headers = {k.lower(): v for k, v in (exc.headers or {}).items()}
            return self._read(exc, url, exc.code, raw_headers, max_bytes)


def _accepts(transport, name: str) -> bool:
    try:
        params = inspect.signature(transport.get).parameters
    except (TypeError, ValueError):
        return False
    return name in params or any(
        p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())


def _accepts_headers(transport) -> bool:
    """True when the transport's get() takes the per-request headers set.

    Test doubles written against the old protocol (url/timeout/max_bytes)
    keep working; they carry no auth headers of their own, and the client
    still scope-checks every redirect hop before calling them again.
    """
    try:
        params = inspect.signature(transport.get).parameters
    except (TypeError, ValueError):
        return False
    if "headers" in params:
        return True
    return any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())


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
        auth_headers: dict[str, str] | None = None,
        external_transport: HttpTransport | None = None,
        max_redirects: int = MAX_REDIRECTS,
    ) -> None:
        self.transport = transport
        #: Separate transport for passive third-party sources.  It is built
        #: without auth headers; when the caller did not supply one, the
        #: client still passes an explicit empty header set on every
        #: external request, so a single shared transport cannot leak.
        self.external_transport = external_transport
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
        self.max_redirects = max(0, int(max_redirects))
        if auth_headers is None:
            # Legacy construction: the target transport carried the auth
            # headers.  Adopt them as the client's target-only set so the
            # passive/redirect stripping below still applies.
            auth_headers = dict(getattr(transport, "extra_headers", {}) or {})
        self.auth_headers = dict(auth_headers)

    # -- public, intent-specific ---------------------------------------- #
    # Every method takes an explicit max_bytes: the caller's limit is the
    # limit the transport reads at, never silently the client's default.

    def page(self, url: str, *, max_bytes: int | None = None) -> tuple[int, dict[str, str], str, str]:
        """A crawled page. Costs one page from the host's crawl budget."""
        host = self._host(url)
        self._charge(lambda: self.budget.take_page(host))
        return self._get(url, purpose="page", max_bytes=max_bytes).as_tuple()

    def script(self, url: str, *, max_bytes: int | None = None) -> tuple[int, dict[str, str], str, str]:
        """A JS bundle. Counted per host by the stage, not as a crawled page."""
        return self._get(url, purpose="script", max_bytes=max_bytes).as_tuple()

    def api(self, url: str, *, max_bytes: int | None = None,
            method: str = "GET") -> tuple[int, dict[str, str], str, str]:
        """One discovered-endpoint probe. Costs one endpoint probe."""
        self._charge(lambda: self.budget.take_api_probe())
        return self._get(url, purpose="api", max_bytes=max_bytes,
                         method=method).as_tuple()

    def spec(self, url: str, *, max_bytes: int | None = None) -> tuple[int, dict[str, str], str, str]:
        """One OpenAPI spec attempt. Costs one SPEC probe (v1.17):
        its own budget, never the endpoint-probe budget."""
        self._charge(lambda: self.budget.take_spec_probe())
        return self._get(url, purpose="spec", max_bytes=max_bytes).as_tuple()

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
              timeout_s: float | None = None,
              auth: bool = True,
              extra_headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], str, str]:
        """A liveness check. Gate, limiter and record apply; no crawl budget.

        A probe is not a crawled page: charging it against the page cap would let
        a host with a slow HTTP server eat the crawl budget it needs later.
        `timeout_s` overrides the page timeout: a filtered host must fail
        in seconds (ScanProfile.probe_timeout_s), not sit out 15s twice.
        `auth=False` sends no config credentials: the exposed-file /
        source-map checks must prove public reachability, not
        reachability with the operator's own session.
        """
        return self._get(url, purpose="probe", max_bytes=max_bytes,
                         timeout_s=timeout_s, auth=auth,
                         extra_headers=extra_headers).as_tuple()

    def get(self, url: str, *, max_bytes: int | None = None,
            timeout_s: float | None = None) -> tuple[int, dict[str, str], str, str]:
        """`UrlFetcher` shape. Same as probe: a plain GET is a probe here."""
        return self.probe(url, max_bytes=max_bytes, timeout_s=timeout_s)

    def fetch_response(self, url: str, *, kind: str = "probe",
                       max_bytes: int | None = None,
                       timeout_s: float | None = None,
                       auth: bool = True,
                       extra_headers: dict[str, str] | None = None,
                       method: str = "GET") -> Response:
        """Like the tuple methods, but returns the full Response so the
        caller can record truncation / redirect metadata.  Budget charging
        matches the kind (`page` costs a page, `api` costs an endpoint
        probe, `spec` costs a spec probe on its separate budget)."""
        if kind == "page":
            host = self._host(url)
            self._charge(lambda: self.budget.take_page(host))
            return self._get(url, purpose="page", max_bytes=max_bytes,
                             timeout_s=timeout_s, extra_headers=extra_headers)
        if kind == "api":
            self._charge(lambda: self.budget.take_api_probe())
            return self._get(url, purpose="api", max_bytes=max_bytes,
                             timeout_s=timeout_s, extra_headers=extra_headers,
                             method=method)
        if kind == "spec":
            # Separate spec budget: spec discovery cannot starve
            # probing of endpoints that were actually discovered.
            self._charge(lambda: self.budget.take_spec_probe())
            return self._get(url, purpose="spec", max_bytes=max_bytes,
                             timeout_s=timeout_s, extra_headers=extra_headers)
        if kind == "passive":
            if self._host(url) not in self.PASSIVE_HOSTS:
                raise ScopeRefusal(url, "passive_host_not_allowlisted")
            return self._get(url, purpose="passive", max_bytes=max_bytes,
                             timeout_s=timeout_s, passive=True)
        return self._get(url, purpose=kind, max_bytes=max_bytes,
                         timeout_s=timeout_s, auth=auth,
                         extra_headers=extra_headers)

    # -- internals ------------------------------------------------------ #

    def _host(self, url: str) -> str:
        return (urlsplit(url).hostname or "").lower()

    def _charge(self, charge) -> None:
        if self.budget is not None:
            charge()

    def _call_transport(self, transport, url: str, *, timeout_s: float,
                        max_bytes: int, headers: dict[str, str],
                        method: str = "GET") -> Response:
        kwargs: dict = {"timeout_s": timeout_s, "max_bytes": max_bytes}
        if _accepts_headers(transport):
            kwargs["headers"] = headers
        if method.upper() != "GET":
            if not _accepts(transport, "method"):
                raise ScopeRefusal("", f"transport cannot send {method.upper()}")
            kwargs["method"] = method.upper()
        if self.concurrency is not None:
            with self.concurrency.slot():
                return transport.get(url, **kwargs)
        return transport.get(url, **kwargs)

    def _get(self, url: str, *, purpose: str, max_bytes: int | None = None,
             timeout_s: float | None = None, passive: bool = False,
             auth: bool = True,
             extra_headers: dict[str, str] | None = None,
             method: str = "GET") -> Response:
        if method.upper() not in ("GET", "HEAD"):
            raise ScopeRefusal(url, f"method_not_allowed:{method.upper()}")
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
        limit = int(max_bytes) if max_bytes else self.max_bytes
        effective_timeout = timeout_s if timeout_s is not None else self.timeout_s
        attempt = 0
        while True:
            response = self._follow(url, purpose=purpose, limit=limit,
                                    timeout_s=effective_timeout, passive=passive,
                                    auth=auth, extra_headers=extra_headers,
                                    method=method)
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

    def _follow(self, url: str, *, purpose: str, limit: int,
                timeout_s: float, passive: bool, auth: bool = True,
                extra_headers: dict[str, str] | None = None,
                method: str = "GET") -> Response:
        """One request plus its manually validated redirect chain."""
        transport = (self.external_transport
                     if passive and self.external_transport is not None
                     else self.transport)
        # Auth is target-only: passive/external requests start with an
        # explicitly empty set, never the transport's defaults.
        # Non-credential caller headers (e.g. browser-like UA/Accept for a
        # liveness recheck) ride along; auth headers remain target-only and
        # are the only part stripped on a cross-host/downgrade hop.
        plain_headers: dict[str, str] = {} if passive else dict(extra_headers or {})
        headers: dict[str, str] = dict(plain_headers)
        if not passive and auth:
            headers.update(self.auth_headers)
        chain: list[dict] = []
        current = url
        redirect_error = ""
        while True:
            host = self._host(current)
            if self.limiter is not None:
                if self.limiter.is_blocked(host):
                    raise ScopeRefusal(current, "host_blocked")
                self.limiter.acquire(host)
            try:
                response = self._call_transport(
                    transport, current, timeout_s=timeout_s,
                    max_bytes=limit, headers=headers, method=method)
            except Exception as exc:
                with self._records_lock:
                    self.records.append(RequestRecord(
                        url=current, host=host, purpose=purpose,
                        error=f"{type(exc).__name__}: {exc}",
                        max_bytes=limit))
                raise
            # Fill size metadata for transports that do not report it.
            if not response.max_bytes:
                response = replace(
                    response, max_bytes=limit,
                    truncated=response.truncated or response.bytes > limit)
            location = (response.headers.get("location") or "").strip()
            is_redirect = response.status in REDIRECT_STATUSES and bool(location)
            next_url = urljoin(current, location) if is_redirect else ""
            followed = False
            auth_stripped = False
            reason = ""
            if is_redirect:
                if len(chain) >= self.max_redirects:
                    reason = "max_redirects"
                    redirect_error = "max_redirects"
                elif urlsplit(next_url).scheme not in ("http", "https"):
                    reason = "redirect_scheme_refused"
                    redirect_error = reason
                elif passive and self._host(next_url) not in self.PASSIVE_HOSTS:
                    # A passive source redirecting elsewhere is not followed:
                    # the allowlist is the whole permission.
                    reason = "redirect_outside_passive_allowlist"
                    redirect_error = reason
                elif not passive and not self.gate.check(next_url).allowed:
                    # Leaving scope: the hop is recorded, never requested,
                    # and the 3xx itself is the result (a redirect to an
                    # external login is evidence, not an error).
                    reason = "redirect_out_of_scope"
                    redirect_error = reason
                else:
                    followed = True
                    # Auth survives only a same-host, non-downgrading hop.
                    same_host = self._host(next_url) == host
                    downgrade = (urlsplit(current).scheme == "https"
                                 and urlsplit(next_url).scheme == "http")
                    if headers and (not same_host or downgrade):
                        auth_stripped = headers != plain_headers
                        headers = dict(plain_headers)
                chain.append({
                    "from": current, "to": next_url,
                    "status": response.status, "followed": followed,
                    "auth_stripped": auth_stripped, "reason": reason,
                })
            with self._records_lock:
                self.records.append(RequestRecord(
                    url=current, host=host, purpose=purpose,
                    status=response.status, bytes=response.bytes,
                    final_url=next_url if followed else current,
                    redirect_chain=tuple(chain), max_bytes=limit,
                    truncated=response.truncated,
                    content_type=response.content_type))
            if self.limiter is not None and response.status in (429, 503):
                self.limiter.note_response(
                    host, response.status,
                    retry_after=response.headers.get("retry-after"))
            elif self.limiter is not None and 200 <= response.status < 400:
                self.limiter.note_response(host, response.status)
            if not followed:
                return replace(response, url=url, final_url=current,
                               redirect_chain=tuple(chain),
                               redirect_error=redirect_error)
            current = next_url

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
            "truncated": sum(1 for r in self.records if r.truncated),
            "redirects": sum(len(r.redirect_chain) for r in self.records
                             if r.redirect_chain and r.url == r.redirect_chain[-1]["from"]),
            "retry_after_waits_s": round(sum(self.retry_after_waits), 3),
        }
