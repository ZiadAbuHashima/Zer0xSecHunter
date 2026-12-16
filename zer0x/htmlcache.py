"""Shared HTML response reuse across crawl / JS / API stages (v1.17).

The review finding: the same HTML page was downloaded again per
stage - seeded/homepage reads in crawl, script-link harvest in
js_analysis, form/API-link reads in api_discovery. Katana output
carries no bodies (`-ob`), so the first governed fetch of a page is
the one worth keeping.

What is kept is NOT the body. At first fetch the page is reduced to
the features downstream stages actually consume - links, forms
(action/method/input names), hreflang locales, title, password-form
presence and OpenAPI/swagger config signals - and the body is
dropped. That keeps memory bounded and means no page content is
retained beyond what the stages extract anyway.

Rules that preserve coverage/accuracy:

* Key is the exact URL (exact dedup only, operator boundary).
  Similar URLs are different pages and are never merged.
* A truncated read is only reused for a request whose byte limit
  is no larger than the cached read's; a complete read (body
  shorter than its limit, not truncated) satisfies any limit.
  Otherwise it is a miss and the page is refetched in full.
* Errors are never cached: a later stage may succeed.
* Bounded LRU (entries + estimated feature bytes). Eviction only
  loses reuse; the next reader refetches, so no result depends on
  the cache being warm. Form pages are NOT capped to save fetches
  (that would lose forms) - reuse is the saving instead.
* In-memory for one run only; nothing here is persisted, and the
  AI cache is untouched.
"""

from __future__ import annotations

import hashlib
import re
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .apidetect import extract_form_params
from .simplecrawl import extract_links

#: Tokens that mean "this page/config points at an API spec". Used
#: both as a cached config signal and by API discovery to decide
#: whether the non-common spec paths are worth trying for a host.
SPEC_SIGNAL_RE = re.compile(
    r"openapi|swagger|api-docs|api/docs|\.well-known/openapi", re.I)

_HREFLANG_RE = re.compile(
    r'hreflang=["\']([a-z]{2})(?:-[A-Za-z]{2})?["\']', re.I)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_PASSWORD_RE = re.compile(r"<input[^>]+type\s*=\s*[\"']?password", re.I)


def has_spec_signal(text: str) -> bool:
    return bool(SPEC_SIGNAL_RE.search(text or ""))


@dataclass
class HtmlFeatures:
    """One fetched HTML response, reduced to reusable features."""

    url: str
    status: int
    headers: dict = field(default_factory=dict)
    content_type: str = ""
    links: list = field(default_factory=list)
    forms: list = field(default_factory=list)
    hreflang_locales: list = field(default_factory=list)
    title: str = ""
    has_password_input: bool = False
    has_form: bool = False
    spec_signal: bool = False
    spec_urls: list = field(default_factory=list)
    admin_signals: dict = field(default_factory=dict)
    body_sha256: str = ""
    body_bytes: int = 0
    max_bytes: int = 0
    truncated: bool = False
    final_url: str = ""
    redirect_chain: tuple = ()

    @property
    def complete(self) -> bool:
        """True when the cached read saw the whole body."""
        if self.truncated:
            return False
        return not self.max_bytes or self.body_bytes < self.max_bytes

    def satisfies(self, max_bytes: int) -> bool:
        if self.complete:
            return True
        return bool(max_bytes) and max_bytes <= self.max_bytes

    def estimated_bytes(self) -> int:
        total = 512 + len(self.url) + len(self.title)
        total += sum(len(link) + 16 for link in self.links)
        for form in self.forms:
            total += 128 + len(str(form.get("action", "")))
            total += sum(len(str(p)) + 16 for p in form.get("params", []))
        total += sum(len(str(k)) + len(str(v)) + 16
                     for k, v in self.headers.items())
        return total


def extract_features(url: str, *, status: int, headers: dict | None,
                     content_type: str, body: str,
                     max_bytes: int = 0, truncated: bool = False,
                     final_url: str = "",
                     redirect_chain: tuple = ()) -> HtmlFeatures:
    body = body or ""
    links = extract_links(body, url) if body else []
    try:
        from .checks import admin_dictionary_signals
        admin_signals = admin_dictionary_signals(body) if body else {}
    except Exception:
        admin_signals = {}
    title_match = _TITLE_RE.search(body)
    return HtmlFeatures(
        url=url,
        status=int(status or 0),
        headers=dict(headers or {}),
        content_type=content_type or "",
        links=links,
        forms=extract_form_params(body) if body else [],
        hreflang_locales=sorted(
            {m.lower() for m in _HREFLANG_RE.findall(body)}),
        title=(re.sub(r"\s+", " ", title_match.group(1)).strip()[:120]
               if title_match else ""),
        has_password_input=bool(_PASSWORD_RE.search(body)),
        has_form="<form" in body.lower(),
        spec_signal=has_spec_signal(body) or has_spec_signal(url),
        spec_urls=[link for link in links if has_spec_signal(link)],
        admin_signals=admin_signals,
        body_sha256=hashlib.sha256(
            body.encode("utf-8", errors="replace")).hexdigest(),
        body_bytes=len(body.encode("utf-8", errors="replace")),
        max_bytes=int(max_bytes or 0),
        truncated=bool(truncated),
        final_url=final_url or "",
        redirect_chain=tuple(redirect_chain or ()),
    )


class HtmlCache:
    """Bounded, thread-safe, exact-URL LRU of HtmlFeatures."""

    def __init__(self, *, max_entries: int = 512,
                 max_feature_bytes: int = 32 * 1024 * 1024) -> None:
        self.max_entries = max(1, int(max_entries))
        self.max_feature_bytes = max(1024, int(max_feature_bytes))
        self._entries: OrderedDict[str, HtmlFeatures] = OrderedDict()
        self._bytes = 0
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0
        self.evictions = 0
        self.stores = 0

    def get(self, url: str, *, max_bytes: int = 0) -> HtmlFeatures | None:
        with self._lock:
            entry = self._entries.get(url)
            if entry is None or not entry.satisfies(max_bytes):
                self.misses += 1
                return None
            self._entries.move_to_end(url)
            self.hits += 1
            return entry

    def peek(self, url: str) -> HtmlFeatures | None:
        """Cached features without stats/LRU touch (signal checks)."""
        with self._lock:
            return self._entries.get(url)

    def put(self, features: HtmlFeatures) -> HtmlFeatures:
        size = features.estimated_bytes()
        with self._lock:
            old = self._entries.pop(features.url, None)
            if old is not None:
                self._bytes -= old.estimated_bytes()
            # A single page whose features alone exceed the byte
            # bound is not retained; readers simply refetch it.
            if size > self.max_feature_bytes:
                return features
            self._entries[features.url] = features
            self._bytes += size
            self.stores += 1
            while (len(self._entries) > self.max_entries
                   or self._bytes > self.max_feature_bytes):
                _url, evicted = self._entries.popitem(last=False)
                self._bytes -= evicted.estimated_bytes()
                self.evictions += 1
            return features

    def spec_signal_hosts(self) -> set[str]:
        """Hosts with an HTML config signal pointing at a spec."""
        with self._lock:
            return {
                (urlsplit(entry.url).hostname or "").lower()
                for entry in self._entries.values() if entry.spec_signal
            }

    def summary(self) -> str:
        with self._lock:
            return (
                f"html cache: {self.hits} hit(s), {self.misses} miss(es), "
                f"{len(self._entries)} page(s) retained "
                f"({self.evictions} evicted, refetched on demand)")
