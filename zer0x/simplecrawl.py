"""A bounded crawler for when katana is not installed.

Katana is better: it runs a browser, follows XHR, and parses JS with jsluice.
This is the honest fallback, and it is deliberately small: fetch the page that
answered, take the links out of the HTML, follow same-host ones to a depth and a
page cap, and stop. No rendering, no XHR, no JS evaluation.

It exists because a pipeline whose crawl stage produces nothing when one binary
is missing is not a pipeline. Every fetch goes through the caller's `fetch`
callable, which in a real run is the governed client: scope gate, rate limiter,
budget, record.
"""

from __future__ import annotations

import re
from html import unescape
from urllib.parse import urlsplit

from .urlresolve import resolve_url

LINK_RE = re.compile(
    r"""(?:href|src|action)\s*=\s*["']([^"'#]{1,500})["']""", re.I
)
SKIP_SCHEMES = ("mailto:", "javascript:", "tel:", "data:", "blob:", "about:")


def extract_links(html: str, base_url: str) -> list[str]:
    """Every followable URL in one page, absolute, de-duplicated, in order."""
    found: list[str] = []
    seen: set[str] = set()
    for match in LINK_RE.finditer(html or ""):
        raw = unescape(match.group(1)).strip()
        if not raw or raw.startswith(SKIP_SCHEMES):
            continue
        # Framework assets (static/chunks/...) resolve from the
        # origin root, never the page path - page-relative joining
        # nested them into /ar/ads/static/chunks/static/chunks/...
        absolute = resolve_url(base_url, raw).split("#", 1)[0]
        if not absolute.startswith(("http://", "https://")):
            continue
        if absolute in seen:
            continue
        seen.add(absolute)
        found.append(absolute)
    return found


def crawl(
    start_urls: list[str],
    fetch,
    *,
    gate=None,
    max_pages: int = 25,
    max_depth: int = 2,
    host: str = "",
) -> list[dict]:
    """Breadth-first, same-host only, capped. Returns rows shaped like katana's."""
    rows: list[dict] = []
    queue: list[tuple[str, int, str]] = [(url, 0, "start") for url in start_urls]
    seen: set[str] = set()
    while queue and len(rows) < max_pages:
        url, depth, parent = queue.pop(0)
        if url in seen:
            continue
        seen.add(url)
        if gate is not None and not gate.check(url).allowed:
            continue
        try:
            status, headers, content_type, body = fetch(url)
        except Exception as exc:
            rows.append(
                {"url": url, "status": 0, "content_type": "", "depth": depth,
                 "error": type(exc).__name__, "discovered_from": parent}
            )
            continue
        rows.append(
            {
                "url": url,
                "status": status,
                "content_type": (content_type or "").split(";")[0].strip(),
                "depth": depth,
                "discovered_from": parent,
            }
        )
        if depth >= max_depth or "html" not in (content_type or ""):
            continue
        for link in extract_links(body, url):
            if host and (urlsplit(link).hostname or "") != host:
                continue
            if link not in seen:
                queue.append((link, depth + 1, url))
    return rows
