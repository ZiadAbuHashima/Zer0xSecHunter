"""One place for URL resolution and corrupt-URL repair.

Live bug (2026-12-11): the inventory filled with nested paths like
``/ar/ads/static/chunks/static/chunks/static/chunks/x.js``. A Next.js
chunk reference (``static/chunks/x.js``, relative to ``/_next/`` in the
runtime, or ``/_next/static/chunks/x.js``) was resolved against the
current page path (``/ar/ads/``) instead of the origin root, and each
hop duplicated ``static/chunks/`` again - hundreds of corrupt
404/status-0 URLs eating the crawl budget.

Rules here, applied everywhere a reference becomes a URL:

  * RFC 3986 resolution (``urljoin``) against the correct base:
    root-relative (``/...``), protocol-relative (``//host/...``) and
    absolute references resolve as the RFC says; ordinary
    page-relative links stay page-relative.
  * Framework asset references resolve from the ORIGIN ROOT, never
    the page path: ``static/chunks/x.js`` -> ``/_next/static/chunks/x.js``,
    ``_next/...`` -> ``/_next/...``, ``_nuxt/...`` -> ``/_nuxt/...``
    (``./`` / ``../`` prefixes on those are stripped first).
  * Already-corrupted URLs (katana output, Wayback history, a resumed
    state file) are detected and REPAIRED to the origin-root asset
    path, and the caller records the count. A corrupt URL is never
    kept in the inventory or counted as a real, distinct URL.
"""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit, urlunsplit

#: Bare framework-asset prefixes -> the root path they live under.
#: ``static/chunks/`` is Next.js chunk space: in the runtime it is
#: relative to ``/_next/``, so the real URL is ``/_next/static/chunks/``.
_FRAMEWORK_PREFIXES = (
    ("static/chunks/", "/_next/static/chunks/"),
    ("_next/", "/_next/"),
    ("_nuxt/", "/_nuxt/"),
    ("_app/", "/_app/"),
)

#: Segment names whose immediate repetition is a joining artefact,
#: never a real path (``/static/static/``, ``/assets/assets/``...).
_ASSET_SEGMENTS = frozenset({
    "static", "assets", "chunks", "_next", "_nuxt", "_app",
    "media", "css", "js", "fonts", "images", "img",
})

_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def origin_of(url: str) -> str:
    """``scheme://netloc`` of a URL, or '' when it has none."""
    parts = urlsplit(url or "")
    if parts.scheme and parts.netloc:
        return f"{parts.scheme}://{parts.netloc}"
    return ""


def _collapse_asset_repeats(segments: list[str]) -> list[str]:
    """Collapse ``static/chunks/static/chunks`` and ``assets/assets``."""
    out: list[str] = []
    i = 0
    while i < len(segments):
        # Repeated static/chunks pair.
        if (segments[i:i + 2] == ["static", "chunks"]
                and out[-2:] == ["static", "chunks"]):
            i += 2
            continue
        # Immediately repeated asset segment.
        if (segments[i] in _ASSET_SEGMENTS and out
                and out[-1] == segments[i]):
            i += 1
            continue
        out.append(segments[i])
        i += 1
    return out


def repair_url(url: str) -> tuple[str, bool]:
    """(url, was_corrupt): repair a nested/framework-asset URL.

    Corrupt means a framework asset path was joined onto a page path:
    ``/ar/ads/static/chunks/static/chunks/x.js``,
    ``/ar/_next/static/chunks/x.js``, ``/_next/static/chunks/static/
    chunks/x.js``. The repair is the origin-root asset URL. A clean
    URL - including a legitimate root ``/static/chunks/x.js`` and
    ordinary page paths - is returned unchanged, was_corrupt False.
    """
    raw = (url or "").strip()
    if not raw:
        return raw, False
    parts = urlsplit(raw)
    path = parts.path or ""
    if not path or path == "/":
        return raw, False
    trailing = path.endswith("/")
    segments = [s for s in path.split("/") if s]
    if not segments:
        return raw, False

    new_segments: list[str] | None = None
    for marker in ("_next", "_nuxt", "_app"):
        if marker in segments:
            idx = segments.index(marker)
            rest = _collapse_asset_repeats(segments[idx:])
            # A second marker later in the path is another bad join.
            if marker in rest[1:]:
                rest = _collapse_asset_repeats(
                    rest[:1] + [s for s in rest[1:] if s != marker])
            if idx > 0 or rest != segments:
                new_segments = rest
            break
    if new_segments is None:
        pairs = [i for i in range(len(segments) - 1)
                 if segments[i:i + 2] == ["static", "chunks"]]
        if pairs and not (len(pairs) == 1 and pairs[0] == 0):
            # static/chunks anywhere but the root (or repeated) is a
            # Next.js chunk joined onto a page path. The tail after
            # the LAST pair is the real chunk path.
            tail = segments[pairs[-1] + 2:]
            new_segments = ["_next", "static", "chunks", *tail]
    if new_segments is None:
        collapsed = _collapse_asset_repeats(segments)
        if collapsed != segments:
            new_segments = collapsed
    if new_segments is None or new_segments == segments:
        return raw, False
    new_path = "/" + "/".join(new_segments) + ("/" if trailing else "")
    return urlunsplit((parts.scheme, parts.netloc, new_path,
                       parts.query, parts.fragment)), True


def is_corrupt_url(url: str) -> bool:
    return repair_url(url)[1]


def resolve_url(base_url: str, ref: str) -> str:
    """Resolve one reference against its base, framework assets at root.

    Absolute, protocol-relative and root-relative references follow
    RFC 3986. A bare framework-asset reference (``static/chunks/x.js``,
    ``_next/...``, with any ``./``/``../`` prefix) resolves from the
    origin root of ``base_url``. Everything else is page-relative,
    exactly as a browser would resolve it. The result is also passed
    through :func:`repair_url`, so a reference that is already a
    corrupted nested path can never propagate.
    """
    raw = (ref or "").strip()
    if not raw:
        return raw
    if _SCHEME_RE.match(raw) and not raw.lower().startswith(("http:", "https:")):
        return raw  # mailto:, data:, javascript: - caller's skip list
    # Framework asset reference, possibly with ./ or ../ hops that a
    # page-relative join would turn into nested garbage.
    probe = raw
    while probe.startswith(("./", "../")):
        probe = probe[3:] if probe.startswith("../") else probe[2:]
    if not probe.startswith(("/", "#", "?")):
        for prefix, root_prefix in _FRAMEWORK_PREFIXES:
            if probe.startswith(prefix):
                origin = origin_of(base_url)
                if origin:
                    return repair_url(
                        origin + root_prefix + probe[len(prefix):])[0]
                break
    return repair_url(urljoin(base_url, raw))[0]
