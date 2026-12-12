"""Endpoint identity: one endpoint per shape, not one per ID.

`/api/v1/users/1` and `/api/v1/users/2` are one endpoint. Replacing every digit
run with `{id}` is not enough: it mangles dates, splits UUIDs, and merges
`/users/me` into the same bucket as `/users/123`. Rules run per path segment,
most specific first.

Identity is scheme + host + port + method + normalised path (phase-1 audit,
point 5): the same path on two hosts - or two ports, or http vs https - is
two endpoints, never one merged row.  Path case is preserved: `/api/Admin`
and `/api/admin` are different endpoints on a case-sensitive server, so
segments are never lowercased (only the placeholder rules are
case-insensitive).  Hostnames are case-insensitive and are lowercased.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
HEX_RE = re.compile(r"^[0-9a-f]{16,}$", re.I)
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
INT_RE = re.compile(r"^\d+$")
SLUG_ID_RE = re.compile(r"^(?P<stem>[a-z][a-z0-9_-]*?)[-_](?P<id>\d{2,})(?P<ext>\.[a-z0-9]{1,6})?$", re.I)

#: Literal segments that look like identifiers but are not.
LITERALS = {"me", "self", "current", "latest", "new", "search", "list", "all", "default"}

_DEFAULT_PORTS = {"http": 80, "https": 443}


def normalize_segment(segment: str) -> str:
    if not segment:
        return segment
    if segment.lower() in LITERALS:
        return segment  # case preserved: /users/Me is not /users/me
    if UUID_RE.match(segment):
        return "{uuid}"
    if ISO_DATE_RE.match(segment):
        return "{date}"
    if HEX_RE.match(segment):
        return "{hex}"
    if INT_RE.match(segment):
        return "{int}"
    match = SLUG_ID_RE.match(segment)
    if match:
        return f"{match.group('stem')}-{{int}}{match.group('ext') or ''}"
    return segment


def normalize_path(path: str) -> str:
    segments = [s for s in path.split("/") if s != ""]
    if not segments:
        return "/"
    return "/" + "/".join(normalize_segment(s) for s in segments)


def endpoint_key(url: str, method: str = "GET") -> str:
    """Stable identity for an endpoint.

    `METHOD scheme://host:port/normalised/path?param={v}` - scheme, host
    and port are part of the identity, the path keeps its case, and query
    values are dropped (they are the usual ID carrier) while parameter
    names are kept (they distinguish pagination from a lookup).  A relative
    URL has no host to claim, so it keys under `unknown.invalid` rather
    than merging with a real host's endpoint; callers that know the host
    pass an absolute URL.
    """
    raw = url or ""
    parts = urlsplit(raw if "//" in raw else f"//{raw}" if not raw.startswith("/") else raw)
    scheme = (parts.scheme or "https").lower()
    host = (parts.hostname or "unknown.invalid").lower().rstrip(".")
    try:
        port = parts.port
    except ValueError:
        port = None
    if port is None:
        port = _DEFAULT_PORTS.get(scheme, 443)
    shown_host = f"[{host}]" if ":" in host else host
    path = normalize_path(parts.path)
    params = sorted({p.split("=", 1)[0] for p in parts.query.split("&") if p})
    query = "?" + "&".join(f"{p}={{v}}" for p in params) if params else ""
    return f"{method.upper()} {scheme}://{shown_host}:{port}{path}{query}"


def is_legacy_endpoint_key(key: str) -> bool:
    """True for a pre-phase-1 key (`GET /api/users`, no scheme/host/port)."""
    _method, _sep, rest = (key or "").partition(" ")
    return bool(rest) and "://" not in rest
