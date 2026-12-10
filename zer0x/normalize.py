"""Endpoint identity: one endpoint per shape, not one per ID.

`/api/v1/users/1` and `/api/v1/users/2` are one endpoint. Replacing every digit
run with `{id}` is not enough: it mangles dates, splits UUIDs, and merges
`/users/me` into the same bucket as `/users/123`. Rules run per path segment,
most specific first.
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


def normalize_segment(segment: str) -> str:
    if not segment:
        return segment
    if segment.lower() in LITERALS:
        return segment.lower()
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
        return f"{match.group('stem').lower()}-{{int}}{match.group('ext') or ''}"
    return segment.lower()


def normalize_path(path: str) -> str:
    segments = [s for s in path.split("/") if s != ""]
    if not segments:
        return "/"
    return "/" + "/".join(normalize_segment(s) for s in segments)


def endpoint_key(url: str, method: str = "GET") -> str:
    """Stable identity for an endpoint: method, normalised path, query names only.

    Query values are dropped from the identity because they are the usual ID
    carrier; the parameter names are kept because they distinguish pagination
    from a lookup.
    """
    parts = urlsplit(url if "//" in url else f"//{url}")
    path = normalize_path(parts.path)
    params = sorted({p.split("=", 1)[0] for p in parts.query.split("&") if p})
    query = "?" + "&".join(f"{p}={{v}}" for p in params) if params else ""
    return f"{method.upper()} {path}{query}"
