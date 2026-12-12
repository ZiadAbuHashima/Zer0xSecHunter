"""Deterministic discovery helpers: Wayback, robots/sitemap, security headers,
searchsploit parsing, and authenticated-crawl headers.

Everything here is pure (no network, no AI, no state writes) except the
``collect_*`` helpers in ``stages.py`` that call these parsers. The rules:

  * Wayback URLs are historical inventory, never proof a path is live:
    every URL they add carries ``discovery=wayback`` / ``source="wayback"``.
  * robots.txt / sitemap.xml are fetched before the crawl and their URLs
    enter the same inventory as crawled URLs — a disallowed path is still
    recorded, never crawled as a secret.
  * Security headers are checked deterministically from response headers:
    a missing header is a finding with the header name as evidence.
  * A CVE comes only from the local advisory table or from searchsploit
    output that literally contains it. Nothing here invents an identifier.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .urlresolve import resolve_url

from .cve import ID_RE

#: Headers whose absence is a finding. Values are not inspected: presence
#: is the check, and a present-but-weak value is a human judgement, not
#: something this tool asserts.
REQUIRED_SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)

#: Cookie flags a Set-Cookie line must carry on an HTTPS site.
REQUIRED_COOKIE_FLAGS = ("secure", "httponly", "samesite")

_CVE_IN_TEXT_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


# --------------------------------------------------------------------------- #
# robots.txt / sitemap.xml
# --------------------------------------------------------------------------- #


@dataclass
class RobotsResult:
    disallowed: list[str] = field(default_factory=list)
    sitemaps: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)  # absolute URLs to inventory


def parse_robots(text: str, *, base_url: str) -> RobotsResult:
    """Parse robots.txt: Disallow paths and Sitemap lines, resolved to URLs.

    Only the ``*`` user-agent group is read (plus a group with no
    user-agent line): a rule for a named crawler is not a rule for us.
    A disallowed path is inventory, not a crawl instruction — the crawl
    still obeys the crawl budget and the scope gate, and a disallowed
    URL is recorded with ``source="robots"`` so the report can say where
    it came from.
    """
    result = RobotsResult()
    in_star_group = True  # a file with no User-agent line applies to all
    seen_group = False
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if key == "user-agent":
            seen_group = True
            in_star_group = value in ("*", "")
            continue
        if not seen_group:
            in_star_group = True
        if not in_star_group:
            continue
        if key == "disallow" and value:
            result.disallowed.append(value)
            result.urls.append(resolve_url(base_url, value))
        elif key == "sitemap" and value:
            result.sitemaps.append(value)
            result.urls.append(resolve_url(base_url, value))
    result.disallowed = sorted(set(result.disallowed))
    result.sitemaps = sorted(set(result.sitemaps))
    result.urls = sorted(set(result.urls))
    return result


def parse_sitemap(text: str) -> list[str]:
    """URLs from a sitemap.xml or a sitemap index (``<loc>`` elements)."""
    urls: list[str] = []
    for match in re.finditer(r"<loc>\s*([^<>\s]+)\s*</loc>", text or "", re.I):
        urls.append(match.group(1).strip())
    return sorted(set(urls))


# --------------------------------------------------------------------------- #
# Wayback / historical URLs
# --------------------------------------------------------------------------- #


def parse_cdx(text: str) -> list[str]:
    """CDX API output: JSON ``[[timestamp, original, ...], ...]`` or JSONL.

    Only the ``original`` URL column is kept; timestamps are dropped —
    the inventory records that a URL is historical, not when it was seen.
    """
    urls: list[str] = []
    blob = (text or "").strip()
    if not blob:
        return []
    try:
        payload = json.loads(blob)
    except ValueError:
        payload = None
    if isinstance(payload, list):
        for row in payload:
            if isinstance(row, list) and len(row) >= 2 and isinstance(row[1], str):
                urls.append(row[1])
            elif isinstance(row, dict) and isinstance(row.get("original"), str):
                urls.append(row["original"])
        return sorted(set(urls))
    for line in blob.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, list) and len(row) >= 2:
            urls.append(str(row[1]))
        elif isinstance(row, dict) and row.get("original"):
            urls.append(str(row["original"]))
    return sorted(set(urls))


def parse_tool_url_list(text: str) -> list[str]:
    """One URL per line: the output of ``waybackurls`` / ``gau``."""
    urls: list[str] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if line.startswith(("http://", "https://")):
            urls.append(line.split()[0])
    return sorted(set(urls))


def dedup_urls(urls, *, existing: set[str] | None = None) -> list[str]:
    """De-duplicated URLs, in first-seen order, skipping ones already held."""
    seen = set(existing or ())
    out: list[str] = []
    for url in urls or []:
        url = (url or "").strip()
        if not url or url in seen:
            continue
        seen.add(url)
        out.append(url)
    return out


def wayback_cdx_url(host: str, *, limit: int = 100) -> str:
    """The CDX query for one host. No key, no POST: a plain GET."""
    return (
        "https://web.archive.org/cdx/search/cdx"
        f"?url={host}/*&output=json&fl=timestamp,original"
        f"&collapse=urlkey&limit={max(1, int(limit))}"
    )


# --------------------------------------------------------------------------- #
# Security headers (deterministic, zero AI)
# --------------------------------------------------------------------------- #


@dataclass
class HeaderIssue:
    host: str
    url: str
    missing_headers: list[str] = field(default_factory=list)
    insecure_cookies: list[str] = field(default_factory=list)
    present_headers: list[str] = field(default_factory=list)
    weak_headers: list[str] = field(default_factory=list)
    cookie_checks: list[str] = field(default_factory=list)
    csp_directives: dict[str, str] = field(default_factory=dict)

    @property
    def clean(self) -> bool:
        return (not self.missing_headers and not self.insecure_cookies
                and not self.weak_headers)


def _cookie_flags(value: str) -> set[str]:
    parts = [p.strip().lower() for p in value.split(";")]
    flags = set()
    for part in parts:
        if part == "secure":
            flags.add("secure")
        elif part == "httponly":
            flags.add("httponly")
        elif part.startswith("samesite"):
            flags.add("samesite")
    return flags


def parse_csp(value: str) -> dict[str, str]:
    """CSP header value -> {directive: sources string}, lower-cased."""
    directives: dict[str, str] = {}
    for part in (value or "").split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        directives[tokens[0].lower()] = " ".join(tokens[1:])
    return directives


def check_security_headers(
    headers: dict[str, str] | None, *, host: str, url: str
) -> HeaderIssue:
    """Missing/weak security headers + cookie flags for one response.

    Header names are compared case-insensitively. Presence alone is not
    the whole check any more: a CSP that allows 'unsafe-inline' /
    'unsafe-eval' / a wildcard script source, an HSTS max-age too short
    to matter, a non-nosniff X-Content-Type-Options or an unsafe
    Referrer-Policy are recorded as weak with the directive as
    evidence. Frame protection is satisfied by X-Frame-Options OR a CSP
    frame-ancestors directive (either one is a real control; demanding
    both would invent a finding). A Set-Cookie line missing Secure /
    HttpOnly / SameSite is reported per cookie name - the value is
    never copied into the issue.
    """
    lowered = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    issue = HeaderIssue(host=host, url=url)
    csp = parse_csp(lowered.get("content-security-policy", ""))
    issue.csp_directives = csp
    for name in REQUIRED_SECURITY_HEADERS:
        if name in lowered:
            issue.present_headers.append(name)
        elif name == "x-frame-options" and "frame-ancestors" in csp:
            # Frame protection via CSP: present in substance.
            issue.present_headers.append("x-frame-options (via CSP frame-ancestors)")
        else:
            issue.missing_headers.append(name)
    if "content-security-policy-report-only" in lowered and not csp:
        issue.weak_headers.append(
            "content-security-policy-report-only only: report-only CSP "
            "does not enforce")
    # CSP weakness, directive by directive, evidence = the directive.
    for directive in ("script-src", "default-src", "style-src"):
        sources = csp.get(directive, "")
        if "'unsafe-inline'" in sources:
            issue.weak_headers.append(
                f"content-security-policy {directive} allows 'unsafe-inline'")
        if "'unsafe-eval'" in sources:
            issue.weak_headers.append(
                f"content-security-policy {directive} allows 'unsafe-eval'")
        if re.search(r"(?:^|\s)\*(?:\s|$)", sources):
            issue.weak_headers.append(
                f"content-security-policy {directive} allows wildcard *")
    for directive in ("object-src", "connect-src", "frame-ancestors", "base-uri"):
        sources = csp.get(directive, "")
        if re.search(r"(?:^|\s)\*(?:\s|$)", sources):
            issue.weak_headers.append(
                f"content-security-policy {directive} allows wildcard *")
    # No object-src is not weak by itself: plugins inherit default-src.
    # object-src 'none' is recorded as a positive control by checks.py.
    hsts = lowered.get("strict-transport-security", "")
    if hsts:
        match = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
        max_age = int(match.group(1)) if match else 0
        if max_age < 31_536_000:
            issue.weak_headers.append(
                f"strict-transport-security max-age={max_age} (< 1 year)")
        # includeSubDomains/preload absence is recorded as evidence by
        # checks.py, not a weakness on its own.
    xcto = lowered.get("x-content-type-options", "")
    if xcto and xcto.strip().lower() != "nosniff":
        issue.weak_headers.append(
            f"x-content-type-options is {xcto.strip()[:40]!r}, not nosniff")
    referrer = lowered.get("referrer-policy", "").strip().lower()
    if referrer in ("unsafe-url", "no-referrer-when-downgrade", "origin-when-cross-origin"):
        # origin-when-cross-origin is common and not a finding on its
        # own; only the two that leak full URLs are weak.
        if referrer != "origin-when-cross-origin":
            issue.weak_headers.append(f"referrer-policy is {referrer}")
    xfo = lowered.get("x-frame-options", "").strip().upper()
    if xfo and xfo not in ("DENY", "SAMEORIGIN") and "frame-ancestors" not in csp:
        issue.weak_headers.append(f"x-frame-options is {xfo[:40]!r}")
    raw_cookies = lowered.get("set-cookie", "")
    if raw_cookies:
        # urllib collapses repeated Set-Cookie headers into one comma-joined
        # value in some paths; split on ", " only when a new cookie name
        # follows — a simple split would break Expires dates.
        chunks = re.split(r",\s*(?=[^;,=\s]+=)", raw_cookies)
        for chunk in chunks:
            name = chunk.split("=", 1)[0].strip() or "cookie"
            flags = _cookie_flags(chunk)
            missing = [f for f in REQUIRED_COOKIE_FLAGS if f not in flags]
            issue.cookie_checks.append(
                f"{name}: flags present {','.join(sorted(flags)) or 'none'}"
                + (f"; missing {','.join(missing)}" if missing else ""))
            if missing:
                issue.insecure_cookies.append(f"{name}: missing {','.join(missing)}")
    return issue


def mask_header_value(value: str) -> str:
    """What a report may print of a credential header: never the value.

    ``Bearer abcdef...`` -> ``Bearer ****…cdef`` (last 4 chars only, and
    only when the value is long enough to have a tail worth naming).
    A value with no scheme (a Cookie value) is masked the same way:
    ``****…cdef``. A short value is fully masked: there is no safe tail
    to show.
    """
    value = str(value or "")
    if not value:
        return "(not set)"
    if " " not in value.strip():
        return f"****…{value[-4:]}" if len(value) > 8 else "****"
    scheme, _, rest = value.partition(" ")
    rest = rest.strip()
    if len(rest) <= 8:
        return f"{scheme} ****" if scheme else "****"
    return f"{scheme} ****…{rest[-4:]}" if scheme else f"****…{rest[-4:]}"


def mask_auth_headers(headers: dict[str, str]) -> dict[str, str]:
    """A copy of an auth header mapping with every value masked."""
    return {k: mask_header_value(v) for k, v in (headers or {}).items()}


# --------------------------------------------------------------------------- #
# searchsploit: deterministic CVE lookup, no AI
# --------------------------------------------------------------------------- #


@dataclass
class SearchsploitHit:
    title: str
    edb_id: str = ""
    path: str = ""
    cve_id: str = ""  # only when the title literally contains a CVE id
    type: str = ""


def parse_searchsploit_output(text: str) -> list[SearchsploitHit]:
    """Parse ``searchsploit --json <term>`` output.

    The JSON shape is ``{"RESULTS_EXPLOIT": [{"Title": ..., "EDB-ID": ...,
    "Path": ..., "Type": ...}]}``. A hit whose title contains no CVE id
    carries ``cve_id=""``: the EDB id is the identifier, and no CVE is
    invented for it. Non-JSON output (a table) is parsed line by line
    for ``CVE-...`` tokens as a fallback.
    """
    hits: list[SearchsploitHit] = []
    blob = (text or "").strip()
    if not blob:
        return hits
    try:
        payload = json.loads(blob)
    except ValueError:
        payload = None
    if isinstance(payload, dict):
        for row in payload.get("RESULTS_EXPLOIT", []) or []:
            if not isinstance(row, dict):
                continue
            title = str(row.get("Title") or "")
            match = _CVE_IN_TEXT_RE.search(title)
            hits.append(SearchsploitHit(
                title=title,
                edb_id=str(row.get("EDB-ID") or ""),
                path=str(row.get("Path") or ""),
                cve_id=match.group(0).upper() if match else "",
                type=str(row.get("Type") or ""),
            ))
        return hits
    for line in blob.splitlines():
        match = _CVE_IN_TEXT_RE.search(line)
        if match:
            hits.append(SearchsploitHit(title=line.strip()[:200], cve_id=match.group(0).upper()))
    return hits


def searchsploit_args(term: str) -> list[str]:
    """``searchsploit --json <term>``: JSON in, typed hits out."""
    return ["searchsploit", "--json", term]


def match_searchsploit_hits(
    hits: list[SearchsploitHit], *, component: str, version: str
) -> list[SearchsploitHit]:
    """Hits that plausibly describe this component at this version.

    Deterministic and narrow: the component name (or its normalised form)
    must appear in the title, and either the version string appears in
    the title or the title carries no version at all (then it is a lead
    to check by hand, still with no invented CVE). A hit for another
    component or another version never matches.
    """
    from .cve import normalize_component

    wanted = normalize_component(component)
    out: list[SearchsploitHit] = []
    for hit in hits:
        title = hit.title.lower()
        if wanted not in title and component.lower() not in title:
            continue
        found_versions = re.findall(r"\d+\.\d+(?:\.\d+)?", title)
        if found_versions and version and version not in found_versions:
            continue
        out.append(hit)
    return out


def cve_ids_from_searchsploit(hits: list[SearchsploitHit]) -> list[str]:
    """CVE ids literally present in searchsploit output — nothing else."""
    seen: list[str] = []
    for hit in hits:
        if hit.cve_id and ID_RE.match(hit.cve_id) and hit.cve_id not in seen:
            seen.append(hit.cve_id)
    return seen
