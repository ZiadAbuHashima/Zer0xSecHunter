"""Reading a bundle without handing it over.

Two jobs, both candidate-first:

  * **secrets beyond the regex table.** A deterministic pass finds strings that
    *could* be sensitive - connection strings, bearer tokens, key-ish
    assignments, high-entropy blobs - and the AI only adjudicates around those
    candidates. It never sees a file.
  * **component versions.** Most of what we can know is deterministic: a
    filename says `jquery-3.6.0.min.js`, a banner says `Vue.js v3.4.21`, a
    webpack manifest says `"react":"18.2.0"`. Only the leftovers go to the AI.

What the AI sees, exactly:
  * the candidate's own line plus two lines either side, capped at 400 chars;
  * a candidate already confirmed by a provider rule is replaced by
    `<confirmed:rule:length>` - the value never leaves;
  * an unconfirmed candidate is shown as its first 12 characters plus an
    ellipsis, which is enough to judge a format and not enough to use;
  * at most `MAX_CANDIDATES_PER_FILE` / `MAX_CANDIDATES_PER_HOST` /
    `MAX_CANDIDATES_TOTAL` candidates exist at all.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field

from .secrets import RULES, shannon
from .state import (
    ComponentVersion,
    Confidence,
    JsCandidate,
    JsWeakness,
    SecretKind,
    VersionCandidate,
    VersionSource,
)

MAX_CANDIDATES_PER_FILE = 20
MAX_CANDIDATES_PER_HOST = 60
MAX_CANDIDATES_TOTAL = 150
MAX_WINDOW_CHARS = 400
WINDOW_LINES = 2
MIN_ENTROPY = 3.5
MIN_TOKEN_LEN = 16

#: A string that looks like it carries credentials rather than data.
CONNECTION_RE = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp|mssql|clickhouse|ftp|smtp|ldap)"
    r"://[^\s\"'`<>]{6,200}",
    re.I,
)
AUTH_HEADER_RE = re.compile(r"\b(?:Bearer|Basic|Token)\s+([A-Za-z0-9._\-+/=]{10,200})")
#: `password = "..."`, `apiKey: '...'`, `secret_token="..."`
ASSIGN_RE = re.compile(
    r"""(?i)\b(pass(?:word|wd)?|secret|token|api[_\-]?key|apikey|access[_\-]?key|private[_\-]?key|"""
    r"""client[_\-]?secret|auth|credential)s?\s*[:=]\s*["'`]([^"'`\s]{6,200})["'`]"""
)
TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_\-\.]{16,200}")

#: Things that look random but are not secrets. A bare 32+ hex string is a hash
#: far more often than a key; a prefixed key (sk_, AKIA, SK…) never reaches here
#: because the provider rules already claimed it.
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_HEX_RE = re.compile(r"^[0-9a-f]{32,}$", re.I)
_SEMVER_RE = re.compile(r"^v?\d+\.\d+(?:\.\d+)?$")
_ASSET_HINT_RE = re.compile(r"\.(?:js|css|png|jpe?g|svg|woff2?|ttf|map|html?)(?:\?|$)", re.I)

# -- version extraction ----------------------------------------------------- #

FILENAME_VERSION_RE = re.compile(
    r"([A-Za-z][A-Za-z0-9_.]{1,40}?)[-.@]v?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js", re.I
)
BANNER_RES = (
    re.compile(r"jQuery\s+v?(\d+\.\d+(?:\.\d+)?)", re.I),
    re.compile(r"Vue\.js\s+v?(\d+\.\d+(?:\.\d+)?)", re.I),
    re.compile(r"React\s+v?(\d+\.\d+(?:\.\d+)?)", re.I),
    re.compile(r"angular(?:\.version\.full)?\s*[:=]\s*[\"'](\d+\.\d+\.\d+)", re.I),
    re.compile(r"bootstrap\s+v?(\d+\.\d+(?:\.\d+)?)", re.I),
)
MANIFEST_RE = re.compile(r"\"(@?[a-z0-9][a-z0-9._/\-]{1,40})\"\s*:\s*\"(\d+\.\d+\.\d+)\"", re.I)
LIBRARY_HINT_RE = re.compile(
    r"(?:^|[\"'\s/])(jquery|react|react-dom|vue|angular|bootstrap|lodash|moment|axios|"
    r"next|nuxt|ember|backbone|underscore|d3|three|socket\.io|swiper|select2|"
    r"chart\.js|sweetalert2|handlebars|mustache|doT|ckeditor|tinymce)(?:[\"'/\s.\-]|$)",
    re.I,
)

#: Names that show up in a manifest but are build noise, not components.
_SKIP_MANIFEST = {"name", "version", "main", "module", "browser", "types", "license", "author"}


# -- backend info + replayable weaknesses ------------------------------------ #
# Deterministic patterns only. A weakness is a pattern in client-side code
# that is *real* (the line is in the bundle) but whose exploitability was
# not tested: the finding says "this code is in the bundle, look at it",
# never "this is exploitable".

_API_URL_RE = re.compile(
    r"""["'`](?P<url>(?:https?:)?//[A-Za-z0-9.\-_:\[\]]+(?:/[^\s"'`]{0,120})?)["'`]""", re.I
)
_WS_URL_RE = re.compile(r"""["'`](?P<url>wss?://[^\s"'`]{4,200})["'`]""", re.I)
_API_BASE_RE = re.compile(
    r"""(?:api[_\-]?base|base[_\-]?url|api[_\-]?url|endpoint)\s*[:=]\s*["'`](?P<url>[^"'`\s]{4,200})["'`]""",
    re.I,
)

_CLIENT_AUTH_RE = re.compile(
    r"""(?:if\s*\(\s*(?:!?\s*)?(?:isAdmin|isAuthenticated|isLoggedIn|user\.isAdmin|role\s*===?\s*["']admin["']))""",
    re.I,
)
_ROLE_CHECK_RE = re.compile(
    r"""(?:localStorage|sessionStorage)\s*\.\s*getItem\s*\(\s*["'](?:role|isAdmin|is_admin|admin)["']\s*\)""",
    re.I,
)
_CRYPTO_KEY_RE = re.compile(
    r"""(?i)\b(?:aes[_\-]?key|encryption[_\-]?key|crypto[_\-]?key|secret[_\-]?key|private[_\-]?key|iv|salt)\s*[:=]\s*["'`](?P<value>[A-Za-z0-9+/=_\-]{16,120})["'`]"""
)
_DANGEROUS_SINK_RE = re.compile(
    r"""(?:\beval\s*\(|\bnew\s+Function\s*\(|\.innerHTML\s*=|document\.write\s*\()"""
)
_TOKEN_STORAGE_RE = re.compile(
    r"""(?:localStorage|sessionStorage)\s*\.\s*(?:setItem|getItem)\s*\(\s*["'](?:token|authToken|access_token|jwt|refresh_token|api[_-]?key)["']""",
    re.I,
)
_DEBUG_ENDPOINT_RE = re.compile(r"""["'`](?P<url>[^"'`\s]{0,120}/(?:debug|dev|test|staging)(?:/[^"'`\s]{0,80})?)["'`]""", re.I)
_WS_TOKEN_RE = re.compile(r"""wss?://[^\s"'`]*[?&](?:token|auth|api[_-]?key)=[^\s"'`]{4,120}""", re.I)

_WEAKNESS_SEVERITY = {
    "hardcoded_crypto_key": "high",
    "client_side_auth": "medium",
    "dangerous_sink": "medium",
    "token_in_storage": "low",
    "debug_endpoint": "low",
    "websocket_with_token": "medium",
}


def extract_backend_info(text: str) -> dict[str, list[str]]:
    """API bases, backend hostnames and websocket URLs mentioned in a bundle.

    Bases come from `apiBase`/`baseURL` assignments and from any absolute
    URL whose path is API-shaped; hostnames from any absolute http(s) URL;
    websockets from `ws://`/`wss://` literals. Sorted, de-duplicated, and
    capped at 50 entries each so one bundle cannot flood the asset record.
    """
    from urllib.parse import urlsplit

    from .apidetect import API_PATH_RE

    api_bases: set[str] = set()
    backend_hosts: set[str] = set()
    websockets: set[str] = set()
    for match in _API_BASE_RE.finditer(text or ""):
        url = match.group("url")
        if "://" in url or url.startswith("/api"):
            api_bases.add(url[:200])
    for match in _API_URL_RE.finditer(text or ""):
        url = match.group("url")
        parts = urlsplit(url if "://" in url else f"https:{url}")
        if parts.hostname:
            backend_hosts.add(parts.hostname.lower())
        if parts.path and API_PATH_RE.search(parts.path):
            # The base is scheme://host + /api (or /api/vN when versioned).
            segments = [s for s in parts.path.split("/") if s]
            if segments[0].lower() in {"api", "apis", "rest"} and len(segments) >= 2 \
                    and re.match(r"v?\d+(?:\.\d+)?$", segments[1], re.I):
                prefix = "/" + "/".join(segments[:2])
            else:
                prefix = "/" + segments[0] if segments else ""
            api_bases.add(f"{parts.scheme or 'https'}://{parts.netloc}{prefix}")
    for match in _WS_URL_RE.finditer(text or ""):
        url = match.group("url")
        websockets.add(url[:200])
        parts = urlsplit(url)
        if parts.hostname:
            backend_hosts.add(parts.hostname.lower())
    return {
        "api_bases": sorted(api_bases)[:50],
        "backend_hosts": sorted(backend_hosts)[:50],
        "websocket_urls": sorted(websockets)[:50],
    }


def find_weaknesses(text: str, *, host: str, file: str) -> list[JsWeakness]:
    """Replayable / sensitive code patterns in one bundle, with evidence.

    Each hit keeps the matched line (redacted to 200 chars, long tokens cut)
    so a reviewer can see *why* it fired without re-reading the bundle.
    A secret value is never copied into evidence: the crypto-key pattern
    records the key's length and shape, not the key.
    """
    if not text:
        return []
    lines = _lines(text)
    found: list[JsWeakness] = []
    seen: set[tuple[str, int]] = set()

    def add(kind: str, line_no: int, detail: str, evidence: str = "") -> None:
        key = (kind, line_no)
        if key in seen:
            return
        seen.add(key)
        snippet = evidence or (lines[line_no - 1] if 0 < line_no <= len(lines) else "")
        snippet = re.sub(r"\S{60,}", "[long-token]", snippet.strip())[:200]
        found.append(JsWeakness(
            host=host, file=file, line=line_no, kind=kind,
            severity=_WEAKNESS_SEVERITY.get(kind, "low"),
            evidence=snippet, detail=detail,
        ))

    for index, line in enumerate(lines, start=1):
        if _CLIENT_AUTH_RE.search(line) or _ROLE_CHECK_RE.search(line):
            add("client_side_auth", index,
                "auth/role check in client-side code: the server must re-check it; "
                "client-side gating alone can be bypassed by editing the bundle")
        crypto = _CRYPTO_KEY_RE.search(line)
        if crypto:
            value = crypto.group("value")
            add("hardcoded_crypto_key", index,
                f"hardcoded crypto key material ({len(value)} chars) in the bundle: "
                "anyone who reads the bundle has the key",
                evidence=re.sub(re.escape(value), "[key-redacted]", line))
        if _DANGEROUS_SINK_RE.search(line):
            add("dangerous_sink", index,
                "dangerous sink (eval / new Function / innerHTML / document.write): "
                "a sink that ever receives attacker-controlled data is code execution")
        if _TOKEN_STORAGE_RE.search(line):
            add("token_in_storage", index,
                "token kept in localStorage/sessionStorage: readable by any script "
                "on the page (XSS turns into a stolen token)")
        for match in _DEBUG_ENDPOINT_RE.finditer(line):
            add("debug_endpoint", index,
                f"debug/test endpoint referenced in the bundle: {match.group('url')[:80]}")
        if _WS_TOKEN_RE.search(line):
            add("websocket_with_token", index,
                "websocket URL carries a token in the query string: tokens in URLs "
                "are logged and replayable")
    return found


def _lines(text: str) -> list[str]:
    return text.splitlines()


def _window_around(lines: list[str], index: int, *, radius: int = WINDOW_LINES) -> str:
    start = max(0, index - radius)
    end = min(len(lines), index + radius + 1)
    return "\n".join(lines[start:end])[:MAX_WINDOW_CHARS]


def _line_index(text: str, offset: int) -> int:
    return text.count("\n", 0, offset)


def _is_noise(value: str) -> bool:
    if _ASSET_HINT_RE.search(value):
        return True
    if _UUID_RE.match(value) or _HEX_RE.match(value) or _SEMVER_RE.match(value):
        return True
    if len(set(value)) <= 4:  # aaaaaaaa… or 0000000…
        return True
    return False


@dataclass
class Found:
    value: str
    kind_hint: str
    line: int
    window: str
    entropy: float = 0.0
    confirmed_pattern: str = ""


def _confirmed_pattern(value: str) -> str:
    """Which provider rule already recognises this exact value, if any."""
    for rule in RULES:
        for match in rule.pattern.finditer(value):
            if match.group(rule.group) == value:
                return rule.name
    return ""


def _confirmed_values(text: str) -> dict[str, str]:
    """Every value a provider rule already recognises, anywhere in the file."""
    found: dict[str, str] = {}
    for rule in RULES:
        for match in rule.pattern.finditer(text):
            value = match.group(rule.group)
            if value and value not in found:
                found[value] = rule.name
    return found


def _redact_window(window: str, *, confirmed: dict[str, str], candidates: list[str], own: str) -> str:
    """No window may carry a confirmed value, or any candidate in full.

    A window is a few lines of code, and those lines can hold another
    candidate's value. Redacting only the candidate under review would leak the
    neighbour, which is exactly the leak the rule is about.
    """
    for value in sorted(confirmed, key=len, reverse=True):
        if value in window:
            window = window.replace(value, f"<confirmed:{confirmed[value]}:{len(value)}>")
    for value in sorted(candidates, key=len, reverse=True):
        if value and value != own and value in window:
            window = window.replace(value, value[:12] + "…")
    if own and own in window:
        if own in confirmed:
            window = window.replace(own, f"<confirmed:{confirmed[own]}:{len(own)}>")
        else:
            window = window.replace(own, own[:12] + "…")
    return window[:MAX_WINDOW_CHARS]


def find_candidates(
    text: str,
    *,
    host: str,
    file: str,
    limit: int = MAX_CANDIDATES_PER_FILE,
) -> list[JsCandidate]:
    """Deterministic candidate selection. No AI here, and no whole file stored."""
    if not text:
        return []
    lines = _lines(text)
    raw: list[tuple[str, str, int]] = []
    seen: set[str] = set()

    def add(value: str, hint: str, offset: int) -> None:
        value = value.strip().strip("'\"`,;")
        if len(value) < 6 or value in seen or _is_noise(value):
            return
        seen.add(value)
        raw.append((value, hint, offset))

    for match in CONNECTION_RE.finditer(text):
        add(match.group(0), "connection_string", match.start())
    for match in AUTH_HEADER_RE.finditer(text):
        add(match.group(1), "token", match.start(1))
    for match in ASSIGN_RE.finditer(text):
        add(match.group(2), "password" if "pass" in match.group(1).lower() else "key", match.start(2))
    for match in TOKEN_RE.finditer(text):
        token = match.group(0)
        if len(token) < MIN_TOKEN_LEN or shannon(token) < MIN_ENTROPY:
            continue
        add(token, "unknown", match.start())

    confirmed = _confirmed_values(text)
    values = [value for value, _hint, _offset in raw]
    found: list[JsCandidate] = []
    for value, hint, offset in raw:
        index = _line_index(text, offset)
        window = _redact_window(
            _window_around(lines, index),
            confirmed=confirmed,
            candidates=values,
            own=value,
        )
        found.append(
            JsCandidate(
                host=host,
                file=file,
                line=index + 1,
                kind_hint=hint,
                value=value,
                entropy=round(shannon(value), 2),
                confirmed_pattern=confirmed.get(value, ""),
                window=window,
            )
        )
    found.sort(key=lambda c: (-c.entropy, c.line))
    return found[:limit]


def candidate_secret_kind(hint: str) -> SecretKind:
    return {
        "connection_string": SecretKind.CONNECTION_STRING,
        "token": SecretKind.TOKEN,
        "password": SecretKind.PASSWORD,
        "key": SecretKind.API_KEY,
    }.get(hint, SecretKind.OTHER)


# -- versions --------------------------------------------------------------- #


def extract_versions(text: str, *, url: str = "") -> list[ComponentVersion]:
    """Everything a deterministic rule can say about a component version."""
    found: dict[tuple[str, str], ComponentVersion] = {}

    def put(name: str, version: str, source: VersionSource, ref: str) -> None:
        name = name.strip().lower()
        if not name or name in _SKIP_MANIFEST:
            return
        key = (name, version)
        if key in found:
            return
        found[key] = ComponentVersion(
            name=name,
            version=version,
            source=source,
            evidence_ref=ref,
            confidence=Confidence.INFERRED,
        )

    if url:
        for match in FILENAME_VERSION_RE.finditer(url):
            put(match.group(1), match.group(2), VersionSource.FILENAME, url)
    for match in FILENAME_VERSION_RE.finditer(text):
        put(match.group(1), match.group(2), VersionSource.FILENAME, "bundle filename")

    for regex in BANNER_RES:
        for match in regex.finditer(text):
            banner = match.group(0)
            name_match = re.match(r"([A-Za-z.]+)", banner)
            name = (name_match.group(1) if name_match else "unknown").lower()
            put(name, match.group(1), VersionSource.BANNER, banner[:60])

    for match in MANIFEST_RE.finditer(text):
        name, version = match.group(1), match.group(2)
        if name in _SKIP_MANIFEST:
            continue
        put(name, version, VersionSource.MANIFEST, "inline manifest")

    return sorted(found.values(), key=lambda c: (c.name, c.version))


def version_candidates(text: str, *, host: str, file: str, known: set[str]) -> list[VersionCandidate]:
    """Components whose name is visible but whose version is not."""
    names: set[str] = set()
    for match in LIBRARY_HINT_RE.finditer(text):
        names.add(match.group(1).lower())
    for match in re.finditer(r"/([a-z0-9_.\-]+)\.js", text, re.I):
        names.add(match.group(1).lower())
    lines = _lines(text)
    out: list[VersionCandidate] = []
    for name in sorted(names - known):
        if len(name) < 3:
            continue
        index = next((i for i, line in enumerate(lines) if name in line.lower()), 0)
        out.append(
            VersionCandidate(
                host=host,
                file=file,
                component=name,
                window=_window_around(lines, index),
            )
        )
    return out
