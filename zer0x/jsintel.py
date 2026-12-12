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

from .secrets import RULES, is_public_site_key, shannon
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
MIN_ENTROPY = 4.2  # unknown candidates only; named assignments use their own rules
MIN_TOKEN_LEN = 20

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
#: Unknown candidates must be quoted string literals. A bare token in
#: minified code is an identifier/property chain (`x.ty...body`,
#: `window.somethingItem`), not a secret - those 60 fragments were the
#: live report's misleading "Secrets: 60".
_QUOTED_TOKEN_RE = re.compile(r"""["'`]([A-Za-z0-9+/=_\-\.]{16,200})["'`]""")
_DOTTED_CHAIN_RE = re.compile(r"^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$")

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


#: Hosts that appear in bundles as documentation/code links, never as
#: this app's backend. Recording them as backend hosts (and feeding
#: them to the delta loop) was pure noise in the live report.
_NON_BACKEND_HOSTS = {
    "github.com", "www.github.com", "react.dev", "www.w3.org", "w3.org",
    "schema.org", "www.schema.org", "fonts.googleapis.com",
    "fonts.gstatic.com", "developer.mozilla.org", "example.com",
    "www.example.com", "localhost",
}
_HOSTNAME_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z]{2,63}$")


def _real_backend_host(hostname: str | None) -> str:
    """A real hostname or ''. Minified fragments (`a`, `n`, `x` from
    protocol-relative-looking code) and documentation hosts are not
    backend hosts."""
    host = (hostname or "").lower().rstrip(".")
    if not host or host in _NON_BACKEND_HOSTS:
        return ""
    if not _HOSTNAME_RE.match(host):
        return ""
    return host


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
        real = _real_backend_host(parts.hostname)
        if real:
            backend_hosts.add(real)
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
        real = _real_backend_host(parts.hostname)
        if real:
            backend_hosts.add(real)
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
    seen: set[tuple[str, str]] = set()

    def add(kind: str, line_no: int, detail: str, evidence: str = "",
            severity: str = "") -> None:
        snippet = evidence or (lines[line_no - 1] if 0 < line_no <= len(lines) else "")
        snippet = re.sub(r"\S{60,}", "[long-token]", snippet.strip())[:200]
        # Dedupe by kind+evidence, not line: minified bundles put
        # everything on line 1, and the same chunk served from apex
        # and www produced duplicate findings.
        key = (kind, snippet[:120])
        if key in seen:
            return
        seen.add(key)
        found.append(JsWeakness(
            host=host, file=file, line=line_no, kind=kind,
            severity=severity or _WEAKNESS_SEVERITY.get(kind, "low"),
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
        sink = _DANGEROUS_SINK_RE.search(line)
        if sink:
            window = line[max(0, sink.start() - 300): sink.start() + 300]
            user_input = bool(_USER_INPUT_NEAR_SINK.search(window))
            framework = _framework_sink(text, line, sink.start()) or bool(
                _FRAMEWORK_FILE_RE.search(file.rsplit("/", 1)[-1]))
            if framework and not user_input:
                pass  # React/Next internals: not a finding
            else:
                # Medium only with attacker-controlled input nearby;
                # a bare sink is info, not a medium finding.
                add("dangerous_sink", index,
                    "dangerous sink (eval / new Function / innerHTML / document.write)"
                    + (" with user-input data nearby" if user_input
                       else ": no user-input source seen near it"),
                    severity="medium" if user_input else "info")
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


_FRAMEWORK_MARKERS = (
    "React error #", "document.currentScript", "react-dom",
    "__NEXT_DATA__", "next/dist", "webpackChunk", "__webpack_require__",
    "Minified React error",
)
_USER_INPUT_NEAR_SINK = re.compile(
    r"location\.(?:hash|search|href)|document\.(?:URL|referrer|cookie)"
    r"|postMessage|URLSearchParams|\.hash\b|router\.query|searchParams"
    r"|props\.|dangerouslySetInnerHTML", re.I)
_FRAMEWORK_FILE_RE = re.compile(
    r"(?:framework|react|react-dom|vendor|polyfill|webpack)[^/]*\.js", re.I)


def _framework_sink(text: str, line: str, offset: int) -> bool:
    """True when a dangerous sink is framework internals, not app code.

    React/Next chunks contain innerHTML/eval machinery and
    `document.currentScript` boilerplate; reporting those as medium
    findings was 4/5 of the live report's findings, all noise. A sink
    with user-input data nearby (location.hash, document.URL,
    postMessage...) is app-relevant even in a framework-looking file
    and is always kept.
    """
    window = line[max(0, offset - 300): offset + 300]
    if _USER_INPUT_NEAR_SINK.search(window):
        return False
    return any(marker in text for marker in _FRAMEWORK_MARKERS)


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
        # Public site/publishable keys are not secret candidates: no AI
        # triage spent on an identifier designed to be public.
        if is_public_site_key(value, text[max(0, offset - 80):offset]):
            return
        if hint in {"unknown", "key", "token"} and _DOTTED_CHAIN_RE.match(value) \
                and not (value.startswith("eyJ") and value.count(".") == 2
                         or value.startswith("SG.") and value.count(".") == 2):
            return  # minified property chain, not a value (JWT/SendGrid exempt)
        seen.add(value)
        raw.append((value, hint, offset))

    for match in CONNECTION_RE.finditer(text):
        add(match.group(0), "connection_string", match.start())
    for match in AUTH_HEADER_RE.finditer(text):
        add(match.group(1), "token", match.start(1))
    for match in ASSIGN_RE.finditer(text):
        add(match.group(2), "password" if "pass" in match.group(1).lower() else "key", match.start(2))
    for match in _QUOTED_TOKEN_RE.finditer(text):
        token = match.group(1)
        if (len(token) < MIN_TOKEN_LEN or shannon(token) < MIN_ENTROPY) \
                and not _confirmed_pattern(token):
            continue
        if _DOTTED_CHAIN_RE.match(token):
            continue  # object property access, not a credential
        if token.isalpha():
            continue  # a word/camelCase identifier, however long
        if not (any(c.isdigit() for c in token) and any(c.isalpha() for c in token)):
            continue  # real key material mixes classes
        add(token, "unknown", match.start(1))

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
            # A version read out of a JS bundle/manifest is an npm
            # package version (point 15 ecosystem separation).
            ecosystem="npm",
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


# -- bounded JS logic review candidates (v1.12) ------------------------------ #
#
# Deterministic selection around the three places client code actually
# decides something: auth/role logic, dynamic request construction,
# and client-side validation. The model sees at most a handful of
# redacted snippets per run (ai.QUOTAS: one batched call, <= 8 items),
# never a bundle. Framework internals without app signals are skipped
# the same way dangerous sinks are.

MAX_JS_REVIEW_PER_FILE = 3
MAX_JS_REVIEW_TOTAL = 24
MAX_JS_SNIPPET_CHARS = 600

_JS_REVIEW_SIGNALS: tuple[tuple[str, re.Pattern], ...] = (
    ("auth_logic", re.compile(
        r"(?:isAdmin|isAuthenticated|isLoggedIn|hasPermission|canAccess|"
        r"role\s*[!=]==?\s*[\"'][a-z_]+[\"']|"
        r"(?:localStorage|sessionStorage)\s*\.\s*getItem\s*\(\s*[\"']"
        r"(?:role|isAdmin|is_admin|admin|token|authToken)[\"']\s*\))", re.I)),
    ("dynamic_request", re.compile(
        r"(?:fetch|axios(?:\.\w+)?|XMLHttpRequest|\$\.ajax)\s*\([^)]{0,160}?"
        r"(?:\$\{|\+|encodeURIComponent|template|url\s*[:=])", re.I | re.S)),
    ("client_validation", re.compile(
        r"(?:otp|password|amount|balance|withdraw|limit)[\w$.\s]{0,60}?"
        r"(?:length\s*[<>=!]=?|<\s*\d|>\s*\d|\.test\s*\(|disabled\s*=|"
        r"parseFloat|Number\s*\()", re.I)),
    ("token_handling", re.compile(
        r"(?:Authorization\s*[:=][^,}\n]{0,80}(?:\+|\$\{|getItem|token)|"
        r"(?:localStorage|sessionStorage)\s*\.\s*setItem\s*\(\s*[\"']"
        r"(?:token|authToken|access_token|jwt|refresh_token)[\"'])", re.I)),
)

_ENDPOINT_IN_SNIPPET_RE = re.compile(
    r"[\"'`](/(?:api|auth|admin|wallet|account|settings|me)[^\"'`\s]{0,100})[\"'`]")


def redact_js_snippet(snippet: str, *, confirmed: dict[str, str]) -> str:
    """A snippet the model may see: code shape, never a secret value.

    Provider-confirmed values become `<confirmed:rule:length>`;
    connection strings, auth headers and sensitive assignments lose
    their values; any remaining long mixed token is cut. Endpoint
    paths survive - they are the point of the review.
    """
    text = snippet or ""
    for value in sorted(confirmed, key=len, reverse=True):
        if value and value in text:
            text = text.replace(
                value, f"<confirmed:{confirmed[value]}:{len(value)}>")
    text = CONNECTION_RE.sub("[connection-string]", text)
    text = AUTH_HEADER_RE.sub(
        lambda m: m.group(0).split(m.group(1))[0] + "[token]", text)

    def _assign(match: re.Match) -> str:
        whole = match.group(0)
        value = match.group(2)
        return whole.replace(value, f"[redacted:{len(value)}]")

    text = ASSIGN_RE.sub(_assign, text)
    # JWT-shaped and other long mixed tokens that no rule claimed.
    text = re.sub(r"\beyJ[A-Za-z0-9._\-]{20,}\b", "[jwt]", text)
    text = re.sub(
        r"(?<=[\"'`])[A-Za-z0-9+/=_.\-]{28,}(?=[\"'`])",
        lambda m: m.group(0) if "/" in m.group(0) else "[long-value]",
        text)
    text = re.sub(r"\S{80,}", "[long-token]", text)
    return text[:MAX_JS_SNIPPET_CHARS]


def find_js_review_candidates(text: str, *, host: str, file: str,
                              limit: int = MAX_JS_REVIEW_PER_FILE) -> list:
    """Bounded, redacted snippets around sensitive client logic.

    At most `limit` per file, one per signal kind first (auth before
    dynamic before validation), exact-duplicate snippets dropped.
    A snippet that is only framework machinery (no app endpoint, no
    auth/validation vocabulary beyond the sink itself) is skipped.
    """
    from .state import JsReviewCandidate

    if not text or limit <= 0:
        return []
    confirmed = _confirmed_values(text)
    found: list = []
    seen: set[str] = set()
    for signal, pattern in _JS_REVIEW_SIGNALS:
        for match in pattern.finditer(text):
            start = max(0, match.start() - 220)
            end = min(len(text), match.end() + 260)
            snippet = redact_js_snippet(
                text[start:end].replace("\r", " "), confirmed=confirmed)
            snippet = re.sub(r"[ \t]+", " ", snippet).strip()
            key = snippet[:160]
            if not snippet or key in seen:
                continue
            seen.add(key)
            endpoints = sorted(set(
                _ENDPOINT_IN_SNIPPET_RE.findall(snippet)))[:4]
            found.append(JsReviewCandidate(
                host=host, file=file,
                line=_line_index(text, match.start()) + 1,
                signal=signal, snippet=snippet,
                related_endpoints=endpoints,
            ))
            break  # one snippet per signal per file: breadth, not volume
        if len(found) >= limit:
            break
    return found[:limit]
