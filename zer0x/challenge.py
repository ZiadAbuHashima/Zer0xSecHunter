"""WAF interstitials: detect them, name them, and decide the next move.

What the tooling actually does, checked against the sources in CHALLENGE.md:
  * httpx reports the CDN/WAF provider (cdncheck) but has no challenge handling.
  * naabu skips port scanning CDN ranges; it does not get past anything.
  * katana's headless mode runs a real browser, and katana detects captcha pages
    (`-filter-page-type captcha`) and can hand a captcha to a third-party paid
    solver (`-csp`). It does not solve anything itself.
  * A cf_clearance cookie is, in Cloudflare's own words, tied to the visitor and
    device that earned it and is not reusable elsewhere.

So this module does one honest thing: classify, try a browser once, otherwise
record why we stopped and tell the operator the fix that actually works.

Classification is multi-signal (phase-2 audit, point 19): status,
headers, content-type, body signatures, challenge cookies and redirect
patterns each contribute evidence, and the verdict is one of
confirmed | probable | possible | none | unknown. A CDN plus a 403
alone is *possible*, never confirmed - plenty of plain forbidden pages
sit behind a CDN. Only confirmed/probable make a host CHALLENGED; a
possible record is evidence attached to a host whose state is still
decided by its status (distinct 2xx/3xx = ALIVE, unchanged).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Mapping
from urllib.parse import urlsplit

from .state import ChallengeProvider, ChallengeRecord, ChallengeResolution

CF_BODY_MARKERS = (
    "__cf_chl",
    "cf_chl_opt",
    "just a moment",
    "checking your browser",
    "checking if the site connection is secure",
    "verify you are human",
    "enable javascript and cookies to continue",
    "attention required! | cloudflare",
    "attention required",
    "cf-browser-verification",
    "/cdn-cgi/challenge-platform",
)
CAPTCHA_MARKERS = ("turnstile", "captcha", "hcaptcha", "recaptcha")
AKAMAI_MARKERS = ("akamai-grn", "akamai")
IMPERVA_HEADERS = ("incap_ses", "visid_incap")

#: Body signatures per provider, beyond Cloudflare.
BODY_MARKERS: dict[ChallengeProvider, tuple[str, ...]] = {
    ChallengeProvider.CLOUDFLARE: CF_BODY_MARKERS,
    ChallengeProvider.AKAMAI: (
        "reference #", "access denied", "akamai", "errors.edgesuite.net"),
    ChallengeProvider.IMPERVA: (
        "incapsula incident id", "request unsuccessful. incapsula",
        "_incapsula_resource"),
    ChallengeProvider.OTHER: (
        "datadome", "px-captcha", "perimeterx", "kasada", "awswaf",
        "aws-waf", "sucuri website firewall", "bot detection",
        "are you a robot", "unusual traffic"),
}

#: Set-Cookie names a WAF/bot manager sets on challenged responses.
CHALLENGE_COOKIES = (
    "cf_clearance", "__cf_bm", "incap_ses", "visid_incap", "datadome",
    "_px", "ak_bmsc", "bm_sz", "aws-waf-token", "sucuri_cloudproxy",
)

#: Header names that indicate a WAF/CDN edge (weak alone, strong combined).
EDGE_HEADERS = (
    "cf-ray", "cf-mitigated", "akamai-grn", "x-akamai", "x-iinfo",
    "x-datadome", "x-px", "x-sucuri-id", "x-cdn", "x-amz-cf-id",
)

CHALLENGE_STATUSES = {403, 429, 503}

_REDIRECT_CHALLENGE_RE = re.compile(
    r"/(?:cdn-cgi/challenge|captcha|challenge|bot-check|verify)(?:[-/]|$|\?)",
    re.I)


class ChallengeAction(str, Enum):
    SKIP = "skip"                 # record it and move on
    TRY_HEADLESS = "try_headless"  # one browser attempt
    USE_COOKIE = "use_cookie"      # operator supplied a clearance cookie
    CLIENT_FIX = "client_fix"      # nothing we can do from here; ask the client


@dataclass
class ChallengeAssessment:
    classification: str = "unknown"   # confirmed|probable|possible|none|unknown
    provider: ChallengeProvider = ChallengeProvider.OTHER
    marker: str = ""
    page_type: str = ""               # captcha | interstitial | blocked
    evidence: list[str] = field(default_factory=list)

    def to_record(self) -> ChallengeRecord:
        return ChallengeRecord(
            provider=self.provider, marker=self.marker,
            page_type=self.page_type,
            classification=self.classification,
            evidence=list(self.evidence))


def _lower(headers: Mapping[str, str]) -> dict[str, str]:
    return {str(k).lower(): str(v) for k, v in headers.items()}


def _cookie_names(headers: Mapping[str, str]) -> list[str]:
    names: list[str] = []
    raw = headers.get("set-cookie", "")
    for chunk in raw.split(","):
        name = chunk.split("=", 1)[0].strip().lower()
        if name and " " not in name:
            names.append(name)
    # Test doubles / fingerprint reconstruction may pass cookie names as
    # header keys (incap_ses_1: x); those count too.
    for key in headers:
        if any(key.startswith(prefix) for prefix in IMPERVA_HEADERS):
            names.append(key)
    return names


def body_markers_in(body: str) -> list[str]:
    """Known challenge body signatures present in a body (for the
    fingerprint, so liveness keeps the evidence without the body)."""
    text = (body or "").lower()
    found: list[str] = []
    for markers in BODY_MARKERS.values():
        for marker in markers:
            if marker in text and marker not in found:
                found.append(marker)
    for marker in CAPTCHA_MARKERS:
        if marker in text and marker not in found:
            found.append(marker)
    return found


def classify_challenge(
    *,
    status_code: int,
    headers: Mapping[str, str],
    body: str = "",
    cdn: str = "",
    content_type: str = "",
    cookie_names: list[str] | None = None,
    body_markers: list[str] | None = None,
) -> ChallengeAssessment:
    """Multi-signal verdict with the evidence that produced it.

    Scoring is deliberately conservative: one weak signal (CDN, an edge
    header, a captcha widget word) is only *possible*; confirmed needs
    a challenge-specific signal (cf-mitigated, an interstitial body, a
    challenge cookie plus a challenge status, a challenge redirect).
    A JSON API error behind a CDN is not a browser interstitial.
    """
    h = _lower(headers)
    text = (body or "").lower()
    ctype = (content_type or h.get("content-type", "")).lower()
    is_html = "html" in ctype or (not ctype and "<" in text[:200])
    is_json = "json" in ctype
    cookies = [c.lower() for c in (cookie_names or [])] or _cookie_names(h)
    markers = list(dict.fromkeys(
        [*(body_markers or []), *body_markers_in(text)]))
    evidence: list[str] = []
    provider = ChallengeProvider.OTHER
    marker = ""

    challenge_status = status_code in CHALLENGE_STATUSES
    if challenge_status:
        evidence.append(f"status {status_code}")
    if cdn:
        evidence.append(f"cdn {cdn}")
    edge_headers = [name for name in EDGE_HEADERS
                    if any(key.startswith(name) for key in h)]
    for name in edge_headers:
        evidence.append(f"header {name}")
    challenge_cookies = [name for name in cookies
                         if any(name.startswith(prefix)
                                for prefix in CHALLENGE_COOKIES)]
    for name in challenge_cookies:
        evidence.append(f"challenge cookie {name}")
    for found in markers:
        evidence.append(f"body marker {found!r}")
    location = h.get("location", "")
    redirect_challenge = bool(
        300 <= status_code < 400 and location
        and _REDIRECT_CHALLENGE_RE.search(
            urlsplit(location).path + "?" + urlsplit(location).query))
    if redirect_challenge:
        evidence.append(f"redirect to challenge path {location[:120]}")
    if is_html and challenge_status:
        evidence.append("html response")
    if is_json and challenge_status:
        evidence.append("json response (api error shape, not an interstitial)")

    # Provider from the strongest provider-specific signal present.
    # httpx fingerprints often carry ONLY cdn_name/title/server (no
    # header dict, no body), so those fields count as provider
    # signals too - an Akamai 403 used to fall through to OTHER /
    # possible and read as a plain http_error.
    cdn_name = (cdn or "").lower()
    server = h.get("server", "").lower()
    akamai_signal = (
        "akamai" in cdn_name or "akamai" in server
        or any(key.startswith(("akamai-", "x-akamai")) for key in h)
        or any(c.startswith(("ak_bmsc", "bm_sz")) for c in challenge_cookies)
        or any(m in markers for m in
               ("akamai", "errors.edgesuite.net", "reference #")))
    if "cf-mitigated" in h or "cf-ray" in h or "cloudflare" in cdn_name \
            or "cloudflare" in server or any(
            m in markers for m in CF_BODY_MARKERS) or \
            any(c.startswith(("cf_clearance", "__cf_bm"))
                for c in challenge_cookies):
        provider = ChallengeProvider.CLOUDFLARE
    elif akamai_signal:
        provider = ChallengeProvider.AKAMAI
        evidence.append("akamai signal (cdn/server/header/cookie/body)")
    elif any(c.startswith(IMPERVA_HEADERS) for c in challenge_cookies) or \
            any("incapsula" in m for m in markers) or \
            "imperva" in cdn_name or "incapsula" in cdn_name:
        provider = ChallengeProvider.IMPERVA

    strong_body = [m for m in markers if m not in CAPTCHA_MARKERS
                   and m not in ("access denied", "akamai")]
    captcha_body = [m for m in markers if m in CAPTCHA_MARKERS]

    akamai_strong_signal = akamai_signal and "akamai" not in cdn_name or (
        "akamai" in server
        or any(key.startswith(("akamai-", "x-akamai")) for key in h)
        or any(c.startswith(("ak_bmsc", "bm_sz")) for c in challenge_cookies)
        or any(m in markers for m in
               ("akamai", "errors.edgesuite.net", "reference #")))
    if "cf-mitigated" in h:
        classification, marker = "confirmed", "cf-mitigated"
    elif akamai_signal and challenge_status and (
            "access denied" in markers
            or "errors.edgesuite.net" in markers
            or "reference #" in markers):
        # The classic Akamai block page: 403 + Access Denied (+
        # Reference # / errors.edgesuite.net), even when httpx only
        # kept cdn_name + title. Blocked by Akamai/WAF, not dead.
        classification, marker = "confirmed", "akamai-access-denied"
    elif akamai_strong_signal and challenge_status and is_html \
            and not is_json:
        classification, marker = "probable", "akamai-edge"
    elif redirect_challenge:
        classification, marker = "confirmed", "challenge-redirect"
    elif strong_body and (challenge_status or edge_headers or cdn):
        classification, marker = "confirmed", f"body:{strong_body[0]}"
    elif challenge_cookies and challenge_status and is_html:
        classification, marker = "confirmed", f"cookie:{challenge_cookies[0]}"
    elif captcha_body and challenge_status and (edge_headers or cdn or is_html):
        classification, marker = "confirmed", f"captcha:{captcha_body[0]}"
    elif strong_body:
        # Interstitial body on a 200 (Cloudflare serves these as 200).
        classification, marker = "confirmed", f"body:{strong_body[0]}"
    elif challenge_status and edge_headers and not is_json:
        # Provider edge header + challenge status: probable (the old
        # behaviour). The generic CDN flag alone, below, is only
        # possible - and a JSON API error is never an interstitial.
        classification, marker = "probable", edge_headers[0]
    elif challenge_status and challenge_cookies:
        classification, marker = "probable", f"cookie:{challenge_cookies[0]}"
    elif challenge_status and captcha_body:
        classification, marker = "probable", f"captcha:{captcha_body[0]}"
    elif challenge_status and (cdn or edge_headers):
        # CDN + 403 alone: possible, never confirmed/challenged.
        classification = "possible"
        marker = f"cdn:{cdn}" if cdn else edge_headers[0]
    elif captcha_body or challenge_cookies or markers:
        # A captcha widget on a normal page, or a bot-manager cookie on
        # a 200: recorded as possible, the host stays ALIVE.
        classification = "possible"
        marker = (f"captcha:{captcha_body[0]}" if captcha_body
                  else f"cookie:{challenge_cookies[0]}" if challenge_cookies
                  else f"body:{markers[0]}")
    elif status_code == 0:
        classification, marker = "unknown", ""
        evidence.append("no response to classify")
    elif challenge_status:
        classification, marker = "unknown", ""
        evidence.append("challenge status with no cdn/header/body signal")
    else:
        classification, marker = "none", ""

    if captcha_body:
        page_type = "captcha"
    elif strong_body:
        page_type = "interstitial"
    elif classification in ("confirmed", "probable", "possible"):
        page_type = "blocked"
    else:
        page_type = ""
    return ChallengeAssessment(
        classification=classification, provider=provider, marker=marker,
        page_type=page_type, evidence=evidence)


def blocked_label(provider) -> str:
    """Operator-facing wording: name the WAF, never just http_error."""
    name = getattr(provider, "value", str(provider or "other"))
    pretty = {"akamai": "Akamai", "cloudflare": "Cloudflare",
              "imperva": "Imperva"}.get(name, "WAF")
    return f"blocked by {pretty}/WAF" if pretty != "WAF" else "blocked by WAF"


def detect_challenge(
    *,
    status_code: int,
    headers: Mapping[str, str],
    body: str = "",
    cdn: str = "",
    content_type: str = "",
    cookie_names: list[str] | None = None,
    body_markers: list[str] | None = None,
) -> ChallengeRecord | None:
    """A record when the response is a WAF interstitial, else None.

    Only confirmed/probable verdicts return a record here (the host is
    CHALLENGED). A bare 403, and CDN + 403 alone, are not a challenge:
    use classify_challenge for the possible/unknown evidence.
    """
    assessment = classify_challenge(
        status_code=status_code, headers=headers, body=body, cdn=cdn,
        content_type=content_type, cookie_names=cookie_names,
        body_markers=body_markers)
    if assessment.classification in ("confirmed", "probable"):
        return assessment.to_record()
    return None


def next_action(
    record: ChallengeRecord,
    *,
    has_cookie: bool = False,
    attempts_used: int = 0,
    attempts_total: int = 0,
    max_attempts_total: int = 5,
    headless_available: bool = True,
) -> tuple[ChallengeAction, str]:
    """The fixed rule. No model, no improvisation, no proxy rotation."""
    if has_cookie:
        return ChallengeAction.USE_COOKIE, "operator supplied a clearance cookie for this host"
    if not headless_available:
        return ChallengeAction.CLIENT_FIX, "no headless browser here; ask the client to allowlist our IP"
    if attempts_used >= 1:
        return ChallengeAction.SKIP, "one browser attempt already failed on this host"
    if attempts_total >= max_attempts_total:
        return ChallengeAction.SKIP, f"run-wide headless budget ({max_attempts_total}) used"
    return ChallengeAction.TRY_HEADLESS, "one browser attempt"


def apply_resolution(record: ChallengeRecord, resolution: ChallengeResolution) -> ChallengeRecord:
    record.resolution = resolution
    record.attempts += 1
    return record
