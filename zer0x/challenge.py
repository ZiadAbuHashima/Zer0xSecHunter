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
"""

from __future__ import annotations

from enum import Enum
from typing import Mapping

from .state import ChallengeProvider, ChallengeRecord, ChallengeResolution

CF_BODY_MARKERS = (
    "__cf_chl",
    "cf_chl_opt",
    "just a moment",
    "checking your browser",
    "attention required! | cloudflare",
    "cf-browser-verification",
)
CAPTCHA_MARKERS = ("turnstile", "captcha", "hcaptcha", "recaptcha")
AKAMAI_MARKERS = ("akamai-grn", "akamai")
IMPERVA_HEADERS = ("incap_ses", "visid_incap")

CHALLENGE_STATUSES = {403, 429, 503}


class ChallengeAction(str, Enum):
    SKIP = "skip"                 # record it and move on
    TRY_HEADLESS = "try_headless"  # one browser attempt
    USE_COOKIE = "use_cookie"      # operator supplied a clearance cookie
    CLIENT_FIX = "client_fix"      # nothing we can do from here; ask the client


def _lower(headers: Mapping[str, str]) -> dict[str, str]:
    return {str(k).lower(): str(v) for k, v in headers.items()}


def detect_challenge(
    *,
    status_code: int,
    headers: Mapping[str, str],
    body: str = "",
    cdn: str = "",
) -> ChallengeRecord | None:
    """Return a record when the response is a WAF interstitial, else None.

    A bare 403 is not a challenge: it is often just a rule on one path.
    """
    h = _lower(headers)
    text = (body or "").lower()

    if "cf-mitigated" in h:
        provider, marker = ChallengeProvider.CLOUDFLARE, "cf-mitigated"
    elif "cf-ray" in h and (status_code in CHALLENGE_STATUSES or any(m in text for m in CF_BODY_MARKERS)):
        provider, marker = ChallengeProvider.CLOUDFLARE, "cf-ray"
    elif any(m in text for m in CF_BODY_MARKERS):
        provider, marker = ChallengeProvider.CLOUDFLARE, "body-marker"
    elif any(k in h for k in ("akamai-grn",)):
        provider, marker = ChallengeProvider.AKAMAI, "akamai-grn"
    elif any(prefix in key for prefix in IMPERVA_HEADERS for key in h):
        provider, marker = ChallengeProvider.IMPERVA, "incap_ses"
    elif cdn and status_code in CHALLENGE_STATUSES:
        provider, marker = ChallengeProvider.OTHER, f"cdn:{cdn}"
    else:
        return None

    if any(m in text for m in CAPTCHA_MARKERS):
        page_type = "captcha"
    elif any(m in text for m in CF_BODY_MARKERS):
        page_type = "interstitial"
    else:
        page_type = "blocked"
    return ChallengeRecord(provider=provider, marker=marker, page_type=page_type)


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
