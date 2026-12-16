"""Deterministic, read-only security checks on discovered surfaces.

The checks a manual JS-bundle audit performs, as rules over evidence the
pipeline already collected (seeded pages, crawl, JS bundles, API
endpoints and the responses already probed) plus a small fixed set of
read-only GETs (exposed well-known files, source maps of discovered
bundles). No credential guessing, no account probing, no OTP requests,
no POST auth attempts - ever. The honesty contract per check:

  * `confirmed` - the evidence itself was observed (a weak CSP
    directive in the header, a 200 with a content signature, an admin
    dictionary in a public payload);
  * `verify` - a surface or client-side signal that needs authorised
    server-side confirmation (distinct auth error strings, an OTP flow
    with no visible attempt limit, no rate-limit signal observed).
    Never worded as a confirmed vulnerability;
  * `positive_control` - a protection actually observed (headers
    present, source map 404, exposed file 404, rate-limit headers,
    auth required, public-by-design keys only);
  * `not_checked` - the surface was not reached, stated as such.

Exposed-file and source-map bodies are never stored: signature, status
and size only, so a real `.env` cannot leak into run.db or the report
through this module.
"""

from __future__ import annotations

import json
import re
from urllib.parse import urljoin, urlsplit

from .state import SecurityCheck

# --------------------------------------------------------------------------- #
# Finding catalogue: deterministic severity / impact / recommendation text
# --------------------------------------------------------------------------- #

#: category -> (severity, status, impact, recommendation). Status ""
#: means derive from confidence (confirmed stays confirmed, anything
#: else is a VERIFY item).
FINDING_CATALOGUE: dict[str, tuple[str, str, str, str]] = {
    "admin_dictionary_disclosure": (
        "low", "confirmed",
        "An unauthenticated visitor can map the admin feature/route "
        "surface, which helps target later attacks. The dictionary "
        "itself is not sensitive data.",
        "Split the admin dictionary from public pages, serve admin "
        "from a separate host where feasible, keep noindex, and "
        "monitor admin-path access."),
    "admin_login_public": (
        "info", "confirmed",
        "A public admin login page is expected; it is attack surface, "
        "not a vulnerability by itself.",
        "Keep it behind rate limiting / MFA and monitor it; a separate "
        "admin host reduces same-origin risk."),
    "username_enumeration_surface": (
        "low", "verify",
        "If the server confirms these client-side signals, an attacker "
        "can enumerate valid usernames/emails before password attacks.",
        "Verify server-side with authorised test accounts; use uniform "
        "messages/timing, rate-limit per IP/session and add CAPTCHA "
        "after repeated attempts."),
    "otp_policy": (
        "low", "verify",
        "A short code, weak attempt cap or unlimited resends would "
        "make OTP guessing feasible; client signals alone do not prove "
        "the server policy.",
        "Verify server-side: 6+ digit codes, strict per-session attempt "
        "cap (3-5), capped resends with cooldown, single-use, short "
        "TTL, bound to session/device."),
    "rate_limit_signal_absent": (
        "info", "verify",
        "No rate-limit signal was observed on the probed public "
        "endpoints; that does not prove rate limiting is absent (it "
        "may trigger only under load or per account).",
        "Verify with an authorised burst test; apply per-IP/session "
        "limits and alerting on public auth/lookup endpoints."),
    "missing_security_header": (
        "low", "confirmed",
        "A header that is not sent cannot protect the page (clickjacking, "
        "MIME sniffing, referrer leakage, downgrade).",
        "Send HSTS, CSP, frame protection, X-Content-Type-Options, "
        "Referrer-Policy and Permissions-Policy on HTML responses."),
    "weak_security_header": (
        "low", "confirmed",
        "A present-but-weak directive (e.g. CSP 'unsafe-inline') "
        "removes much of the protection the header exists to provide.",
        "Remove 'unsafe-inline'/'unsafe-eval'/wildcards from script "
        "sources (nonce + strict-dynamic), lengthen HSTS, and set "
        "nosniff / a strict Referrer-Policy."),
    "insecure_cookie": (
        "medium", "confirmed",
        "A session cookie without Secure/HttpOnly/SameSite can be "
        "stolen over plaintext, read by script, or sent cross-site.",
        "Set Secure; HttpOnly; SameSite=Lax or Strict on session "
        "cookies."),
    "source_map_exposed": (
        "low", "confirmed",
        "Source maps disclose original source structure, comments and "
        "sometimes internal paths, easing vulnerability research.",
        "Do not deploy .map files publicly, or restrict them to "
        "authenticated/internal access."),
    "exposed_file": (
        "high", "confirmed",
        "A publicly reachable config/backup file can disclose "
        "credentials, source or data (content was not stored; the "
        "signature alone proves exposure).",
        "Remove the file from the web root, block dotfiles/backups at "
        "the server, and rotate any credential it may have contained."),
    "exposed_file_possible": (
        "low", "verify",
        "The path answered 200 without a recognised content signature "
        "(often an SPA fallback); exposure is not proven.",
        "Confirm manually whether the response is the real file or a "
        "fallback page."),
    "unauthenticated_endpoint": (
        "medium", "confirmed",
        "A sensitive-looking API endpoint answered 2xx with no "
        "authentication sent.",
        "Require authentication/authorisation server-side, or confirm "
        "the data is intended to be public."),
    "admin_surface": (
        "info", "confirmed",
        "An admin-shaped path answered; surface to protect and monitor.",
        "Keep admin behind MFA/rate limiting; consider a separate host."),
    "admin_surface_unverified": (
        "info", "verify",
        "A model tag with no deterministic signal behind it.",
        "Check by hand before treating it as an admin surface."),
    "subdomain_takeover": (
        "high", "verify",
        "A dangling DNS record pointing at an unclaimed service can "
        "let someone else serve content on this hostname.",
        "Verify by hand, then remove the DNS record or reclaim the "
        "resource. No takeover was attempted."),
    "exposed_service": (
        "low", "verify",
        "A service on a non-standard port widens the attack surface; "
        "reachability/exploitability was not tested.",
        "Confirm the service is intended to be public and patched."),
    "cve_candidate": (
        "medium", "verify",
        "A known version inside an advisory range; reachability of the "
        "vulnerable code was not tested.",
        "Confirm the version, then upgrade or verify non-reachability."),
    "secret_possible_placeholder": (
        "info", "verify",
        "A demoted secret-shaped string that may be a placeholder.",
        "Judge the value in the secrets table; rotate if real."),
}


def catalogue_for(category: str) -> tuple[str, str, str, str]:
    if category in FINDING_CATALOGUE:
        return FINDING_CATALOGUE[category]
    if category.startswith("secret_"):
        return ("high", "verify",
                "A secret-shaped string in client code; if real and "
                "privileged, anyone can extract and use it.",
                "Confirm whether it is real, rotate it, and move "
                "privileged keys server-side.")
    if category.startswith("js_weakness_"):
        return ("low", "verify",
                "A replayable/sensitive pattern in client code; "
                "reachability was not tested.",
                "Review the pattern in context; move trust decisions "
                "server-side.")
    return ("info", "", "", "")


def record_check(state, store, check: SecurityCheck) -> SecurityCheck:
    """Insert or merge a check, keyed by (host, kind, target).

    Merging keeps evidence from every surface that proved the same
    thing (admin dictionary in the page AND the bundle) without
    duplicate rows; the stronger status wins (confirmed > verify >
    info > positive_control > not_checked) so a later weak observation
    never downgrades a proven one.
    """
    rank = {"confirmed": 4, "verify": 3, "info": 2,
            "positive_control": 1, "not_checked": 0}
    for existing in state.security_checks:
        if (existing.host, existing.kind, existing.target) == \
                (check.host, check.kind, check.target):
            for item in check.evidence:
                if item not in existing.evidence:
                    existing.evidence.append(item)
            existing.evidence = existing.evidence[:14]
            if rank.get(check.status, 0) > rank.get(existing.status, 0):
                existing.status = check.status
                existing.severity = check.severity
                existing.title = check.title or existing.title
                existing.impact = check.impact or existing.impact
                existing.recommendation = \
                    check.recommendation or existing.recommendation
            existing.checked = existing.checked or check.checked
            existing.details.update(check.details)
            if store is not None:
                try:
                    store.add_security_check(existing)
                except Exception:
                    pass
            return existing
    state.security_checks.append(check)
    if store is not None:
        try:
            store.add_security_check(check)
        except Exception:
            pass
    return check


def _check(host, kind, target, status, severity, title, evidence,
           *, checked=True, details=None) -> SecurityCheck:
    _sev, _status, impact, recommendation = catalogue_for(kind)
    return SecurityCheck(
        host=host, kind=kind, target=target, status=status,
        severity=severity, title=title, evidence=[e for e in evidence if e][:14],
        impact=impact, recommendation=recommendation, checked=checked,
        details=details or {})


# --------------------------------------------------------------------------- #
# 1. Admin panel surface + dictionary disclosure
# --------------------------------------------------------------------------- #

ADMIN_PATH_RE = re.compile(
    r"/(?:[a-z]{2}/)?(?:admin|wp-admin|administrator|manage|manager|"
    r"console|cpanel|phpmyadmin)(?:/|$)", re.I)

#: Generic admin feature labels. A public payload carrying many of
#: these as dictionary/navigation entries is disclosing the admin
#: feature map. Single words like "users" in prose are not enough:
#: the threshold below needs a cluster.
ADMIN_FEATURE_LABELS = (
    "audit log", "blacklist", "disputes", "appeals", "withdrawals",
    "top-ups", "topups", "kyc", "payment gateways", "promo codes",
    "supervisors", "verifications", "roles and permissions",
    "user management", "manage users", "admin dashboard",
    "system settings", "integrations", "moderation queue",
    "reported content", "refund requests", "commission settings",
    "feature flags", "access control", "admin panel",
)
_PERMISSION_RE = re.compile(
    r"\b(?:can_(?:manage|view|edit|delete|approve)_[a-z_]+|"
    r"manage_(?:users|roles|payments|settings|content)|"
    r"view_(?:audit_log|reports|users)|admin\.[a-z_.]+|"
    r"permission[s]?\s*[:=]\s*\[)", re.I)
_ADMIN_ROUTE_RE = re.compile(
    r"""["'`]((?:/[a-z0-9_\-]+)*?/admin/([a-z0-9_\-]+)[a-z0-9_\-/]*)["'`]""",
    re.I)
_ADMIN_AUTH_SEGMENTS = {"login", "auth", "verify", "resend", "otp",
                        "logout", "signin", "sign-in"}


def admin_dictionary_signals(text: str) -> dict:
    """Concrete dictionary/feature disclosure signals in a payload.

    Returns labels/routes/permissions found; the caller decides the
    threshold. Auth endpoints alone never count: an admin login bundle
    naming its own login/verify/resend routes is normal.
    """
    body = text or ""
    lowered = body.lower()
    labels = [label for label in ADMIN_FEATURE_LABELS if label in lowered]
    routes = sorted({
        match.group(1) for match in _ADMIN_ROUTE_RE.finditer(body)
        if match.group(2).lower() not in _ADMIN_AUTH_SEGMENTS})
    permissions = sorted({m.group(0).lower()
                          for m in _PERMISSION_RE.finditer(body)})
    return {"labels": labels, "routes": routes, "permissions": permissions}


def dictionary_is_disclosure(signals: dict) -> bool:
    return (len(signals["labels"]) >= 5
            or len(signals["routes"]) >= 4
            or len(signals["permissions"]) >= 4
            or (len(signals["labels"]) >= 3 and len(signals["routes"]) >= 2))


def check_admin_dictionary(state, store, *, host: str, source: str,
                           text: str, auth_sent: bool = False) -> bool:
    """Record a confirmed dictionary disclosure, if the evidence is there."""
    return record_admin_dictionary_signals(
        state, store, host=host, source=source,
        signals=admin_dictionary_signals(text), auth_sent=auth_sent)


def record_admin_dictionary_signals(state, store, *, host: str,
                                    source: str, signals: dict,
                                    auth_sent: bool = False) -> bool:
    """Same check from pre-extracted signals (HTML cache reuse)."""
    signals = {
        "labels": list((signals or {}).get("labels", [])),
        "routes": list((signals or {}).get("routes", [])),
        "permissions": list((signals or {}).get("permissions", [])),
    }
    if not dictionary_is_disclosure(signals):
        return False
    count = (len(signals["labels"]) + len(signals["routes"])
             + len(signals["permissions"]))
    severity = "medium" if count >= 12 else "low"
    evidence = [f"source: {source}"]
    if signals["labels"]:
        evidence.append("admin feature labels: "
                        + ", ".join(signals["labels"][:10]))
    if signals["routes"]:
        evidence.append("admin routes: " + ", ".join(signals["routes"][:8]))
    if signals["permissions"]:
        evidence.append("permission/feature names: "
                        + ", ".join(signals["permissions"][:8]))
    if auth_sent:
        evidence.append("fetched with configured auth: public "
                        "reachability of this payload not proven")
    record_check(state, store, _check(
        host, "admin_dictionary_disclosure", host,
        "verify" if auth_sent else "confirmed", severity,
        "Admin feature dictionary disclosed in a public payload",
        evidence,
        details={"labels": str(len(signals["labels"])),
                 "routes": str(len(signals["routes"])),
                 "permissions": str(len(signals["permissions"]))}))
    return True


_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_PASSWORD_INPUT_RE = re.compile(
    r"<input[^>]+type\s*=\s*[\"']?password", re.I)


def page_title(body: str) -> str:
    match = _TITLE_RE.search(body or "")
    if not match:
        return ""
    return re.sub(r"\s+", " ", match.group(1)).strip()[:120]


def check_admin_page(state, store, *, host: str, url: str, status: int,
                     body: str, final_url: str = "",
                     redirect_chain=(), auth_sent: bool = False) -> None:
    """Classify one seeded admin-shaped page response.

    200 + login form = public login page (info / positive-control
    context, not a finding). 401/403 or a redirect to a login path =
    auth required (positive control). Dictionary signals in the body
    are a separate confirmed disclosure check.
    """
    check_admin_page_features(
        state, store, host=host, url=url, status=status,
        title=page_title(body),
        login_form=bool(_PASSWORD_INPUT_RE.search(body or "")),
        admin_signals=admin_dictionary_signals(body or ""),
        final_url=final_url, redirect_chain=redirect_chain,
        auth_sent=auth_sent)


def check_admin_page_features(state, store, *, host: str, url: str,
                              status: int, title: str = "",
                              login_form: bool = False,
                              admin_signals: dict | None = None,
                              final_url: str = "",
                              redirect_chain=(),
                              auth_sent: bool = False) -> None:
    """check_admin_page from cached HTML features (no body retained)."""
    path = urlsplit(url).path
    if not ADMIN_PATH_RE.search(path):
        return
    hops = [str((hop or {}).get("to") or "") for hop in (redirect_chain or ())]
    redirect_to_login = any(
        re.search(r"/(?:login|signin|sign-in|auth)(?:/|$|\?)",
                  urlsplit(hop).path, re.I) for hop in hops if hop)
    evidence = [f"GET {url} -> {status}"]
    if title:
        evidence.append(f"title: {title}")
    if final_url and final_url != url:
        evidence.append(f"final URL: {final_url}")
    if auth_sent:
        evidence.append("fetched with configured auth: public "
                        "reachability not proven")
    if status in (401, 403) or redirect_to_login:
        evidence.append("authentication required before admin content"
                        + (" (redirect to login)" if redirect_to_login else ""))
        record_check(state, store, _check(
            host, "admin_auth_required", url, "positive_control", "info",
            "Admin surface requires authentication", evidence))
    elif 200 <= status < 300 and login_form:
        evidence.append("login form present (password input)")
        record_check(state, store, _check(
            host, "admin_login_public", url,
            "info" if not auth_sent else "verify", "info",
            "Admin login page publicly reachable", evidence))
    elif 200 <= status < 300:
        evidence.append("admin-shaped page answered 2xx without a "
                        "login form in the static HTML")
        record_check(state, store, _check(
            host, "admin_login_public", url, "verify", "low",
            "Admin-shaped page answered without a visible login form",
            evidence))
    record_admin_dictionary_signals(
        state, store, host=host, source=url,
        signals=admin_signals or {}, auth_sent=auth_sent)


# --------------------------------------------------------------------------- #
# 2/3. Auth enumeration + OTP policy signals (client-side only)
# --------------------------------------------------------------------------- #

AUTH_PATH_RE = re.compile(
    r"/(?:auth|login|signin|sign-in|register|signup|sign-up|forgot|"
    r"password|otp|verify|check-username|username|account)(?:/|$)", re.I)
OTP_PATH_RE = re.compile(
    r"(?:otp|totp|two-factor|2fa|verification[-_/]?code|one[-_/]?time)",
    re.I)
_ENUMERATION_ENDPOINT_RE = re.compile(
    r"(?:check[-_/]?(?:username|email|user)|username[-_/]?(?:check|available)|"
    r"availability|exists)", re.I)

_EXISTS_PATTERNS = (
    "username is already taken", "username already taken",
    "username is taken", "user already exists", "account already exists",
    "email already registered", "email is already registered",
    "already registered", "username unavailable", "name is taken",
)
_NOT_FOUND_PATTERNS = (
    "user not found", "username not found", "no account found",
    "account not found", "email not registered", "no user with",
    "user does not exist",
)
_WRONG_PASSWORD_PATTERNS = (
    "incorrect password", "invalid password", "wrong password",
    "password is incorrect",
)
_GENERIC_AUTH_PATTERNS = (
    "invalid credentials", "invalid username or password",
    "incorrect username or password", "invalid login credentials",
)


def auth_error_signals(text: str) -> dict[str, list[str]]:
    lowered = (text or "").lower()
    return {
        "exists": [p for p in _EXISTS_PATTERNS if p in lowered],
        "not_found": [p for p in _NOT_FOUND_PATTERNS if p in lowered],
        "wrong_password": [p for p in _WRONG_PASSWORD_PATTERNS
                           if p in lowered],
        "generic": [p for p in _GENERIC_AUTH_PATTERNS if p in lowered],
    }


def otp_signals(text: str) -> dict:
    body = text or ""
    lowered = body.lower()
    signals: dict = {"present": bool(OTP_PATH_RE.search(body)
                                     or "otp" in lowered)}
    short = re.search(
        r"(?:otp[_-]?length|code[_-]?length|otpLength)\b[^0-9]{0,60}?"
        r"(?:[:?]\s*|=\s*|length\s*:\s*)([0-9])\b", body)
    fallback = re.search(
        r"otp[_-]?length[^;]{0,120}?:\s*\(?[^;]{0,60}?([0-9])\s*\)?\s*[;,)]",
        body)
    lengths = sorted({int(m.group(1)) for m in (short, fallback) if m})
    signals["lengths"] = lengths
    signals["resend"] = [name for name in (
        "resend_after", "resendafter", "resend_cooldown", "cooldown",
        "retry_after") if name in lowered]
    signals["attempts"] = [name for name in (
        "attempts_exceeded", "otp_attempts", "max_attempts",
        "attempts_remaining", "too_many_attempts", "locked") if name in lowered]
    signals["expiry"] = [name for name in (
        "expires_in", "otp_expires", "expiry", "ttl") if name in lowered]
    signals["fallback"] = [name for name in (
        "totp", "recovery_code", "recovery code", "backup_code")
        if name in lowered]
    return signals


def record_js_auth_otp_signals(state, store, *, host: str, source: str,
                               text: str) -> None:
    """Store client-side auth/OTP signals from one bundle/spec text.

    These are signal rows; the API stage folds them into the final
    per-host auth/OTP surface checks once endpoints are inventoried.
    If the API stage is skipped, correlate still surfaces them.
    """
    errors = auth_error_signals(text)
    if errors["exists"] or errors["not_found"] or errors["generic"]:
        evidence = [f"source: {source}"]
        for key in ("exists", "not_found", "wrong_password", "generic"):
            if errors[key]:
                evidence.append(f"{key} messages: "
                                + "; ".join(errors[key][:4]))
        record_check(state, store, _check(
            host, "auth_error_signals", host, "verify", "low",
            "Distinct auth error-message strings in client code",
            evidence, details={k: ",".join(v) for k, v in errors.items() if v}))
    signals = otp_signals(text)
    if signals["present"] and (signals["lengths"] or signals["resend"]
                                or signals["attempts"] or signals["fallback"]):
        evidence = [f"source: {source}"]
        if signals["lengths"]:
            evidence.append("OTP length signal(s): "
                            + ", ".join(str(n) for n in signals["lengths"]))
        for key in ("resend", "attempts", "expiry", "fallback"):
            if signals[key]:
                evidence.append(f"{key} indicators: "
                                + ", ".join(signals[key][:5]))
        record_check(state, store, _check(
            host, "otp_policy_signals", host, "verify", "low",
            "OTP policy indicators in client code", evidence,
            details={k: ",".join(map(str, v)) for k, v in signals.items()
                     if isinstance(v, list) and v}))


def endpoint_path(key: str) -> str:
    url = key.split(" ", 1)[-1]
    return urlsplit(url).path or url


def finalise_auth_otp_checks(state, store, endpoints, *,
                             spec_texts: dict[str, str] | None = None) -> None:
    """Per-host auth/OTP surface checks from the endpoint inventory.

    Enumeration is a VERIFY item only: an availability endpoint or
    distinct error strings are signals, and no account was probed.
    OTP policy absence is recorded as unknown/VERIFY, never claimed
    vulnerable.
    """
    for host, text in (spec_texts or {}).items():
        record_js_auth_otp_signals(state, store, host=host,
                                   source="API spec document", text=text)
    def _canon(host: str) -> str:
        # Endpoint hosts may drop the port the host record carries
        # (127.0.0.1 vs 127.0.0.1:8080): one host, one check row.
        if host in state.hosts:
            return host
        for name in state.hosts:
            if name.split(":")[0] == host.split(":")[0]:
                return name
        return host

    by_host: dict[str, list] = {}
    for endpoint in endpoints:
        by_host.setdefault(_canon(endpoint.host), []).append(endpoint)
    for host, host_endpoints in sorted(by_host.items()):
        auth_eps = [e for e in host_endpoints
                    if AUTH_PATH_RE.search(endpoint_path(e.key))]
        otp_eps = [e for e in host_endpoints
                   if OTP_PATH_RE.search(endpoint_path(e.key))]
        if auth_eps:
            signal = next((c for c in state.security_checks
                           if c.host.split(":")[0] == host.split(":")[0]
                           and c.kind == "auth_error_signals"),
                          None)
            enum_eps = [e for e in auth_eps
                        if _ENUMERATION_ENDPOINT_RE.search(endpoint_path(e.key))]
            evidence = ["auth endpoints: "
                        + ", ".join(sorted(e.key for e in auth_eps)[:10])]
            if enum_eps:
                evidence.append("availability/check endpoint(s): "
                                + ", ".join(sorted(e.key for e in enum_eps)[:5])
                                + " (not probed with any username)")
            if signal is not None:
                evidence.extend(signal.evidence[:6])
            distinct = bool(enum_eps) or (
                signal is not None
                and (signal.details.get("exists")
                     or signal.details.get("not_found"))
                and (signal.details.get("wrong_password")
                     or signal.details.get("exists")))
            if distinct:
                record_check(state, store, _check(
                    host, "username_enumeration_surface", host,
                    "verify", "low",
                    "Username-enumeration surface (VERIFY - not probed)",
                    evidence))
            elif signal is not None and signal.details.get("generic"):
                evidence.append("generic invalid-credentials message in "
                                "client code; no distinct user-exists "
                                "signal observed")
                record_check(state, store, _check(
                    host, "auth_generic_errors", host,
                    "positive_control", "info",
                    "Generic auth error messages observed", evidence))
            else:
                record_check(state, store, _check(
                    host, "auth_surface", host, "info", "info",
                    "Auth endpoints inventoried", evidence))
        if otp_eps:
            signal = next((c for c in state.security_checks
                           if c.host.split(":")[0] == host.split(":")[0]
                           and c.kind == "otp_policy_signals"),
                          None)
            evidence = ["OTP endpoints: "
                        + ", ".join(sorted(e.key for e in otp_eps)[:10])
                        + " (no OTP request sent)"]
            if signal is not None:
                evidence.extend(signal.evidence[:6])
            lengths = []
            if signal is not None and signal.details.get("lengths"):
                lengths = [int(n) for n in
                           signal.details["lengths"].split(",") if n.isdigit()]
            short = [n for n in lengths if n < 6]
            has_attempts = bool(signal and signal.details.get("attempts"))
            has_resend = bool(signal and signal.details.get("resend"))
            if short:
                evidence.append(
                    f"client accepts a {min(short)}-digit code when the "
                    "server omits the length (fallback signal)")
                record_check(state, store, _check(
                    host, "otp_policy", host, "verify", "medium",
                    "OTP length fallback below 6 digits (VERIFY server policy)",
                    evidence))
            elif has_attempts and has_resend and lengths and min(lengths) >= 6:
                evidence.append("client signals show attempt limiting, "
                                "resend cooldown and 6+ digit length; "
                                "server enforcement not tested")
                record_check(state, store, _check(
                    host, "otp_policy_controls", host,
                    "positive_control", "info",
                    "OTP attempt/resend/length controls signalled",
                    evidence))
            else:
                evidence.append(
                    "OTP policy unknown from client/spec signals "
                    f"(attempt limit {'signalled' if has_attempts else 'not observed'}, "
                    f"resend cooldown {'signalled' if has_resend else 'not observed'}, "
                    f"length {'signalled' if lengths else 'not observed'})")
                record_check(state, store, _check(
                    host, "otp_policy", host, "verify", "info",
                    "OTP policy unknown (VERIFY)", evidence))


# --------------------------------------------------------------------------- #
# 4. Rate-limit signals from responses already collected
# --------------------------------------------------------------------------- #

RATE_LIMIT_HEADERS = (
    "retry-after", "x-ratelimit-limit", "x-ratelimit-remaining",
    "x-ratelimit-reset", "ratelimit-limit", "ratelimit-remaining",
    "ratelimit-reset", "ratelimit", "x-rate-limit-limit",
    "x-rate-limit-remaining",
)


def rate_limit_signals(status: int, headers: dict | None) -> list[str]:
    lowered = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    signals = []
    if status == 429:
        signals.append("HTTP 429 observed")
    for name in RATE_LIMIT_HEADERS:
        if name in lowered:
            signals.append(f"{name}: {lowered[name][:60]}")
    return signals


def finalise_rate_limit_checks(state, store, observations) -> None:
    """observations: [(host, endpoint_key, status, headers, public)].

    Only responses the API stage already collected are used - no extra
    burst, no new probes. Absence is 'no signal observed', a VERIFY
    item, never a confirmed 'no rate limiting'.
    """
    by_host: dict[str, list] = {}
    for obs in observations:
        host = obs[0]
        if host not in state.hosts:
            for name in state.hosts:
                if name.split(":")[0] == host.split(":")[0]:
                    host = name
                    break
        by_host.setdefault(host, []).append(obs)
    for host, rows in sorted(by_host.items()):
        public = [r for r in rows if r[4]]
        signalled = []
        for _host, key, status, headers, _public in rows:
            signals = rate_limit_signals(status, headers)
            if signals:
                signalled.append(f"{key} -> {status}; " + ", ".join(signals))
        if signalled:
            record_check(state, store, _check(
                host, "rate_limit_controls", host, "positive_control",
                "info", "Rate-limit signals observed on probed endpoints",
                signalled[:8]))
        elif public:
            record_check(state, store, _check(
                host, "rate_limit_signal_absent", host, "verify", "info",
                "No rate-limit signal observed on probed public endpoints",
                [f"{len(public)} public endpoint(s) probed read-only; "
                 "no 429 / Retry-After / X-RateLimit header observed",
                 "public endpoints: "
                 + ", ".join(sorted(r[1] for r in public)[:8])]))
        else:
            record_check(state, store, _check(
                host, "rate_limit_signal_absent", host, "not_checked",
                "info", "Rate limiting not checked (no public endpoint probed)",
                [f"{len(rows)} endpoint(s) probed, none public; "
                 "rate-limit signals not assessed"],
                checked=False))


# --------------------------------------------------------------------------- #
# 5. Security-header checks (positive controls + weak/missing evidence)
# --------------------------------------------------------------------------- #


def record_header_checks(state, store, issue) -> None:
    """Positive controls for what is present; one actionable row for
    what is missing/weak (correlate turns the header_checks record
    itself into findings, so this row is not double-counted)."""
    if issue.present_headers:
        evidence = [f"GET {issue.url}",
                    "present: " + ", ".join(issue.present_headers)]
        csp = issue.csp_directives or {}
        strong = []
        if "'unsafe-inline'" not in csp.get("script-src", "") \
                and "script-src" in csp:
            strong.append("CSP script-src without 'unsafe-inline'")
        if csp.get("frame-ancestors"):
            strong.append(f"CSP frame-ancestors {csp['frame-ancestors']}")
        if csp.get("object-src") == "'none'":
            strong.append("CSP object-src 'none'")
        if strong:
            evidence.append("strong directives: " + "; ".join(strong))
        good_cookies = [c for c in issue.cookie_checks if "missing" not in c]
        if good_cookies:
            evidence.append("cookie flags complete: "
                            + "; ".join(good_cookies[:4]))
        record_check(state, store, _check(
            issue.host, "security_headers_present", issue.url,
            "positive_control", "info",
            "Security headers present", evidence))
    problems = ([f"missing: {name}" for name in issue.missing_headers]
                + list(issue.weak_headers) + list(issue.insecure_cookies))
    if problems:
        severity = "medium" if issue.insecure_cookies else "low"
        record_check(state, store, _check(
            issue.host, "security_headers", issue.url, "confirmed",
            severity, "Missing/weak security headers or cookie flags",
            [f"GET {issue.url}", *problems[:12]]))


# --------------------------------------------------------------------------- #
# 6. Source maps
# --------------------------------------------------------------------------- #

_SOURCE_MAP_RE = re.compile(
    r"//[#@]\s*sourceMappingURL\s*=\s*(\S+)|/\*[#@]\s*sourceMappingURL\s*=\s*(\S+?)\s*\*/")


def source_map_url(bundle_url: str, body: str) -> tuple[str, bool]:
    """(map URL, declared). Declared via sourceMappingURL, else the
    conventional bundle URL + '.map'. Data-URI maps return ('data:', True)."""
    match = _SOURCE_MAP_RE.search(body or "")
    if match:
        ref = (match.group(1) or match.group(2) or "").strip()
        if ref.startswith("data:"):
            return "data:", True
        return urljoin(bundle_url, ref), True
    return bundle_url.split("?", 1)[0] + ".map", False


def source_map_signature(body: str) -> dict | None:
    """Parse a map body into counts/sample names only - never sourcesContent."""
    text = (body or "").strip()
    if not text:
        return None
    try:
        doc = json.loads(text)
    except ValueError:
        if '"sources"' in text and '"mappings"' in text:
            return {"sources_count": -1, "sample": [], "partial": True}
        return None
    if not isinstance(doc, dict) or not isinstance(doc.get("sources"), list):
        return None
    sources = [str(s)[:120] for s in doc["sources"]]
    return {"sources_count": len(sources), "sample": sources[:5],
            "partial": False}


def record_source_map_result(state, store, *, host: str, bundle_url: str,
                             map_url: str, declared: bool, status: int,
                             body: str, size: int = 0) -> None:
    if map_url == "data:":
        record_check(state, store, _check(
            host, "source_map_exposed", bundle_url, "confirmed", "low",
            "Inline source map embedded in bundle",
            [f"bundle: {bundle_url}",
             "sourceMappingURL is a data: URI (inline map shipped)"]))
        return
    signature = source_map_signature(body) if status == 200 else None
    if status == 200 and signature is not None:
        count = signature["sources_count"]
        evidence = [f"GET {map_url} -> 200",
                    f"bundle: {bundle_url}",
                    "declared via sourceMappingURL" if declared
                    else "conventional .map path (not declared)",
                    f"sources: {count if count >= 0 else 'present (partial read)'}"
                    + (f" ({', '.join(signature['sample'])})"
                       if signature["sample"] else ""),
                    f"size: {size or len(body.encode('utf-8', 'replace'))} bytes"]
        record_check(state, store, _check(
            host, "source_map_exposed", map_url, "confirmed", "low",
            "JavaScript source map publicly exposed", evidence))
    elif status in (401, 403, 404, 410):
        record_check(state, store, _check(
            host, "source_map_absent", map_url, "positive_control",
            "info", "Source map not exposed",
            [f"GET {map_url} -> {status}", f"bundle: {bundle_url}"]))
    elif status == 200:
        record_check(state, store, _check(
            host, "source_map_exposed", map_url, "verify", "info",
            "Source-map path answered 200 without a map signature",
            [f"GET {map_url} -> 200 (no sources/mappings signature; "
             "likely a fallback page)", f"bundle: {bundle_url}"]))
    else:
        record_check(state, store, _check(
            host, "source_map_absent", map_url, "not_checked", "info",
            "Source map check inconclusive",
            [f"GET {map_url} -> {status}", f"bundle: {bundle_url}"],
            checked=False))


def record_source_map_deduped(state, store, *, host: str,
                              bundle_url: str, map_url: str,
                              first_bundle_url: str,
                              first_map_url: str) -> None:
    """Conventional .map probe deduplicated (v1.17), recorded honestly.

    An undeclared bundle whose content (sha256) and filename are
    identical to an already-probed bundle does not get a second
    conventional .map request. This host's map was therefore NOT
    checked - recorded as not_checked with the first probe named,
    never claimed absent or exposed by inference. Declared maps
    (sourceMappingURL) are always probed and never land here.
    """
    record_check(state, store, _check(
        host, "source_map_not_checked", map_url, "not_checked", "info",
        "Conventional source-map probe deduplicated (identical bundle)",
        [f"bundle: {bundle_url}",
         "no sourceMappingURL declared; conventional .map path "
         "not probed for this copy",
         f"identical bundle content+filename already probed: "
         f"{first_bundle_url} -> {first_map_url}",
         "this host's conventional map is unchecked, not absent"],
        checked=False))


# --------------------------------------------------------------------------- #
# 7. Exposed well-known files
# --------------------------------------------------------------------------- #

#: Small fixed list, recorded in the report. Read-only GET, signature
#: required for a confirmed finding, body never stored.
EXPOSED_FILE_PATHS = (
    "/.env", "/.env.local", "/.git/config", "/backup.zip",
    "/backup.sql", "/package.json", "/composer.json", "/web.config",
)


def exposed_file_signature(path: str, body: str,
                           content_type: str = "") -> str:
    """Content signature name, or '' when the body does not prove the file."""
    text = body or ""
    if path in ("/.env", "/.env.local"):
        keys = re.findall(r"(?m)^[A-Z][A-Z0-9_]{1,60}\s*=", text)
        return f"env-style assignments ({len(keys)} keys, values not stored)" \
            if len(keys) >= 2 else ""
    if path == "/.git/config":
        if "[core]" in text and "repositoryformatversion" in text:
            return "git config ([core] repositoryformatversion)"
        return ""
    if path == "/backup.zip":
        if text.startswith("PK\x03\x04") or text.startswith("PK"):
            return "ZIP archive signature (PK)"
        return ""
    if path == "/backup.sql":
        if re.search(r"(?i)\b(CREATE TABLE|INSERT INTO|DROP TABLE)\b", text):
            return "SQL dump statements"
        return ""
    if path in ("/package.json", "/composer.json"):
        try:
            doc = json.loads(text)
        except ValueError:
            return ""
        if isinstance(doc, dict) and (
                "dependencies" in doc or "devDependencies" in doc
                or "require" in doc or "scripts" in doc):
            return "package manifest with dependencies/scripts"
        return ""
    if path == "/web.config":
        return "IIS web.config (<configuration>)" \
            if "<configuration" in text.lower() else ""
    return ""


def record_exposed_file_result(state, store, *, host: str, url: str,
                               path: str, status: int, body: str,
                               content_type: str = "", size: int = 0,
                               final_url: str = "") -> None:
    signature = exposed_file_signature(path, body, content_type) \
        if status == 200 else ""
    size_text = size or len((body or "").encode("utf-8", "replace"))
    if status == 200 and signature:
        severity = "low" if path in ("/package.json", "/composer.json") \
            else "high"
        record_check(state, store, _check(
            host, "exposed_file", url, "confirmed", severity,
            f"Exposed file publicly reachable: {path}",
            [f"GET {url} -> 200", f"signature: {signature}",
             f"content-type: {content_type or 'unknown'}",
             f"size: {size_text} bytes (body not stored)"]))
    elif status in (401, 403, 404, 410):
        record_check(state, store, _check(
            host, "exposed_file_absent", url, "positive_control", "info",
            f"Exposed-file path not public: {path}",
            [f"GET {url} -> {status}"]))
    elif status == 200:
        record_check(state, store, _check(
            host, "exposed_file_possible", url, "verify", "info",
            f"Well-known path answered 200 without a signature: {path}",
            [f"GET {url} -> 200, no content signature "
             "(likely a fallback page; body not stored)",
             f"size: {size_text} bytes"]))
    elif 300 <= status < 400:
        record_check(state, store, _check(
            host, "exposed_file_absent", url, "positive_control", "info",
            f"Exposed-file path redirects (not served): {path}",
            [f"GET {url} -> {status}"
             + (f" to {final_url}" if final_url else "")]))
    else:
        record_check(state, store, _check(
            host, "exposed_file_absent", url, "not_checked", "info",
            f"Exposed-file check inconclusive: {path}",
            [f"GET {url} -> {status}"], checked=False))


# --------------------------------------------------------------------------- #
# Report helpers
# --------------------------------------------------------------------------- #

#: Check kinds correlate converts into findings. Signal rows and the
#: header row are excluded (folded into final checks / header findings).
FINDING_CHECK_KINDS = frozenset({
    "admin_dictionary_disclosure", "username_enumeration_surface",
    "otp_policy", "rate_limit_signal_absent", "source_map_exposed",
    "exposed_file", "exposed_file_possible", "admin_login_public",
})


def is_highlight_endpoint(key: str) -> str:
    """'admin' | 'auth' | 'otp' | '' - for endpoint-inventory highlighting."""
    path = endpoint_path(key)
    if OTP_PATH_RE.search(path):
        return "otp"
    if ADMIN_PATH_RE.search(path) or "/admin" in path.lower():
        return "admin"
    if AUTH_PATH_RE.search(path):
        return "auth"
    return ""
