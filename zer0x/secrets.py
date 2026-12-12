"""Secret mining for JS bundles and page sources.

The rules are provider formats first and generic assignments second, because a
provider prefix (`AKIA`, `ghp_`, `xoxb-`) is self-identifying while
`apiKey: "…"` is a guess that needs an entropy check to be worth reporting.

Two deliberate choices, both the operator's:

  * values are kept in plaintext. A masked value he cannot read makes him chase
    something worthless, and the report does not leave his context. `--mask-secrets`
    on the exporter exists for the day one does.
  * a regex hit is not a vulnerability. It is a string at a file:line, and the
    confidence says whether the string is a provider format (confirmed) or a
    generic assignment that might be a placeholder (inferred).
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from .state import Confidence, Secret, SecretKind

#: Values that look like keys but are documentation, not credentials.
PLACEHOLDERS = (
    "xxxx", "your_", "your-", "yourapi", "example", "changeme", "placeholder",
    "redacted", "dummy", "sample", "test_key", "abcdef", "1234567890",
    "process.env", "${", "{{", "<", "todo", "none", "null", "undefined",
)


def shannon(value: str) -> float:
    """Bits per character. A real key is close to random; a word is not."""
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


@dataclass(frozen=True)
class Rule:
    name: str
    kind: SecretKind
    pattern: re.Pattern[str]
    group: int = 1
    min_entropy: float = 0.0
    structured: bool = True  # provider format: the prefix itself identifies it


RULES: tuple[Rule, ...] = (
    Rule("aws_access_key", SecretKind.CLOUD_KEY, re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")),
    Rule("google_api_key", SecretKind.API_KEY, re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b")),
    Rule("stripe_key", SecretKind.API_KEY, re.compile(r"\b((?:sk|pk|rk)_(?:live|test)_[0-9A-Za-z]{16,})\b")),
    Rule("github_token", SecretKind.API_KEY, re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b")),
    Rule("slack_token", SecretKind.API_KEY, re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{10,})\b")),
    Rule("sendgrid_key", SecretKind.API_KEY, re.compile(r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b")),
    Rule("twilio_key", SecretKind.API_KEY, re.compile(r"\b(SK[0-9a-f]{32})\b")),
    Rule("jwt", SecretKind.JWT, re.compile(r"\b(eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,})\b")),
    Rule(
        "private_key_block",
        SecretKind.PRIVATE_KEY,
        re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----)"),
    ),
    Rule(
        "generic_assignment",
        SecretKind.API_KEY,
        re.compile(
            r"""(?i)\b[A-Za-z0-9_$]*(?:api[_\-]?key|apikey|secret[_\-]?key|access[_\-]?token|auth[_\-]?token|client[_\-]?secret|bearer)"""
            r"""\s*[:=]\s*["'`]([^"'`\s]{12,120})["'`]""",
        ),
        min_entropy=3.2,
        structured=False,
    ),
    Rule(
        "generic_password",
        SecretKind.PASSWORD,
        re.compile(r"""(?i)\b[A-Za-z0-9_$]*(?:password|passwd|pwd)\s*[:=]\s*["'`]([^"'`\s]{8,120})["'`]"""),
        min_entropy=2.8,
        structured=False,
    ),
)

#: Cap per file so one minified bundle cannot flood the report.
MAX_HITS_PER_FILE = 200

#: Public identifiers that are designed to ship in client code: a captcha
#: site key (reCAPTCHA/hCaptcha/Turnstile), a publishable/payment public
#: key, anything the code itself names a site/public/publishable key.
#: These are not secret leaks and must never headline as secrets; they
#: are recorded once as `public_site_key` at unknown confidence so the
#: classification is auditable, and excluded from secret counts.
_PUBLIC_CONTEXT_RE = re.compile(
    r"(?i)(?:site[_\-]?key|public[_\-]?key|publishable|recaptcha|hcaptcha"
    r"|turnstile|captcha[^\n]{0,40}key|key[^\n]{0,40}captcha)")
#: reCAPTCHA site keys are 40 chars starting 6L; the secret key has the
#: same shape, so the value alone is NOT classified public - only the
#: surrounding name/context (sitekey vs secret) decides.
_CAPTCHA_VALUE_RE = re.compile(r"^6L[0-9A-Za-z_\-]{38}$")


def is_public_site_key(value: str, context: str = "") -> bool:
    """True when this value is a public identifier, not a leaked secret.

    Publishable keys identify themselves (`pk_live_`/`pk_test_`); captcha
    site keys are decided by context - the same 6L... shape is the
    server-side secret when the code calls it a secret, and that stays a
    secret finding."""
    if value.startswith(("pk_live_", "pk_test_")):
        return True
    ctx = context or ""
    if re.search(r"(?i)secret", ctx) and not re.search(
            r"(?i)site[_\-]?key", ctx):
        return False
    return bool(_PUBLIC_CONTEXT_RE.search(ctx))


def _is_placeholder(value: str) -> bool:
    low = value.lower()
    if any(marker in low for marker in PLACEHOLDERS):
        return True
    # "your-key-here" style filler and repeated-character runs.
    if len(set(low)) <= 4:
        return True
    return False


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def scan_text(
    text: str,
    *,
    host: str,
    file: str,
    max_hits: int = MAX_HITS_PER_FILE,
) -> list[Secret]:
    """Every rule over one document, de-duplicated by (rule, value)."""
    if not text:
        return []
    hits: list[Secret] = []
    seen: set[tuple[str, str]] = set()
    for rule in RULES:
        for match in rule.pattern.finditer(text):
            value = match.group(rule.group)
            if not value or _is_placeholder(value):
                continue
            if rule.min_entropy and shannon(value) < rule.min_entropy:
                continue
            # Public site/publishable keys: recorded as public, never as
            # a secret leak (context = the assignment around the value).
            context = text[max(0, match.start() - 80):match.start()]
            public = is_public_site_key(value, context)
            pattern = "public_site_key" if public else rule.name
            key = (pattern, value)
            if key in seen:
                continue
            seen.add(key)
            hits.append(
                Secret(
                    host=host,
                    file=file,
                    line=_line_of(text, match.start(rule.group)),
                    kind=rule.kind,
                    pattern=pattern,
                    value=value,
                    entropy=round(shannon(value), 2),
                    confidence=(Confidence.UNKNOWN if public else
                                Confidence.CONFIRMED if rule.structured
                                else Confidence.INFERRED),
                    validated_by=(["public_identifier"] if public
                                  else ["content"]),
                )
            )
            if len(hits) >= max_hits:
                return hits
    # A captcha site key named as such may match no secret rule at all
    # (the name is not apiKey/secret): still record the classification
    # once, so "no hardcoded secrets except a public site key" is what
    # the report can honestly say.
    for match in re.finditer(
            r"""(?i)\b([A-Za-z0-9_$]*(?:site[_\-]?key|recaptcha|hcaptcha|turnstile)[A-Za-z0-9_$]*)"""
            r"""\s*[:=]\s*["'`]([^"'`\s]{12,120})["'`]""", text):
        if "secret" in match.group(1).lower():
            continue  # a captcha *secret* key is a secret, not public
        value = match.group(2)
        if _is_placeholder(value) or ("public_site_key", value) in seen:
            continue
        if any(value == hit.value for hit in hits):
            continue
        seen.add(("public_site_key", value))
        hits.append(Secret(
            host=host, file=file, line=_line_of(text, match.start(2)),
            kind=SecretKind.API_KEY, pattern="public_site_key", value=value,
            entropy=round(shannon(value), 2), confidence=Confidence.UNKNOWN,
            validated_by=["public_identifier"]))
        if len(hits) >= max_hits:
            break
    return hits


def scan_bundle(text: str, *, url: str, host: str) -> list[Secret]:
    return scan_text(text, host=host, file=url)
