"""Run state: the single source of truth for one run.

Design rules encoded here:
  * A host always has an explicit state plus the reason it got there. Timeouts
    and refusals are different states, and neither one is "dead".
  * State changes go through ALLOWED_TRANSITIONS. A stage cannot move a host
    from nxdomain to alive by accident, and cannot silently forget a block.
  * Every transition is appended to an events log. The report is a query over
    this state, never a template filled from memory of what a tool printed.
  * Persistence is SQLite in WAL mode so parallel workers can write without
    corrupting the run, and so an interrupted run resumes instead of restarting.
"""

from __future__ import annotations

import json
import sqlite3
import warnings
import uuid
from datetime import date, datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Iterable, Iterator

from pydantic import BaseModel, ConfigDict, Field, model_validator

SCHEMA_VERSION = 1


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


# --------------------------------------------------------------------------- #
# Enumerations
# --------------------------------------------------------------------------- #


class PipelineStage(str, Enum):
    SCOPE = "scope"
    ENUMERATE = "enumerate"
    WILDCARD = "wildcard"
    RESOLVE = "resolve"
    LIVENESS = "liveness"
    PORTSCAN = "portscan"
    CRAWL = "crawl"
    JS_ANALYSIS = "js_analysis"
    API_DISCOVERY = "api_discovery"
    CORRELATE = "correlate"
    REPORT = "report"


class AssetState(str, Enum):
    """What we actually know about a host. Not a boolean called 'alive'."""

    DISCOVERED = "discovered"          # name came out of an enumeration source
    OUT_OF_SCOPE = "out_of_scope"      # terminal: gate refused it
    NXDOMAIN = "nxdomain"              # terminal: no DNS record at all
    WILDCARD_SUSPECT = "wildcard_suspect"  # resolves only because of a wildcard
    RESOLVED = "resolved"              # has an A/AAAA record, nothing more
    ALIVE = "alive"                    # an HTTP response came back
    HTTP_ERROR = "http_error"          # server answered 4xx/5xx: up, not usable
    TLS_ONLY = "tls_only"              # TLS handshake ok, HTTP failed
    CHALLENGED = "challenged"          # WAF/JS challenge in front (cf-ray etc.)
    REFUSED = "refused"                # TCP RST: host up, port closed
    FILTERED = "filtered"              # no answer at all: ambiguous, keep probing
    BLOCKED = "blocked"                # we were rate limited or banned


TERMINAL_STATES = frozenset({AssetState.OUT_OF_SCOPE, AssetState.NXDOMAIN})

#: A host that answered over HTTP. The report body is about these.
ANSWERING_STATES = frozenset(
    {AssetState.ALIVE, AssetState.HTTP_ERROR, AssetState.CHALLENGED}
)

#: No answer at all. His document says these are not recorded as "dead" and are
#: kept out of the report body; they stay in the state so the run can say how many
#: names were tried and why they are missing.
SILENT_STATES = frozenset(
    {AssetState.FILTERED, AssetState.REFUSED, AssetState.TLS_ONLY, AssetState.NXDOMAIN}
)

#: A host that answered is never demoted back to "unresolved".
ALLOWED_TRANSITIONS: dict[AssetState, frozenset[AssetState]] = {
    AssetState.DISCOVERED: frozenset(
        {
            # A single probe can already answer "alive" or "filtered"; an HTTP
            # response is itself proof that the name resolved.
            AssetState.OUT_OF_SCOPE,
            AssetState.NXDOMAIN,
            AssetState.RESOLVED,
            AssetState.WILDCARD_SUSPECT,
            AssetState.ALIVE,
            AssetState.HTTP_ERROR,
            AssetState.TLS_ONLY,
            AssetState.CHALLENGED,
            AssetState.REFUSED,
            AssetState.FILTERED,
            AssetState.BLOCKED,
        }
    ),
    AssetState.RESOLVED: frozenset(
        {
            AssetState.ALIVE,
            AssetState.HTTP_ERROR,
            AssetState.TLS_ONLY,
            AssetState.CHALLENGED,
            AssetState.REFUSED,
            AssetState.FILTERED,
            AssetState.BLOCKED,
            AssetState.WILDCARD_SUSPECT,
            AssetState.NXDOMAIN,
        }
    ),
    AssetState.WILDCARD_SUSPECT: frozenset(
        {
            AssetState.ALIVE,
            AssetState.HTTP_ERROR,
            AssetState.CHALLENGED,
            AssetState.REFUSED,
            AssetState.FILTERED,
            AssetState.NXDOMAIN,
            AssetState.OUT_OF_SCOPE,
        }
    ),
    AssetState.ALIVE: frozenset(
        {AssetState.HTTP_ERROR, AssetState.CHALLENGED, AssetState.BLOCKED, AssetState.TLS_ONLY}
    ),
    AssetState.HTTP_ERROR: frozenset(
        {AssetState.ALIVE, AssetState.CHALLENGED, AssetState.BLOCKED, AssetState.TLS_ONLY}
    ),
    AssetState.TLS_ONLY: frozenset(
        {AssetState.ALIVE, AssetState.BLOCKED, AssetState.FILTERED, AssetState.CHALLENGED}
    ),
    AssetState.CHALLENGED: frozenset({AssetState.ALIVE, AssetState.BLOCKED}),
    AssetState.BLOCKED: frozenset({AssetState.ALIVE, AssetState.CHALLENGED}),
    AssetState.FILTERED: frozenset(
        {AssetState.REFUSED, AssetState.ALIVE, AssetState.BLOCKED, AssetState.TLS_ONLY}
    ),
    AssetState.REFUSED: frozenset({AssetState.ALIVE, AssetState.FILTERED, AssetState.BLOCKED}),
    AssetState.NXDOMAIN: frozenset(),
    AssetState.OUT_OF_SCOPE: frozenset(),
}


class Confidence(str, Enum):
    CONFIRMED = "confirmed"  # an independent, checkable observation
    INFERRED = "inferred"    # derived from a naming pattern, a version string, a guess
    UNKNOWN = "unknown"


class IndicatorClass(str, Enum):
    """Independence for the +2 rule: two indicators count only if their class differs."""

    NETWORK = "network"    # port, banner, TLS certificate
    HTTP = "http"          # status, headers, redirects, methods
    CONTENT = "content"    # body text, JS source, HTML structure
    EXTERNAL = "external"  # third-party source: crt.sh, Wayback, CVE feed


class DiscoveryMethod(str, Enum):
    OPENAPI = "openapi"        # official spec fetched from the host
    HTML_LINK = "html_link"    # linked from a crawled page
    JS_LITERAL = "js_literal"  # string in a script
    JS_MODEL = "js_model"      # proposed by the analysis model
    WAYBACK = "wayback"        # historical, not confirmed live
    OBSERVED = "observed"      # a response we actually got from that path
    GUESS = "guess"            # path fuzzing
    KITERUNNER = "kiterunner"  # found by a Kiterunner scan of an API base


class StageStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    AWAITING_REVIEW = "awaiting_review"
    DONE = "done"
    FAILED = "failed"
    SKIPPED = "skipped"
    BUDGET_EXHAUSTED = "budget_exhausted"


class ChallengeProvider(str, Enum):
    CLOUDFLARE = "cloudflare"
    AKAMAI = "akamai"
    IMPERVA = "imperva"
    OTHER = "other"


class ChallengeResolution(str, Enum):
    NONE = "none"                      # detected, nothing tried yet
    HEADLESS = "headless"              # a real browser got through
    COOKIE = "cookie"                  # operator-supplied clearance cookie
    CLIENT_ALLOWLIST = "client_allowlist"  # fixed on the target side


class BlockKind(str, Enum):
    RATE_LIMIT = "rate_limit"
    WAF_CHALLENGE = "waf_challenge"
    AUTH_WALL = "auth_wall"


class SecretKind(str, Enum):
    CLOUD_KEY = "cloud_key"
    API_KEY = "api_key"
    JWT = "jwt"
    PRIVATE_KEY = "private_key"
    PASSWORD = "password"
    TOKEN = "token"
    CONNECTION_STRING = "connection_string"
    OTHER = "other"


class VersionSource(str, Enum):
    """Where a version came from decides how much it is worth.

    A header is the server telling us. A filename is a guess from a build name.
    An AI inference is the weakest of the lot and never becomes a CVE match on
    its own.
    """

    HEADER = "header"
    BANNER = "banner"
    FILENAME = "filename"
    MANIFEST = "manifest"
    JS_LITERAL = "js_literal"
    AI_INFERRED = "ai_inferred"


class CrawlPhase(str, Enum):
    """Two passes, because a host that shows nothing does not need 300 pages."""

    SHALLOW = "shallow"
    DEEP = "deep"


class RiskBand(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ToolPath(str, Enum):
    """Which implementation produced a stage's evidence.

    The external binary is preferred when it is installed; the built-in path is
    the same job done with the standard library, so a box with no ProjectDiscovery
    binaries still produces a real report. The report names the path used, because
    "httpx said 200" and "the built-in probe said 200" are different evidence.
    """

    EXTERNAL = "external"   # the tool from the pipeline (subfinder, httpx, naabu…)
    BUILTIN = "builtin"     # standard library fallback
    NONE = "none"           # not attempted


# --------------------------------------------------------------------------- #
# Records
# --------------------------------------------------------------------------- #


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", use_enum_values=False)


class PortFinding(_Model):
    port: int = Field(ge=1, le=65535)
    protocol: str = "tcp"
    service: str = ""
    product: str = ""
    version: str = ""
    cpe: list[str] = Field(default_factory=list)
    confidence: Confidence = Confidence.CONFIRMED


class HttpFingerprint(_Model):
    url: str
    status_code: int
    title: str = ""
    server: str = ""
    tech: list[str] = Field(default_factory=list)
    content_type: str = ""
    body_sha256: str = ""       # httpx -hash sha256
    favicon_mmh3: str = ""      # httpx -favicon: cluster key for "same app, other host"
    cert_sha256: str = ""
    cdn: str = ""               # httpx -cdn: provider name when the host sits behind one
    redirect_chain: list[str] = Field(default_factory=list)
    #: Challenge-detection signals (phase-2 audit, point 19): header and
    #: Set-Cookie *names* only (never values), body markers matched, and
    #: the redirect Location. Liveness used to pass only the Server
    #: header to challenge detection, so body/cookie evidence was lost.
    header_names: list[str] = Field(default_factory=list)
    cookie_names: list[str] = Field(default_factory=list)
    body_markers: list[str] = Field(default_factory=list)
    location: str = ""
    #: Final destination after followed redirects. Liveness classifies
    #: THIS, never a bare 301: a redirect to a dead/error/external
    #: target is not a working host for crawl.
    final_url: str = ""
    final_status_code: int = 0
    redirect_error: str = ""
    #: Body size of the final answer; -1 = unknown (older rows).
    #: A 2xx with 0 bytes is not a working site for crawl.
    content_length: int = -1
    observed_at: datetime = Field(default_factory=utcnow)


class ChallengeRecord(_Model):
    """A WAF interstitial. Not dead, not banned: the host is up and answering."""

    provider: ChallengeProvider
    marker: str
    page_type: str = ""                # captcha | interstitial | blocked
    #: Multi-signal verdict (point 19): confirmed | probable | possible |
    #: none | unknown. Only confirmed/probable make a host CHALLENGED;
    #: a possible record is evidence attached to a host whose state is
    #: still decided by its status (2xx/3xx distinct = ALIVE).
    classification: str = "unknown"
    evidence: list[str] = Field(default_factory=list)
    resolution: ChallengeResolution = ChallengeResolution.NONE
    attempts: int = 0
    detected_at: datetime = Field(default_factory=utcnow)


class BlockRecord(_Model):
    kind: BlockKind
    status_code: int | None = None
    retry_after_s: int | None = None
    headers_seen: list[str] = Field(default_factory=list)
    tool: str = ""
    detected_at: datetime = Field(default_factory=utcnow)


class Indicator(_Model):
    """One piece of evidence. Its class decides whether it can pair with another."""

    id: str = Field(default_factory=lambda: new_id("ind"))
    klass: IndicatorClass
    name: str
    value: str = ""
    ref: str = ""  # file:line, URL, or tool invocation


class Host(_Model):
    host: str
    state: AssetState = AssetState.DISCOVERED
    state_reason: str = ""
    sources: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    cnames: list[str] = Field(default_factory=list)
    wildcard: bool | None = None
    infra_group: str | None = None  # shared-infra cluster key, not a reason to drop
    http: HttpFingerprint | None = None
    ports: list[PortFinding] = Field(default_factory=list)
    block: BlockRecord | None = None
    challenge: ChallengeRecord | None = None
    kind: str = ""                 # admin_panel | login_page | api_docs | parked | application
    deep_crawl: bool | None = None # None = let the rule decide, True/False = decided
    cdn: str = ""               # naabu -display-cdn / httpx -cdn
    first_seen: datetime = Field(default_factory=utcnow)
    versions: list[ComponentVersion] = Field(default_factory=list)
    cves: list[CveMatch] = Field(default_factory=list)
    advisory_leads: list[AdvisoryLead] = Field(default_factory=list)
    risk: RiskScore | None = None
    probe_path: ToolPath = ToolPath.NONE  # how the liveness answer was produced
    first_seen_run: str = ""    # cross-run diffing without a second tool
    last_seen_run: str = ""
    last_seen: datetime = Field(default_factory=utcnow)

    @model_validator(mode="after")
    def _reason_required_when_not_discovered(self) -> "Host":
        if self.state is not AssetState.DISCOVERED and not self.state_reason:
            raise ValueError(f"host {self.host}: state {self.state} needs a state_reason")
        return self


class Endpoint(_Model):
    key: str                      # normalised identity, e.g. /api/v1/users/{uuid}
    host: str
    method: str = "GET"
    raw_urls: list[str] = Field(default_factory=list)
    discovery: DiscoveryMethod
    confidence: Confidence = Confidence.UNKNOWN
    indicators: list[Indicator] = Field(default_factory=list)
    source_refs: list[str] = Field(default_factory=list)
    # API documentation: what the endpoint accepts and returns, not just where it is.
    params: list[str] = Field(default_factory=list)
    auth: str = ""                              # required | none | unknown (requirement summary;
                                                # "none" only from unauthenticated success or a
                                                # spec declaring no security - never from a 2xx
                                                # that carried config auth)
    #: Point 8: three separate facts, never conflated.
    #: auth_context - was auth sent on the probe? authenticated |
    #:   unauthenticated | unknown ("" = no probe context recorded)
    #: auth_evidence - what the response proved: authenticated_success |
    #:   unauthenticated_success | authentication_required | unknown
    #: probe_status - probed | failed | not_probed | not_probed_external |
    #:   not_probed_no_concrete_url | not_probed_budget | not_probed_disabled
    auth_context: str = ""
    auth_evidence: str = ""
    probe_status: str = "not_probed"
    #: Point 14: how JS discovery found it - static_string | fetch | xhr |
    #: library | dynamic_candidate ("" for non-JS sources). A dynamic
    #: candidate is a skeleton needing manual recheck, never probed and
    #: never counted as a confirmed API endpoint.
    source_class: str = ""
    dynamic_candidate: bool = False
    response_shape: dict[str, str] = Field(default_factory=dict)
    origin: str = "in_scope"                    # in_scope | external | unknown (API scope class)
    notes: list[str] = Field(default_factory=list)
    #: v1.12 API-surface review: deterministic path labels, plus the
    #: model's proposal labels that survived deterministic
    #: confirm/demote. Proposals are VERIFY observations, never
    #: findings and never a reason to probe.
    surface_labels: list[str] = Field(default_factory=list)
    ai_surface_labels: list[str] = Field(default_factory=list)
    ai_auth_expectation: str = ""   # required | none | unknown (proposal only)
    ai_review_status: str = ""      # supported | verify | demoted | no_observation

    @model_validator(mode="after")
    def _confirmed_needs_two_classes(self) -> "Endpoint":
        if self.confidence is Confidence.CONFIRMED and len(self.independent_classes()) < 2:
            raise ValueError(
                f"endpoint {self.key}: confirmed needs two independent indicator classes, "
                f"has {sorted(c.value for c in self.independent_classes())}"
            )
        return self

    def independent_classes(self) -> set[IndicatorClass]:
        return {i.klass for i in self.indicators}


class Finding(_Model):
    id: str = Field(default_factory=lambda: new_id("fnd"))
    host: str
    endpoint_key: str | None = None
    category: str
    confidence: Confidence = Confidence.INFERRED
    indicator_ids: list[str] = Field(default_factory=list)
    indicator_classes: list[IndicatorClass] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    note: str = ""
    #: Deterministic presentation (checks phase): severity is a triage
    #: label, status separates confirmed evidence from VERIFY items that
    #: need authorised server-side confirmation. Impact/recommendation
    #: are fixed text per category (zer0x/checks.py), never model prose.
    severity: str = "info"           # info | low | medium | high | critical
    status: str = ""                 # confirmed | verify | "" (derive)
    impact: str = ""
    recommendation: str = ""
    explanation: str = ""            # plain-language prose, AI-authored, never evidence
    explanation_source: str = ""     # "" or "ai"

    @model_validator(mode="after")
    def _confirmed_needs_two_classes(self) -> "Finding":
        if self.confidence is Confidence.CONFIRMED and len(set(self.indicator_classes)) < 2:
            raise ValueError(
                f"finding {self.id}: confirmed needs two independent indicator classes"
            )
        return self

    @property
    def promotable(self) -> bool:
        """The +2 rule, applied per finding rather than per run."""
        return len(set(self.indicator_classes)) >= 2


class Secret(_Model):
    id: str = Field(default_factory=lambda: new_id("sec"))
    host: str
    file: str
    line: int | None = None
    kind: SecretKind = SecretKind.OTHER
    pattern: str = ""
    value: str = Field(repr=False)  # never printed by repr/logs
    entropy: float | None = None
    confidence: Confidence = Confidence.INFERRED
    validated_by: list[str] = Field(default_factory=list)


class LeadStatus(str, Enum):
    UNVERIFIED = "unverified"   # the table does not hold this advisory at all
    REJECTED = "rejected"       # the table holds it and says it does not apply
    VERIFIED = "verified"       # the table holds it and it does apply


class AdvisoryLead(_Model):
    """An advisory a model proposed that the held data could not confirm.

    It is kept, because a wrong CVE number deleted is a lead lost, and it is
    marked, because a CVE number from a model's memory can be stale or invented.
    It never appears in the matching table and it is never a finding.
    """

    id: str = Field(default_factory=lambda: new_id("lead"))
    host: str
    component: str
    version: str
    proposed_id: str
    proposed_component: str = ""
    status: LeadStatus = LeadStatus.UNVERIFIED
    reason: str = ""
    model: str = ""
    evidence_ref: str = ""


class CveMatch(_Model):
    """A version matched against a published advisory. A candidate, never a finding.

    The difference matters: a match says "this version is inside an affected
    range in the advisory database". It says nothing about whether the vulnerable
    code path is reachable on this host, and nothing here was tested. The
    `confidence` records how strong the version evidence was, not how likely the
    bug is.
    """

    id: str = Field(default_factory=lambda: new_id("cve"))
    cve_id: str
    component: str
    version: str
    version_source: VersionSource
    severity: str = "unknown"
    summary: str = ""
    advisory_url: str = ""
    matched_range: str = ""
    #: Point 15: the match decomposed. A name-only hit is not "affected":
    #: package_match (name), ecosystem_match (matched|mismatched|unknown),
    #: version_in_range (True|False|None=unknown) and confidence are
    #: separate facts in the evidence.
    package_match: bool = False
    ecosystem: str = ""
    ecosystem_match: str = "unknown"
    version_in_range: bool | None = None
    confidence: Confidence = Confidence.INFERRED
    #: "table" = matched by the held data; "model_verified" = a model proposed
    #: this advisory and the held data then confirmed it applies.
    origin: str = "table"
    note: str = "advisory match only; nothing was tested"

    @model_validator(mode="after")
    def _ai_version_is_weakest(self) -> "CveMatch":
        if self.version_source is VersionSource.AI_INFERRED and self.confidence is Confidence.CONFIRMED:
            raise ValueError("a version the AI inferred cannot produce a confirmed CVE match")
        return self


class RiskFactor(_Model):
    """One reason behind a score, with the points it added."""

    name: str
    points: int
    reason: str


class RiskScore(_Model):
    """A number plus the arithmetic that produced it.

    The broken scorer in the original code did `set + list`. This one is a sum of
    named factors so any total can be read back to the evidence, and the same
    state always scores the same.
    """

    total: int = 0
    band: RiskBand = RiskBand.INFO
    factors: list[RiskFactor] = Field(default_factory=list)


class ComponentVersion(_Model):
    """A component and the version we think it is, with the source that said so."""

    name: str
    version: str = ""
    source: VersionSource
    evidence_ref: str = ""
    #: Package ecosystem when known ("npm" from a JS bundle/manifest);
    #: "" = unknown, which CVE matching records as ecosystem unknown
    #: rather than assuming a match (point 15).
    ecosystem: str = ""
    confidence: Confidence = Confidence.INFERRED

    @model_validator(mode="after")
    def _ai_is_never_confirmed(self) -> "ComponentVersion":
        if self.source is VersionSource.AI_INFERRED and self.confidence is Confidence.CONFIRMED:
            raise ValueError("a version inferred by the AI cannot be confirmed")
        if self.source is VersionSource.HEADER and not self.version:
            raise ValueError("a header version needs a version string")
        return self


class JsCandidate(_Model):
    """A string inside a bundle that might be sensitive, with the window the AI may see.

    The window is built once, at scan time, and it is already redacted: a value
    that a provider rule already confirmed is replaced by its shape, never sent.
    """

    id: str = Field(default_factory=lambda: new_id("cand"))
    host: str
    file: str
    line: int = 0
    kind_hint: str = ""          # password | token | connection_string | key | unknown
    value: str = Field(repr=False)
    entropy: float = 0.0
    confirmed_pattern: str = ""  # set when a provider rule already matched this value
    window: str = ""


class VersionCandidate(_Model):
    """A component whose name is visible in JS but whose version is not."""

    id: str = Field(default_factory=lambda: new_id("ver"))
    host: str
    file: str
    component: str
    window: str = ""


class CrawlPage(_Model):
    """One URL the crawl actually produced. Kept so the report can say why a host
    looks thin: 4 pages found is a different fact from 4 pages crawled."""

    url: str
    host: str
    status_code: int = 0
    content_type: str = ""
    depth: int = 0
    phase: CrawlPhase = CrawlPhase.SHALLOW
    source: str = "katana"          # katana | wayback | sitemap | robots
    is_js: bool = False
    discovered_from: str = ""


class JsAsset(_Model):
    url: str
    host: str
    bytes: int = 0
    sha256: str = ""
    fetched: bool = False
    error: str = ""
    #: Response-size record: the read limit applied and whether the bundle
    #: was cut at it (partial analysis, recorded - never silent).
    max_bytes: int = 0
    truncated: bool = False
    #: Backend surface read out of this bundle (see jsintel.extract_backend_info):
    #: API bases it calls, backend hostnames, websocket URLs. Evidence, not a
    #: finding on its own — the API stage crawls the bases, the correlate stage
    #: turns the weaknesses into findings.
    api_bases: list[str] = Field(default_factory=list)
    backend_hosts: list[str] = Field(default_factory=list)
    websocket_urls: list[str] = Field(default_factory=list)


class CrawlFile(_Model):
    """One non-page, non-script file the crawl produced.

    Files are their own bucket (`crawl.split_urls` `files`): a `.json`, `.xml`,
    `.txt`, `.pdf` or archive under the crawl is not a page and not an API
    endpoint, and lumping it into `pages` is how a leaked config or a data
    dump stops being countable. `kind` is the extension family, `url` the
    identity; nothing here fetches the file a second time.
    """

    url: str
    host: str
    kind: str = ""          # js | css | json | xml | txt | pdf | image | archive | data | other
    content_type: str = ""
    status_code: int = 0
    source: str = "katana"  # katana | builtin | js | api


class Parameter(_Model):
    """One named parameter, with where it was seen and which side it belongs to.

    `origin` is the site/API split the workflow needs: a parameter on a page
    form or a page query string is `site`; a parameter on an API endpoint, in
    an OpenAPI spec, or found by Kiterunner is `api`. `source` says how it was
    extracted (query | form_input | form_action | spec | js_template | kiterunner).
    A parameter is inventory, never a test: no value is ever sent.
    """

    name: str
    host: str
    origin: str = "site"    # site | api
    source: str = ""        # query | form_input | spec | js_template | kiterunner | form_action
    endpoint_key: str = ""
    url: str = ""
    method: str = ""
    #: v1.12 parameter risk analysis. Deterministic name/context rules
    #: classify first; the model only sees ambiguous names on
    #: sensitive surfaces. Classification only - no value is ever
    #: sent, fuzzed, or tested.
    risk_labels: list[str] = Field(default_factory=list)
    risk_level: str = ""        # high | medium | low | info | "" (unclassified legacy)
    risk_source: str = ""       # deterministic | ai | deterministic+ai
    risk_reason: str = ""
    ai_reviewed: bool = False


class SecurityHeaderCheck(_Model):
    """One deterministic security-header check on one host's root response.

    Recorded by the crawl stage (before the crawl), turned into findings
    by the correlate stage. The header *names* are the evidence; no
    header value is stored here, and a cookie value never is.
    """

    host: str
    url: str
    missing_headers: list[str] = Field(default_factory=list)
    insecure_cookies: list[str] = Field(default_factory=list)  # "name: missing secure,httponly"
    #: Present headers and weak values, with the directive/flag evidence
    #: (never a cookie value). A present-but-weak CSP is a finding; a
    #: present strong header is a positive control. Both are recorded.
    present_headers: list[str] = Field(default_factory=list)
    weak_headers: list[str] = Field(default_factory=list)
    cookie_checks: list[str] = Field(default_factory=list)
    csp_directives: dict[str, str] = Field(default_factory=dict)
    checked_at: datetime = Field(default_factory=utcnow)

    @property
    def clean(self) -> bool:
        return (not self.missing_headers and not self.insecure_cookies
                and not self.weak_headers)


class SecurityCheck(_Model):
    """One deterministic, evidence-based security check result.

    `status` is the honesty contract: `confirmed` = the evidence itself
    was observed (a header value, a 200 with a content signature, a
    dictionary in a public payload); `verify` = a surface/signal that
    needs authorised server-side confirmation and is never claimed as a
    vulnerability; `positive_control` = a protection actually observed;
    `not_checked` = the surface was not reached, stated as such.
    Evidence strings carry signatures/statuses/samples only - never a
    downloaded secret body or a cookie value.
    """

    id: str = Field(default_factory=lambda: new_id("chk"))
    host: str
    kind: str = ""        # admin_login | admin_dictionary | auth_surface |
                          # otp_policy | rate_limit | security_headers |
                          # source_map | exposed_file | ...
    target: str = ""      # URL / endpoint key / bundle the check is about
    status: str = "verify"  # confirmed | verify | positive_control | not_checked | info
    severity: str = "info"  # info | low | medium | high | critical
    title: str = ""
    evidence: list[str] = Field(default_factory=list)
    impact: str = ""
    recommendation: str = ""
    checked: bool = True
    details: dict[str, str] = Field(default_factory=dict)
    checked_at: datetime = Field(default_factory=utcnow)


class JsWeakness(_Model):
    """A replayable / sensitive pattern found in a JS bundle, kept with evidence.

    Deterministic patterns only (see jsintel.find_weaknesses): a client-side
    auth check, a hardcoded crypto key, a dangerous sink, a token kept in
    browser storage, a debug endpoint, a websocket URL carrying a token.
    `severity` is a triage hint (info/low/medium/high), never a confirmed
    vulnerability — the code is client-side, so the pattern is real, but
    whether it is reachable/exploitable was not tested.
    """

    id: str = Field(default_factory=lambda: new_id("jsw"))
    host: str
    file: str
    line: int = 0
    kind: str = ""          # client_side_auth | hardcoded_crypto_key | dangerous_sink |
                            # token_in_storage | debug_endpoint | websocket_with_token
    severity: str = "low"
    evidence: str = ""      # the matched line, redacted to 200 chars, never a secret value
    detail: str = ""


class JsReviewCandidate(_Model):
    """One bounded JS snippet worth a model look (v1.12).

    Selected deterministically around auth logic, dynamic request
    construction, or client-side validation. The snippet is stored
    already redacted (secret-shaped values replaced by shape/length),
    capped, and is the only bundle text the model may see for this
    candidate. It is kept in state so `zer0x reask` can rebuild the
    exact packet without re-fetching the bundle.
    """

    id: str = Field(default_factory=lambda: new_id("jsr"))
    host: str
    file: str
    line: int = 0
    signal: str = ""       # auth_logic | dynamic_request | client_validation | token_handling
    snippet: str = ""      # redacted, <= 600 chars
    related_endpoints: list[str] = Field(default_factory=list)
    reviewed: bool = False


class AiObservation(_Model):
    """A model observation that deterministic evidence judged (v1.12).

    `status` is the honesty contract: `supported` = deterministic
    evidence agrees with the proposal; `verify` = plausible surface
    needing authorised confirmation; `demoted` = deterministic
    evidence contradicts it. An observation is never a finding and
    never raises confidence, whatever the model claimed.
    """

    id: str = Field(default_factory=lambda: new_id("obs"))
    kind: str = ""         # js_logic | api_surface
    host: str
    target: str = ""       # candidate id / endpoint key
    labels: list[str] = Field(default_factory=list)
    note: str = ""
    status: str = "verify"  # supported | verify | demoted
    support: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    source: str = "ai"


class AttackScenario(_Model):
    """One prioritised attack-surface hypothesis (v1.12).

    Built by the model only from items already in state (findings,
    checks, observations, endpoints); every step must cite a state
    item id/key the validator sent. A hypothesis for authorised
    manual testing - never a confirmed vulnerability, never tested
    by this tool.
    """

    id: str = Field(default_factory=lambda: new_id("scn"))
    host: str
    title: str = ""
    priority: str = "medium"  # high | medium | low
    steps: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    hypothesis: bool = True
    source: str = "ai"


class TakeoverSuspect(_Model):
    """A subdomain that looks claimable by someone else, with the evidence.

    `method` says how it was judged: `subzy` (the tool matched a known
    fingerprint in the subdomain's own HTTP response) or `dns_dangling`
    (the CNAME points at a known-takeoverable service whose name does not
    resolve — the resource is gone, the DNS still points at it). A bare
    NXDOMAIN with no CNAME is never a suspect: nothing points anywhere.
    `confidence` is INFERRED in both cases — a takeover was not attempted,
    and the finding says "check this by hand", never "this is taken over".
    """

    id: str = Field(default_factory=lambda: new_id("tko"))
    host: str
    cname_target: str = ""
    service: str = ""       # GitHub Pages | Heroku | AWS S3 | Azure | Shopify | ...
    method: str = ""        # subzy | dns_dangling
    fingerprint: str = ""   # the matched response string, or "" for a DNS-only verdict
    evidence: str = ""
    confidence: Confidence = Confidence.INFERRED


class ApiSurface(_Model):
    """The API documentation for one host: endpoints, methods, params, auth, shapes."""

    host: str
    base_url: str = ""
    origin: str = "in_scope"        # in_scope | external | unknown
    spec_url: str = ""              # openapi/swagger document, when one was found
    auth_schemes: list[str] = Field(default_factory=list)
    endpoint_keys: list[str] = Field(default_factory=list)
    #: Point 8: derived from execution, never from config. True only
    #: when at least one endpoint on this host was actually probed and
    #: answered; the counts say how many of how many.
    active_tested: bool = False
    probed_endpoints: int = 0
    total_endpoints: int = 0
    evidence: Confidence = Confidence.INFERRED
    notes: list[str] = Field(default_factory=list)


class StageRun(_Model):
    stage: PipelineStage
    status: StageStatus = StageStatus.PENDING
    started_at: datetime | None = None
    finished_at: datetime | None = None
    artifact_digest: str = ""
    count: int = 0
    error: str = ""
    notes: list[str] = Field(default_factory=list)
    #: Per-stage manifest (zer0x/manifest.py, adopted from reconFTW /
    #: Osmedeus run records): counts in/out, a completeness verdict
    #: (complete|partial|truncated|skipped|failed) with its reason, the
    #: "X of Y checked" headline where the stage has a denominator, and
    #: every tool invocation (name, version, redacted command, exit
    #: code). Defaults keep runs saved before the manifest loadable.
    input_count: int = 0
    output_count: int = 0
    counts_in: dict[str, int] = Field(default_factory=dict)
    counts_out: dict[str, int] = Field(default_factory=dict)
    completeness: str = ""
    completeness_reason: str = ""
    checked_summary: str = ""
    tools: list[dict] = Field(default_factory=list)


class Authorization(_Model):
    """The written permission this run depends on.

    The CLI no longer asks for paperwork flags: a run is started with
    `-d` / `-s` only, and the operator confirms the target is authorised
    (the run prints that line once). The model stays, with defaults, so
    saved runs still load and the report still records what the run
    was authorised for: `program` is empty unless the caller supplies
    one, and `issued_on` defaults to today.
    """

    program: str = ""
    source_url: str = ""
    authorized_by: str = ""
    scope_text: str
    issued_on: date = Field(default_factory=date.today)
    expires_on: date | None = None

    @model_validator(mode="after")
    def _scope_not_empty(self) -> "Authorization":
        if not self.scope_text.strip():
            raise ValueError("authorization needs the scope text, not just a program name")
        if self.expires_on and self.expires_on < self.issued_on:
            raise ValueError("authorization expires before it was issued")
        return self

    def covers(self, today: date) -> bool:
        return self.expires_on is None or self.expires_on >= today


class TargetScope(_Model):
    apex: str
    allowed_domains: list[str] = Field(default_factory=list)  # suffixes, apex included
    deny_suffixes: list[str] = Field(default_factory=list)
    allowed_ips: list[str] = Field(default_factory=list)
    allow_raw_ips: bool = False
    max_hosts: int = 200
    #: Scan only this one domain: no subdomains, no enumeration, katana
    #: `-fs fqdn`, no external API hosts/probes. Set by `-d/--domain-only`.
    scope_only: bool = False
    #: Self-test only. Lets the local fixture server (loopback) be scanned so the
    #: whole pipeline can be proven end to end without touching a third party.
    #: The validator below refuses it for any non-loopback apex, so this flag can
    #: never widen a real run's reach.
    fixture_mode: bool = False

    @model_validator(mode="after")
    def _fixture_is_loopback_only(self) -> "TargetScope":
        if not self.fixture_mode:
            return self
        import ipaddress

        try:
            ip = ipaddress.ip_address(self.apex.split(":")[0])
        except ValueError as exc:
            raise ValueError("fixture_mode is only for a loopback literal apex") from exc
        if not ip.is_loopback:
            raise ValueError(f"fixture_mode refuses a non-loopback apex: {self.apex}")
        # The apex being loopback is not enough: an extra allowed
        # domain/IP must not widen fixture mode off loopback.
        for entry in [*self.allowed_domains, *self.allowed_ips]:
            host = entry.strip().lower().rstrip(".").split(":")[0].strip("[]")
            if not host:
                continue
            if host == "localhost" or host.endswith(".localhost"):
                continue
            try:
                entry_ip = ipaddress.ip_address(host)
            except ValueError as exc:
                raise ValueError(
                    f"fixture_mode refuses a non-loopback allowed domain: {entry}") from exc
            if not entry_ip.is_loopback:
                raise ValueError(
                    f"fixture_mode refuses a non-loopback allowed entry: {entry}")
        return self

    @model_validator(mode="after")
    def _normalise(self) -> "TargetScope":
        self.apex = self.apex.strip().lower().rstrip(".")
        allowed = {d.strip().lower().rstrip(".") for d in self.allowed_domains if d.strip()}
        allowed.add(self.apex)
        if self.scope_only:
            # Only the apex itself is allowed; subdomains are out of scope.
            allowed = {self.apex}
        self.allowed_domains = sorted(allowed)
        self.deny_suffixes = sorted({d.strip().lower().rstrip(".") for d in self.deny_suffixes if d.strip()})
        return self

    @property
    def apex_host(self) -> str:
        """The apex without a port: `127.0.0.1:8080` -> `127.0.0.1`."""
        return self.apex.split(":")[0]


class Budgets(_Model):
    """Defaults measured, not guessed: see bench/ and MODEL.md.

    The dial that sets wall clock is `global_rps` (total requests / global_rps),
    not the per-host rate. `global_concurrency` only decides whether the run is
    waiting on the network or on its own rate cap.
    """

    max_hosts_crawl: int = 200
    shallow_pages_per_host: int = 0      # 0 = no page cap (chunked ingest keeps all)
    deep_pages_per_host: int = 0         # 0 = no page cap
    rps_per_host: float = 10.0           # governed fetches per host: 2 rps made
    # JS harvest/form re-reads of a few hundred crawled pages take minutes
    # (live run: js 97s, api 36s) while katana already crawled the same
    # host at 20 rps. Adaptive backoff still halves on 429/503.
    crawl_rps_per_host: float = 20.0     # katana crawl rate: 2 rps made a
    # 16k-URL site take hours. 20 rps with -c 10 and -mrs 4MiB bounds
    # in-flight response RAM at ~40MiB, no -jsl, output streamed to
    # disk - memory stays bounded without the OOM. Adaptive backoff
    # still applies to governed fetches; operator can lower it with
    # --crawl-rate for a fragile target.
    crawl_concurrency: int = 10          # katana -c (parallel requests)
    #: Aggregate katana rate across ALL parallel crawl workers (v1.17).
    #: `crawl_rps_per_host` stays the per-host ceiling (single-host
    #: default -rl 20 unchanged); with N active workers each katana
    #: gets floor(total / N), bounded by that ceiling, minimum 1.
    #: 4 workers x -rl 12 = 48 aggregate, not 4 x 20 = 80. Governed
    #: HTTP fetches keep their own global_rps limiter; nmap and other
    #: external tools have their own limits and are not in this cap.
    crawl_total_rps: float = 50.0
    global_rps: float = 50.0             # aggregate cap for governed HTTP fetches
    global_concurrency: int = 50         # hosts in flight; matches httpx -threads 50
    max_wayback_urls_per_host: int = 100
    #: Advisory threshold only (v1.17, operator boundary): crossing it
    #: warns in the console/stage notes/report and the run CONTINUES -
    #: it never truncates nmap/crawl, never shortens a host timeout,
    #: and never silently skips remaining targets. Coverage over clock.
    max_wall_clock_s: int = 3600
    max_ai_calls: int = 60
    max_ai_tokens: int = 400_000
    max_api_hosts: int = 50
    max_api_endpoints_per_host: int = 200
    max_api_probes: int = 500            # endpoint probes ONLY (v1.17): one
    # read-only request per discovered endpoint, capped per run. Spec
    # discovery has its own budget below and can never eat this one.
    max_spec_probes: int = 200           # OpenAPI spec attempts ONLY, capped
    # per run separately from endpoint probes: 3 common paths per host
    # first (50 hosts = 150), remaining paths only on an HTML/JS signal,
    # all inside this total. Exhausting it defers spec attempts by name;
    # discovered endpoints keep their full max_api_probes budget.
    max_kiterunner_requests: int = 0     # bruteforce: zero unless the stage was asked for


class ScanProfile(_Model):
    @model_validator(mode="before")
    @classmethod
    def _warn_deprecated(cls, data):
        # Load-time deprecation warning (v1.17): old state/config that
        # still carries the dead fields loads unchanged in behaviour,
        # but the operator is told they no longer do anything. New
        # dumps exclude them (Field(exclude=True) below), so a fresh
        # run never writes them back.
        if isinstance(data, dict):
            dead = [name for name in ("max_js_per_host", "js_crawl")
                    if name in data]
            if dead:
                warnings.warn(
                    "deprecated ScanProfile setting(s) "
                    + ", ".join(dead)
                    + " ignored: every JS bundle is read and katana "
                      "-jc is always on; remove them from config/state",
                    DeprecationWarning, stacklevel=2)
        return data

    nmap_profile: str = "safe"          # safe | service | vuln_opt_in
    nmap_extra_args: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _valid_nmap(self) -> "ScanProfile":
        # Point 16: config/state nmap settings are validated where
        # they enter, with the same allowlist the resolver enforces,
        # so a dangerous extra arg fails clearly at load/startup.
        from .toolargs import validate_nmap_extra_args, validate_nmap_profile

        self.nmap_profile = validate_nmap_profile(self.nmap_profile)
        self.nmap_extra_args = validate_nmap_extra_args(self.nmap_extra_args)
        return self
    user_agents: list[str] = Field(default_factory=list)
    respect_retry_after: bool = True
    retry_after_cap_s: int = 300
    max_retries_per_tool: int = 2
    block_after_consecutive: int = 3
    http_timeout_s: float = 15.0
    #: Liveness probes get their own, short timeout: a filtered host must
    #: fail in seconds, not sit out a page-fetch timeout twice (https
    #: then http) per host. 9 dead hosts at 15s x 2 sequential was the
    #: ~3-minute liveness the operator reported on Kali.
    probe_timeout_s: float = 5.0
    #: A probe that TIMED OUT at probe_timeout_s (not refused) is retried
    #: once at this longer timeout, so a slow-but-alive host that answers
    #: in 6-15s is not lost to the speed cut. Refused hosts are not
    #: retried: refusal is an answer, not slowness.
    probe_retry_timeout_s: float = 15.0
    tcp_timeout_s: float = 2.0
    #: Same rule for ports: a connect that timed out at tcp_timeout_s is
    #: rechecked once at this timeout (the pre-v1.6 value), so a port
    #: answering in 3s is not a silent false negative. Refused ports
    #: (RST) are definitive and are not rechecked.
    tcp_recheck_timeout_s: float = 5.0
    crawl_field_scope: str = "fqdn"  # katana -fs: exact host only, per-host plans
    known_files: bool = False        # katana -kf all: off (pre-crawl ingests robots/sitemap; -kf fed OOM)
    #: DEPRECATED (v1.17): katana -jc is always on and cannot be
    #: disabled. Accepted only so old saved state loads (with a
    #: DeprecationWarning); excluded from new state/config dumps.
    js_crawl: bool = Field(default=True, exclude=True)
    wildcard_threshold: int = 5      # dnsx -wt
    exclude_cdn_ports: bool = True   # CDN targets scanned on 80,443 only
    #: nmap is the PRIMARY port scanner (operator's original spec):
    #: discovery + service versions in one bounded sequential pass.
    #: naabu is opt-in only (config portscan.scanner="naabu"); the
    #: builtin connect scan runs only when nmap is missing.
    port_scanner: str = "nmap"       # nmap | naabu
    nmap_top_ports: int = 1000       # nmap --top-ports for discovery (plain `nmap <ip>` set)
    headless_attempts_per_host: int = 1   # one browser try per challenged host
    max_headless_attempts: int = 5        # and never more than this in a whole run
    headless_timeout_s: int = 60
    headless_page_cap: int = 0  # 0 = no page cap
    #: DEPRECATED (v1.17): the JS stage reads EVERY bundle; there is
    #: no per-host bundle cap. Accepted only so old saved state loads
    #: (with a DeprecationWarning); excluded from new dumps.
    max_js_per_host: int = Field(default=40, exclude=True)
    max_js_candidates_per_host: int = 60 # strings per host that the AI may adjudicate
    js_max_bytes: int = 8_000_000        # per file, one bundle in RAM; 2MB lost the tail
    # (endpoints/secrets) of large Next.js chunks - truncation is noted, never silent
    max_spec_probes_per_host: int = 9    # /openapi.json, /swagger.json, /api-docs
    max_form_pages_per_host: int = 0     # 0 = all collected pages (forms/API links)
    frugal: bool = False                 # bigger batches, no prose pass: fewer model calls per run
    ai_single_shot: bool = False         # defer every model decision to one end-of-run conversation
    api_active: bool = True              # one read-only probe per endpoint; the operator asked for it
    api_probe_methods: list[str] = Field(default_factory=lambda: ["GET", "HEAD"])
    explain_enabled: bool = False        # --explain: the prose pass is opt-in only.
    # Default runs spend zero model calls on explanations: prose changes
    # nothing the report's evidence depends on, so it is off unless the
    # operator asks for it. When on, EXPLAIN is planned and the report
    # stage asks it; when off, `ai.plan` never produces an EXPLAIN item.


class SkippedDecision(BaseModel):
    """A decision the run made by rule because the model was not available.

    `item` is the same identifier the planner uses, so the packet can be rebuilt
    from the state exactly as it was the first time.
    """

    kind: str
    item: str
    reason: str = ""


class RunState(_Model):
    schema_version: int = SCHEMA_VERSION
    run_id: str = Field(default_factory=lambda: new_id("run"))
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)
    authorization: Authorization
    scope: TargetScope
    profile: ScanProfile = Field(default_factory=ScanProfile)
    budgets: Budgets = Field(default_factory=Budgets)
    stage: PipelineStage = PipelineStage.SCOPE
    hosts: dict[str, Host] = Field(default_factory=dict)
    endpoints: dict[str, Endpoint] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    secrets: list[Secret] = Field(default_factory=list)
    pages: dict[str, CrawlPage] = Field(default_factory=dict)
    js_candidates: list[JsCandidate] = Field(default_factory=list)
    version_candidates: list[VersionCandidate] = Field(default_factory=list)
    js_assets: dict[str, JsAsset] = Field(default_factory=dict)
    #: Workflow inventory (zer0x/inventory.py): files, parameters and JS
    #: weaknesses are kept as first-class state, not derived at report time,
    #: so `zer0x inventory` and the export/report read the same rows the
    #: stages wrote — and so a later stage can never silently drop one.
    files: dict[str, CrawlFile] = Field(default_factory=dict)
    parameters: list[Parameter] = Field(default_factory=list)
    js_weaknesses: list[JsWeakness] = Field(default_factory=list)
    #: v1.12 deeper AI analysis state: bounded JS snippets awaiting /
    #: having had review, the observations deterministic evidence
    #: judged, and scenario hypotheses. All three are state, so the
    #: report/export/inventory read the same rows the stages wrote
    #: and `zer0x reask` can rebuild packets without re-scanning.
    js_review_candidates: list[JsReviewCandidate] = Field(default_factory=list)
    ai_observations: list[AiObservation] = Field(default_factory=list)
    attack_scenarios: list[AttackScenario] = Field(default_factory=list)
    #: Subdomain-takeover suspects (zer0x/takeover.py): kept as state so
    #: the correlate stage can turn them into findings and the report can
    #: list them — a suspect is never dropped because the next stage did
    #: not look at it.
    takeover_suspects: list[TakeoverSuspect] = Field(default_factory=list)
    api_surfaces: dict[str, ApiSurface] = Field(default_factory=dict)
    stage_runs: list[StageRun] = Field(default_factory=list)
    #: stage value -> ToolPath value, so the report can say what produced the evidence.
    tool_paths: dict[str, str] = Field(default_factory=dict)
    #: Where the advisory data came from (bundled file, imported feed) and its date.
    advisory_source: str = ""
    #: `--feed` path for a fuller advisory export (OSV JSON). Empty means the
    #: bundled snapshot. Never a URL: the operator exports the feed himself.
    advisory_feed: str = ""
    #: Deterministic security-header checks, one per host (crawl stage).
    #: The correlate stage turns them into findings; the report lists them.
    header_checks: list[SecurityHeaderCheck] = Field(default_factory=list)
    #: Deterministic security checks (admin/auth/OTP/rate-limit/CSP/
    #: source-map/exposed-file surfaces), recorded by the crawl/JS/API
    #: stages on surfaces those stages already discovered. Correlate
    #: turns confirmed/VERIFY rows into findings; positive controls and
    #: not-checked rows stay checks, never inflated into findings.
    security_checks: list[SecurityCheck] = Field(default_factory=list)
    ai_model: str = ""
    ai_used: bool = False
    #: Measured, not estimated: one row per call actually sent, with the
    #: counted prompt tokens and the name of the counter that counted them.
    ai_calls: int = 0
    ai_tokens: int = 0
    ai_token_counter: str = ""
    ai_usage: list[dict] = Field(default_factory=list)
    #: Unified usage accounting (phase-3 point 18): provider-reported
    #: totals kept apart from local estimates, per purpose/model/kind/
    #: stage, preflight and probe calls included. Built by
    #: `runner._record_ai_usage` from the per-call rows; `ai_tokens`
    #: stays the budget-charged total (input estimate + output reserve)
    #: so a resume seeds the cap with what was actually charged.
    ai_usage_summary: dict = Field(default_factory=dict)
    #: Every applied AI decision, linked to the evidence ids it relied
    #: on (phase-3 point 13): {item_id, kind, item, action,
    #: evidence_ids, source}. Bounded by the decision quotas.
    ai_decisions: list[dict] = Field(default_factory=list)
    #: Decisions the model was asked for and did not deliver (a 429, a 404, a
    #: budget stop). A run that fell back to the rules must say so at the top of
    #: the report, not leave the operator to notice a thin result.
    ai_errors: int = 0
    ai_error_reasons: list[str] = Field(default_factory=list)
    #: One row per item the model did not answer, so `zer0x reask` can ask only
    #: those later instead of re-running the scan.
    skipped_decisions: list[SkippedDecision] = Field(default_factory=list)
    #: How many of those were asked again later by `zer0x reask` and answered.
    ai_recovered: int = 0
    #: Single-shot mode (`--ai-single-shot`): every model decision was
    #: deferred to one end-of-run conversation instead of being asked by
    #: the stages. `ai_single_shot_split` is True when the merged prompt
    #: did not fit in one call and was chunked — never silently truncated.
    ai_single_shot: bool = False
    ai_single_shot_calls: int = 0
    ai_single_shot_chunks: int = 0
    ai_single_shot_split: bool = False
    ai_single_shot_items: int = 0
    #: Items the deterministic rules settled before the model was asked,
    #: per decision kind (`ai.plan` counts them). A run that asks nothing
    #: because the rules answered everything must be able to say so.
    ai_deterministic_skipped: dict[str, int] = Field(default_factory=dict)
    #: The synthesis model, when a run routed the prose pass to a
    #: different model than the classification one (`ai.MODEL_SYNTHESIS`).
    ai_synthesis_model: str = ""
    #: Cache hits/misses for the run, copied from the `AiCache` at the
    #: end (`runner._record_ai_usage`). A hit is a call never made.
    ai_cache_hits: int = 0
    ai_cache_misses: int = 0
    #: Delta loop (zer0x/delta.py, adopted from BBOT/reconFTW): names
    #: discovered mid-run (crawl other-host URLs, JS backend hosts, API
    #: bases) that were not in the enumeration. They are recorded here
    #: as candidates - never trusted, never silently dropped - and one
    #: bounded pass re-enters them at resolution + liveness.
    discovered_names: list[str] = Field(default_factory=list)
    #: Delta pass outcome: candidates, checked, alive, skipped + reason.
    delta: dict = Field(default_factory=dict)
    #: Per-host crawl checkpoint: hosts whose crawl finished and was
    #: ingested + saved. A crash mid-crawl resumes after these instead
    #: of re-crawling completed hosts (reconFTW marker-file idea).
    crawl_completed_hosts: list[str] = Field(default_factory=list)
    #: Duplicate-content hosts: {duplicate: canonical} - www vs apex
    #: serving identical content. Crawled/analysed once under the
    #: canonical host; both names recorded, distinct results kept.
    duplicate_hosts: dict[str, str] = Field(default_factory=dict)
    #: Adaptive-rate events (429/503 backoff, gradual recovery), copied
    #: from the limiter at the end of the run for the report.
    adaptive_rate_events: list[dict] = Field(default_factory=list)

    def host_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for host in self.hosts.values():
            counts[host.state.value] = counts.get(host.state.value, 0) + 1
        return dict(sorted(counts.items()))

    def answering_hosts(self) -> list[Host]:
        """Hosts that produced an HTTP answer. What the report body talks about."""
        return [h for h in self.hosts.values() if h.state in ANSWERING_STATES]

    def silent_hosts(self) -> list[Host]:
        """Names that never answered. Not 'dead': recorded, and kept out of the body."""
        return [h for h in self.hosts.values() if h.state in SILENT_STATES]


# --------------------------------------------------------------------------- #
# Store
# --------------------------------------------------------------------------- #


class IllegalTransition(RuntimeError):
    def __init__(self, host: str, current: AssetState, target: AssetState) -> None:
        super().__init__(f"{host}: {current.value} -> {target.value} is not allowed")
        self.host, self.current, self.target = host, current, target


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hosts (
    host       TEXT PRIMARY KEY,
    state      TEXT NOT NULL,
    json       TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS hosts_state ON hosts(state);
CREATE TABLE IF NOT EXISTS endpoints (
    key  TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS endpoints_host ON endpoints(host);
CREATE TABLE IF NOT EXISTS findings (
    id   TEXT PRIMARY KEY,
    host TEXT,
    json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS secrets (
    id   TEXT PRIMARY KEY,
    host TEXT,
    json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS pages (
    url  TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS pages_host ON pages(host);
CREATE TABLE IF NOT EXISTS js_assets (
    url  TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS js_host ON js_assets(host);
CREATE TABLE IF NOT EXISTS crawl_files (
    url  TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS crawl_files_host ON crawl_files(host);
CREATE TABLE IF NOT EXISTS parameters (
    id   TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS parameters_host ON parameters(host);
CREATE TABLE IF NOT EXISTS js_weaknesses (
    id   TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS js_weaknesses_host ON js_weaknesses(host);
CREATE TABLE IF NOT EXISTS takeover_suspects (
    id   TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS takeover_host ON takeover_suspects(host);
CREATE TABLE IF NOT EXISTS security_checks (
    id   TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS security_checks_host ON security_checks(host);
CREATE TABLE IF NOT EXISTS api_surfaces (
    host TEXT PRIMARY KEY,
    json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS stage_runs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    stage      TEXT NOT NULL,
    status     TEXT NOT NULL,
    json       TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT
);
CREATE TABLE IF NOT EXISTS checkpoints (
    seq    INTEGER PRIMARY KEY AUTOINCREMENT,
    stage  TEXT NOT NULL,
    status TEXT NOT NULL,
    ts     TEXT NOT NULL,
    note   TEXT
);
CREATE TABLE IF NOT EXISTS events (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         TEXT NOT NULL,
    kind       TEXT NOT NULL,
    host       TEXT,
    from_state TEXT,
    to_state   TEXT,
    reason     TEXT,
    evidence   TEXT
);
"""


class StateStore:
    """SQLite-backed run state.

    One writer per process is not enough for a per-host worker pool, so every
    mutation is a short transaction and WAL keeps readers off the writer's back.
    """

    def __init__(self, path: str | Path, *, read_only: bool = False) -> None:
        """Open a run database.

        Read-only mode is for commands that only read (`summary`, `report`,
        `export`, `crawl-plan`): a missing file is a clean `FileNotFoundError`
        instead of a stray empty database. Before this, opening a missing
        path created the parent directory, the file and the schema, and the
        command then failed with "holds no run state" — leaving a bogus
        `run.db` behind for the next command to trip over.
        """
        self.path = Path(path)
        if read_only:
            if not self.path.is_file():
                raise FileNotFoundError(f"run database not found: {self.path}")
            uri = self.path.resolve().as_uri() + "?mode=ro"
            self._db = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=30.0)
            self._db.row_factory = sqlite3.Row
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(self.path, isolation_level=None, timeout=30.0)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(_SCHEMA_SQL)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        # run.db holds full secret values: 0600 (with WAL/SHM sidecars).
        # The parent directory is NOT chmodded here - it may be the
        # operator's home; the run folder itself is made 0700 by
        # run_pipeline/write_run_marker.
        from .perms import secure_db_files

        secure_db_files(self.path)

    # -- lifecycle ---------------------------------------------------------- #

    def close(self) -> None:
        from .perms import secure_db_files

        secure_db_files(self.path)
        self._db.close()
        secure_db_files(self.path)

    def __enter__(self) -> "StateStore":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def reset(self) -> None:
        """Drop every run-scoped row, keeping the file.

        A used file keeps the previous run's stage rows, and a stage that looks
        finished would be skipped as already done. `run_pipeline(resume=False)`
        calls this so a second run into the same directory really runs.
        """
        for table in (
            "hosts", "endpoints", "findings", "secrets", "pages", "js_assets",
            "crawl_files", "parameters", "js_weaknesses", "takeover_suspects",
            "security_checks", "api_surfaces", "stage_runs", "checkpoints", "events",
        ):
            self._db.execute(f"DELETE FROM {table}")

    def initialise(self, state: RunState) -> RunState:
        self._db.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES ('run', ?)",
            (state.model_dump_json(),),
        )
        self._db.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES ('schema_version', ?)",
            (str(state.schema_version),),
        )
        self.append_event("run_created", reason=f"target {state.scope.apex}")
        from .perms import secure_db_files

        secure_db_files(self.path)
        return state

    def save(self, state: RunState) -> None:
        """Persist the whole run state.

        This is the only path that writes back what the model changed: an AI
        decision mutates the in-memory state (a secret promoted from a JS
        candidate, a host kind, a finding's explanation, a demoted secret),
        and no stage re-writes those rows. Before this, a secret the model
        promoted in the correlate stage appeared in the in-memory report but
        was absent from `run.db` — so `zer0x report` and `zer0x export` run
        afterwards silently lost it. `run_decisions` calls this after every
        batch, and `run_pipeline` once more at the end of the run.
        """
        self._db.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES ('run', ?)",
            (state.model_dump_json(),),
        )
        for host in state.hosts.values():
            self.upsert_host(host)
        for endpoint in state.endpoints.values():
            self.upsert_endpoint(endpoint)
        for finding in state.findings:
            self.add_finding(finding)
        for secret in state.secrets:
            self.add_secret(secret)
        for crawl_file in state.files.values():
            self.upsert_file(crawl_file)
        for parameter in state.parameters:
            self.add_parameter(parameter)
        for weakness in state.js_weaknesses:
            self.add_js_weakness(weakness)
        for suspect in state.takeover_suspects:
            self.add_takeover_suspect(suspect)
        for check in state.security_checks:
            self.add_security_check(check)
        self._db.commit()
        from .perms import secure_db_files

        secure_db_files(self.path)

    def load(self) -> RunState:
        row = self._db.execute("SELECT value FROM meta WHERE key='run'").fetchone()
        if row is None:
            raise LookupError(f"{self.path} holds no run state")
        state = RunState.model_validate_json(row["value"])
        state.hosts = {h.host: h for h in self._iter_models("hosts", Host)}
        state.endpoints = {e.key: e for e in self._iter_models("endpoints", Endpoint)}
        state.findings = list(self._iter_models("findings", Finding))
        state.secrets = list(self._iter_models("secrets", Secret))
        state.pages = {p.url: p for p in self._iter_models("pages", CrawlPage)}
        state.js_assets = {j.url: j for j in self._iter_models("js_assets", JsAsset)}
        state.files = {f.url: f for f in self._iter_models_optional("crawl_files", CrawlFile)}
        state.parameters = list(self._iter_models_optional("parameters", Parameter))
        state.js_weaknesses = list(self._iter_models_optional("js_weaknesses", JsWeakness))
        state.takeover_suspects = list(self._iter_models_optional("takeover_suspects", TakeoverSuspect))
        checks = list(self._iter_models_optional("security_checks", SecurityCheck))
        if checks:
            state.security_checks = checks
        state.api_surfaces = {a.host: a for a in self._iter_models("api_surfaces", ApiSurface)}
        state.stage_runs = list(self._iter_models("stage_runs", StageRun))
        self._migrate_endpoint_keys(state)
        return state

    @staticmethod
    def _migrate_endpoint_keys(state: RunState) -> None:
        """Tolerant read of a pre-phase-1 run.db.

        Old endpoint keys were `METHOD /path` (no scheme/host/port, path
        lowercased), so the same path on two hosts collided in storage.
        On load each endpoint is rekeyed from its raw URL (or its host +
        the old path) to the current identity, and references from
        findings / parameters / API surfaces are remapped by (host, old
        key).  Rows already merged away by the old storage cannot be
        un-merged, but loading never crashes and nothing is dropped."""
        from .normalize import endpoint_key, is_legacy_endpoint_key

        remap: dict[tuple[str, str], str] = {}
        rekeyed: dict[str, Endpoint] = {}
        for endpoint in state.endpoints.values():
            old_key = endpoint.key
            if is_legacy_endpoint_key(old_key):
                if endpoint.raw_urls:
                    new_key = endpoint_key(endpoint.raw_urls[0], endpoint.method)
                else:
                    _method, _sep, path = old_key.partition(" ")
                    host = endpoint.host or "unknown.invalid"
                    new_key = endpoint_key(f"https://{host}{path}", endpoint.method)
                endpoint.key = new_key
                remap[(endpoint.host, old_key)] = new_key
            existing = rekeyed.get(endpoint.key)
            if existing is None:
                rekeyed[endpoint.key] = endpoint
            else:  # same identity after rekeying: keep both raw URL sets
                for url in endpoint.raw_urls:
                    if url not in existing.raw_urls:
                        existing.raw_urls.append(url)
        state.endpoints = rekeyed
        if not remap:
            return
        for finding in state.findings:
            if finding.endpoint_key:
                finding.endpoint_key = remap.get(
                    (finding.host, finding.endpoint_key), finding.endpoint_key)
        for parameter in state.parameters:
            if parameter.endpoint_key:
                parameter.endpoint_key = remap.get(
                    (parameter.host, parameter.endpoint_key), parameter.endpoint_key)
        for surface in state.api_surfaces.values():
            surface.endpoint_keys = [
                remap.get((surface.host, key), key) for key in surface.endpoint_keys
            ]

    # -- reads -------------------------------------------------------------- #

    def _iter_models(self, table: str, model: type[BaseModel]) -> Iterator:
        for row in self._db.execute(f"SELECT json FROM {table}"):
            yield model.model_validate_json(row["json"])

    def _iter_models_optional(self, table: str, model: type[BaseModel]) -> Iterator:
        """Like _iter_models, but an old run.db predating the table reads as empty."""
        try:
            yield from self._iter_models(table, model)
        except sqlite3.OperationalError:
            return

    def get_host(self, host: str) -> Host | None:
        row = self._db.execute("SELECT json FROM hosts WHERE host=?", (host,)).fetchone()
        return Host.model_validate_json(row["json"]) if row else None

    def hosts_in_state(self, *states: AssetState) -> list[Host]:
        marks = ",".join("?" * len(states))
        rows = self._db.execute(
            f"SELECT json FROM hosts WHERE state IN ({marks}) ORDER BY host",
            tuple(s.value for s in states),
        )
        return [Host.model_validate_json(r["json"]) for r in rows]

    def host_counts(self) -> dict[str, int]:
        rows = self._db.execute("SELECT state, count(*) AS n FROM hosts GROUP BY state ORDER BY state")
        return {r["state"]: r["n"] for r in rows}

    def events(self, limit: int = 100) -> list[sqlite3.Row]:
        return list(self._db.execute("SELECT * FROM events ORDER BY seq DESC LIMIT ?", (limit,)))

    # -- writes ------------------------------------------------------------- #

    def upsert_host(self, host: Host) -> Host:
        host.last_seen = utcnow()
        self._db.execute(
            "INSERT INTO hosts(host, state, json, updated_at) VALUES (?,?,?,?) "
            "ON CONFLICT(host) DO UPDATE SET state=excluded.state, json=excluded.json, "
            "updated_at=excluded.updated_at",
            (host.host, host.state.value, host.model_dump_json(), utcnow().isoformat()),
        )
        return host

    def transition(
        self,
        host: str,
        to: AssetState,
        *,
        reason: str,
        evidence: str = "",
    ) -> Host:
        """Move one host to a new state, or raise. The only way state changes."""
        if not reason.strip():
            raise ValueError(f"{host}: a transition needs a reason")
        current = self.get_host(host)
        if current is None:
            raise KeyError(f"{host} is not in the run state")
        if to is not current.state and to not in ALLOWED_TRANSITIONS[current.state]:
            raise IllegalTransition(host, current.state, to)
        previous = current.state
        current.state = to
        current.state_reason = reason
        self.upsert_host(current)
        self.append_event(
            "transition",
            host=host,
            from_state=previous.value,
            to_state=to.value,
            reason=reason,
            evidence=evidence,
        )
        return current

    def append_event(
        self,
        kind: str,
        *,
        host: str | None = None,
        from_state: str | None = None,
        to_state: str | None = None,
        reason: str = "",
        evidence: str = "",
    ) -> None:
        self._db.execute(
            "INSERT INTO events(ts, kind, host, from_state, to_state, reason, evidence) "
            "VALUES (?,?,?,?,?,?,?)",
            (utcnow().isoformat(), kind, host, from_state, to_state, reason, evidence),
        )

    def upsert_endpoint(self, endpoint: Endpoint) -> Endpoint:
        self._db.execute(
            "INSERT INTO endpoints(key, host, json) VALUES (?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET host=excluded.host, json=excluded.json",
            (endpoint.key, endpoint.host, endpoint.model_dump_json()),
        )
        return endpoint

    def add_finding(self, finding: Finding) -> Finding:
        self._db.execute(
            "INSERT OR REPLACE INTO findings(id, host, json) VALUES (?,?,?)",
            (finding.id, finding.host, finding.model_dump_json()),
        )
        return finding

    def add_secret(self, secret: Secret) -> Secret:
        self._db.execute(
            "INSERT OR REPLACE INTO secrets(id, host, json) VALUES (?,?,?)",
            (secret.id, secret.host, secret.model_dump_json()),
        )
        return secret

    def upsert_page(self, page: CrawlPage) -> CrawlPage:
        self._db.execute(
            "INSERT INTO pages(url, host, json) VALUES (?,?,?) "
            "ON CONFLICT(url) DO UPDATE SET json=excluded.json",
            (page.url, page.host, page.model_dump_json()),
        )
        return page

    def upsert_js_asset(self, asset: JsAsset) -> JsAsset:
        self._db.execute(
            "INSERT INTO js_assets(url, host, json) VALUES (?,?,?) "
            "ON CONFLICT(url) DO UPDATE SET json=excluded.json",
            (asset.url, asset.host, asset.model_dump_json()),
        )
        return asset

    def upsert_file(self, crawl_file: CrawlFile) -> CrawlFile:
        self._db.execute(
            "INSERT INTO crawl_files(url, host, json) VALUES (?,?,?) "
            "ON CONFLICT(url) DO UPDATE SET json=excluded.json",
            (crawl_file.url, crawl_file.host, crawl_file.model_dump_json()),
        )
        return crawl_file

    def delete_url_rows(self, url: str) -> None:
        """Drop a URL from pages/js_assets/crawl_files (corrupt-URL
        repair rekeys it; the corrupt row must not resurrect on
        resume and be counted as a real URL)."""
        for table in ("pages", "js_assets", "crawl_files"):
            self._db.execute(f"DELETE FROM {table} WHERE url = ?", (url,))

    def add_parameter(self, parameter: Parameter) -> Parameter:
        self._db.execute(
            "INSERT OR REPLACE INTO parameters(id, host, json) VALUES (?,?,?)",
            (f"{parameter.host}|{parameter.origin}|{parameter.source}|{parameter.endpoint_key}|{parameter.name}",
             parameter.host, parameter.model_dump_json()),
        )
        return parameter

    def add_js_weakness(self, weakness: JsWeakness) -> JsWeakness:
        self._db.execute(
            "INSERT OR REPLACE INTO js_weaknesses(id, host, json) VALUES (?,?,?)",
            (weakness.id, weakness.host, weakness.model_dump_json()),
        )
        return weakness

    def add_takeover_suspect(self, suspect: TakeoverSuspect) -> TakeoverSuspect:
        self._db.execute(
            "INSERT OR REPLACE INTO takeover_suspects(id, host, json) VALUES (?,?,?)",
            (suspect.id, suspect.host, suspect.model_dump_json()),
        )
        return suspect

    def add_security_check(self, check: SecurityCheck) -> SecurityCheck:
        self._db.execute(
            "INSERT OR REPLACE INTO security_checks(id, host, json) VALUES (?,?,?)",
            (check.id, check.host, check.model_dump_json()),
        )
        return check

    def upsert_api_surface(self, surface: ApiSurface) -> ApiSurface:
        self._db.execute(
            "INSERT INTO api_surfaces(host, json) VALUES (?,?) "
            "ON CONFLICT(host) DO UPDATE SET json=excluded.json",
            (surface.host, surface.model_dump_json()),
        )
        return surface

    def record_stage(self, run: StageRun) -> StageRun:
        self._db.execute(
            "INSERT INTO stage_runs(stage, status, json, started_at, finished_at) "
            "VALUES (?,?,?,?,?)",
            (
                run.stage.value,
                run.status.value,
                run.model_dump_json(),
                run.started_at.isoformat() if run.started_at else None,
                run.finished_at.isoformat() if run.finished_at else None,
            ),
        )
        self.append_event(
            f"stage_{run.status.value}",
            reason=f"{run.stage.value}: {run.count} items {run.error}".strip(),
        )
        return run

    def last_stage_status(self, stage: PipelineStage) -> StageStatus | None:
        row = self._db.execute(
            "SELECT status FROM stage_runs WHERE stage=? ORDER BY id DESC LIMIT 1",
            (stage.value,),
        ).fetchone()
        return StageStatus(row["status"]) if row else None

    def last_stage_run(self, stage: PipelineStage) -> StageRun | None:
        row = self._db.execute(
            "SELECT json FROM stage_runs WHERE stage=? ORDER BY id DESC LIMIT 1",
            (stage.value,),
        ).fetchone()
        return StageRun.model_validate_json(row["json"]) if row else None

    # -- checkpoints -------------------------------------------------------- #

    def grant_checkpoint(self, stage: PipelineStage, *, note: str = "") -> None:
        self._db.execute(
            "INSERT INTO checkpoints(stage, status, ts, note) VALUES (?,?,?,?)",
            (stage.value, "granted", utcnow().isoformat(), note),
        )
        self.append_event("checkpoint_granted", reason=f"{stage.value}: {note}".strip())

    def decline_checkpoint(self, stage: PipelineStage, *, note: str = "") -> None:
        self._db.execute(
            "INSERT INTO checkpoints(stage, status, ts, note) VALUES (?,?,?,?)",
            (stage.value, "declined", utcnow().isoformat(), note),
        )
        self.append_event("checkpoint_declined", reason=f"{stage.value}: {note}".strip())

    def skip_checkpoint(self, stage: PipelineStage, *, note: str = "") -> None:
        self._db.execute(
            "INSERT INTO checkpoints(stage, status, ts, note) VALUES (?,?,?,?)",
            (stage.value, "skipped", utcnow().isoformat(), note),
        )
        self.append_event("checkpoint_skipped", reason=f"{stage.value}: {note}".strip())

    def checkpoint_status(self, stage: PipelineStage) -> str | None:
        row = self._db.execute(
            "SELECT status FROM checkpoints WHERE stage=? ORDER BY seq DESC LIMIT 1",
            (stage.value,),
        ).fetchone()
        return row["status"] if row else None
