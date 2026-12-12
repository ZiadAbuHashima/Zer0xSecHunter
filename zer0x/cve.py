"""Version to advisory matching: offline, deterministic, and never a finding.

His document puts fingerprinting in front of a CVE lookup. This module is that
lookup, with one rule kept intact: a version inside an advisory's affected range
is a **candidate**, not a vulnerability. Nothing here sends a request, runs a
check, or claims reachability. What it says is exactly:

    component jquery 3.4.1  (source: banner)  is inside  >=0.0.0, <3.5.0
    of GHSA-.../CVE-2020-11022  (osv.dev)

Three things it does not do, on purpose:

  * it does not invent advisories. The bundled table is a snapshot of osv.dev's
    npm data plus a handful of hand-checked server advisories, with the fetch
    date in the file. `--feed` imports a fuller export from disk.
  * it does not download anything at run time.
  * it does not let a version the AI inferred produce a strong match. That
    version is marked, and its match carries the weakest confidence.

Version comparison is the part that usually goes wrong, so it is explicit:
`1.0.1g` (OpenSSL) sorts above `1.0.1`, `1.20.1` sorts below `1.21.0`, and a
pre-release suffix (`18.2.0-canary.1`) is compared as `18.2.0` because no
advisory range in the table is expressed against a pre-release.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from .state import (
    AdvisoryLead,
    ComponentVersion,
    Confidence,
    CveMatch,
    Host,
    LeadStatus,
    RunState,
    VersionSource,
)

BUNDLED_PATH = Path(__file__).with_name("data") / "advisories.json"

#: Severity order, used for sorting and for the risk score.
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "moderate": 2, "low": 1, "unknown": 0}

#: How a component found in a bundle or a header maps onto an advisory name.
#: The left side is what the tools and the JS rules actually print.
ALIASES = {
    "jquery.js": "jquery",
    "jquery.min": "jquery",
    "jquery-ui": "jquery-ui",
    "vue.js": "vue",
    "vuejs": "vue",
    "angular.js": "angular",
    "angularjs": "angular",
    "react-dom": "react",
    "next.js": "next",
    "node.js": "node",
    "moment.js": "moment",
    "lodash.js": "lodash",
    "bootstrap.min": "bootstrap",
    "httpd": "apache",
    "apache httpd": "apache",
    "apache2": "apache",
    "openresty": "nginx",
    "libssl": "openssl",
    "ssl": "openssl",
}

_SEGMENT_RE = re.compile(r"^(\d+)([A-Za-z]*)$")


def parse_version(text: str) -> tuple[tuple[int, str], ...] | None:
    """`1.0.1g` -> ((1,''),(0,''),(1,'g')). None when it is not a version at all.

    A pre-release suffix after `-` is dropped: no advisory range in the table is
    expressed against a canary or beta build, and treating one as the release
    version errs toward reporting a candidate rather than hiding one.
    """
    if not text:
        return None
    value = str(text).strip().lstrip("vV")
    value = value.split("+", 1)[0]
    if "-" in value:
        value = value.split("-", 1)[0]
    if not value or not value[0].isdigit():
        return None
    parts: list[tuple[int, str]] = []
    for chunk in value.split("."):
        match = _SEGMENT_RE.match(chunk)
        if not match:
            return None
        parts.append((int(match.group(1)), match.group(2).lower()))
    while len(parts) < 3:
        parts.append((0, ""))
    return tuple(parts)


def compare(left: str, right: str) -> int | None:
    """-1, 0 or 1. None when either side is not a comparable version."""
    a, b = parse_version(left), parse_version(right)
    if a is None or b is None:
        return None
    return (a > b) - (a < b)


@dataclass(frozen=True)
class VersionRange:
    introduced: str = "0"
    fixed: str | None = None
    last_affected: str | None = None

    def contains(self, version: str) -> bool:
        """Half-open: introduced <= version < fixed, or <= last_affected."""
        if compare(version, self.introduced) is None:
            return False
        if compare(version, self.introduced) < 0:
            return False
        if self.fixed:
            against = compare(version, self.fixed)
            return against is not None and against < 0
        if self.last_affected:
            against = compare(version, self.last_affected)
            return against is not None and against <= 0
        return True

    @property
    def open_ended(self) -> bool:
        """No fixed/last_affected bound: every version from `introduced`
        on is affected, as far as the advisory knows."""
        return not self.fixed and not self.last_affected

    def label(self) -> str:
        low = "" if self.introduced in ("0", "0.0.0") else f">={self.introduced}, "
        if self.fixed:
            return f"{low}<{self.fixed}"
        if self.last_affected:
            return f"{low}<={self.last_affected}"
        return f"{low}no fixed version (open-ended)" if low else \
            "all versions, no fixed version (open-ended)"


@dataclass(frozen=True)
class Advisory:
    id: str
    cve: str
    component: str
    severity: str
    summary: str
    url: str
    ranges: tuple[VersionRange, ...]
    source: str = "osv.dev"
    #: Package ecosystem ("npm", "PyPI", ...); "" = not recorded. A
    #: same-named package in a different ecosystem is a different
    #: package - name-only matching across ecosystems is not affected.
    ecosystem: str = ""

    @property
    def label(self) -> str:
        return self.cve or self.id


def parse_osv_events(events) -> list[VersionRange]:
    """OSV range events -> ranges, in order (point 15).

    One OSV range's event list can hold several introduced/fixed pairs
    (a flaw reintroduced after a fix, or several release lines):
    introduced opens a range, fixed/last_affected/limit closes it, and
    a trailing introduced with no close is an open-ended range - kept,
    not dropped. The old importer took the first introduced and first
    fixed and discarded the rest, and dropped open-ended ranges
    entirely in `_advisory_from_entry`.
    """
    ranges: list[VersionRange] = []
    introduced: str | None = None
    for event in events or []:
        if not isinstance(event, dict):
            continue
        if "introduced" in event:
            if introduced is not None:
                ranges.append(VersionRange(introduced=introduced))
            introduced = str(event["introduced"] or "0")
        elif "fixed" in event or "limit" in event:
            bound = str(event.get("fixed") or event.get("limit") or "")
            if bound:
                ranges.append(VersionRange(
                    introduced=introduced if introduced is not None else "0",
                    fixed=bound))
            introduced = None
        elif "last_affected" in event:
            bound = str(event["last_affected"] or "")
            if bound:
                ranges.append(VersionRange(
                    introduced=introduced if introduced is not None else "0",
                    last_affected=bound))
            introduced = None
    if introduced is not None:
        ranges.append(VersionRange(introduced=introduced))
    return ranges


#: Bundled-table components that are server software, not npm packages.
_SERVER_COMPONENTS = {"nginx", "apache", "openssl"}


def normalize_ecosystem(value: str) -> str:
    """OSV ecosystem names carry release suffixes ("Debian:12"); the
    family before ':' is the comparable part."""
    return str(value or "").strip().lower().split(":", 1)[0]


def _advisory_from_entry(entry: dict, *, source: str) -> Advisory | None:
    ranges: list[VersionRange] = []
    for r in entry.get("ranges", []) or []:
        if not isinstance(r, dict):
            continue
        if r.get("events"):
            ranges.extend(parse_osv_events(r["events"]))
        else:
            # Open-ended ranges (introduced only, no fix yet) are real
            # affected ranges and are kept.
            ranges.append(VersionRange(
                introduced=str(r.get("introduced") or "0"),
                fixed=(str(r["fixed"]) if r.get("fixed") else None),
                last_affected=(str(r["last_affected"])
                               if r.get("last_affected") else None),
            ))
    # An explicit affected-versions list is exact-version ranges.
    for version in entry.get("versions", []) or []:
        text = str(version).strip()
        if text:
            ranges.append(VersionRange(introduced=text, last_affected=text))
    if not ranges:
        return None
    component = normalize_component(str(entry.get("component") or ""))
    if not component:
        return None
    ecosystem = normalize_ecosystem(str(entry.get("ecosystem") or ""))
    if not ecosystem and source.startswith("osv.dev"):
        # The bundled snapshot is npm data plus hand-checked server
        # advisories; say which is which instead of leaving it blank.
        ecosystem = "" if component in _SERVER_COMPONENTS else "npm"
    return Advisory(
        id=str(entry.get("id") or ""),
        cve=str(entry.get("cve") or ""),
        component=component,
        severity=str(entry.get("severity") or "unknown").lower(),
        summary=str(entry.get("summary") or ""),
        url=str(entry.get("url") or ""),
        ranges=tuple(ranges),
        source=source,
        ecosystem=ecosystem,
    )


def load(path: str | Path | None = None) -> tuple[list[Advisory], str]:
    """The advisory table and a label naming where it came from."""
    target = Path(path) if path else BUNDLED_PATH
    if not target.exists():
        return [], f"no advisory table at {target}"
    try:
        payload = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return [], f"advisory table unreadable: {type(exc).__name__}"
    entries = payload.get("entries", []) if isinstance(payload, dict) else payload
    label = (
        f"{payload.get('source', target.name)} fetched {payload.get('fetched_at', 'unknown')}"
        if isinstance(payload, dict)
        else str(target)
    )
    advisories = [
        a for a in (_advisory_from_entry(e, source=label) for e in entries) if a is not None
    ]
    return advisories, label


def import_feed(path: str | Path) -> list[Advisory]:
    """Read a local OSV export (`{"vulns": [...]}` or a bare list) from disk.

    No download: the operator exports the feed himself, which keeps the run
    reproducible and keeps the tool from reaching a third party mid-scan.
    SEMVER and ECOSYSTEM ranges are parsed event by event (multiple
    introduced/fixed pairs and open-ended ranges included, point 15);
    GIT ranges carry commit hashes, not versions, and are skipped -
    comparing them as versions would invent matches. The package
    ecosystem is kept, so a same-named package elsewhere cannot match.
    """
    file = Path(path)
    payload = json.loads(file.read_text(encoding="utf-8"))
    vulns = payload.get("vulns", payload) if isinstance(payload, dict) else payload
    out: list[Advisory] = []
    for vuln in vulns:
        if not isinstance(vuln, dict):
            continue
        for affected in vuln.get("affected", []):
            if not isinstance(affected, dict):
                continue
            package = affected.get("package") or {}
            entry = {
                "id": vuln.get("id", ""),
                "cve": next((a for a in vuln.get("aliases", []) if str(a).startswith("CVE-")), ""),
                "component": package.get("name") or "",
                "ecosystem": package.get("ecosystem") or "",
                "severity": ((vuln.get("database_specific") or {}).get("severity")
                             or (affected.get("database_specific") or {}).get("severity")
                             or "unknown"),
                "summary": vuln.get("summary", ""),
                "url": f"https://osv.dev/vulnerability/{vuln.get('id', '')}",
                "ranges": [
                    {"events": r.get("events", [])}
                    for r in affected.get("ranges", [])
                    if isinstance(r, dict)
                    and str(r.get("type") or "SEMVER").upper() in ("SEMVER", "ECOSYSTEM")
                ],
                "versions": affected.get("versions") or [],
            }
            advisory = _advisory_from_entry(entry, source=f"imported:{file.name}")
            if advisory is not None:
                out.append(advisory)
    return out


def normalize_component(name: str) -> str:
    value = (name or "").strip().lower()
    value = value.split("/")[-1] if "/" in value and "@" in value else value
    if value.startswith("@"):  # scoped npm package: @scope/name
        value = value.split("/")[-1]
    for suffix in (".min", ".js", ".mjs"):
        if value.endswith(suffix):
            value = value[: -len(suffix)]
    return ALIASES.get(value, value)


def _version_confidence(version: ComponentVersion) -> Confidence:
    """How much the version evidence is worth. A header is stronger than a guess."""
    if version.source is VersionSource.AI_INFERRED:
        return Confidence.UNKNOWN
    if version.source is VersionSource.FILENAME:
        return Confidence.INFERRED
    if version.confidence is Confidence.CONFIRMED:
        return Confidence.INFERRED  # the version is real; the vulnerability is not
    return Confidence.INFERRED


def assess_match(version: ComponentVersion, advisory: Advisory) -> dict:
    """The match decomposed (point 15): package, ecosystem, range.

    A name-only hit is not "affected": package_match without a known
    version inside a range, or with a mismatched ecosystem, does not
    produce a CveMatch. An unknown version stays unknown
    (version_in_range=None), never guessed into a range.
    """
    package_match = normalize_component(version.name) == advisory.component
    version_ecosystem = normalize_ecosystem(getattr(version, "ecosystem", ""))
    advisory_ecosystem = normalize_ecosystem(advisory.ecosystem)
    if version_ecosystem and advisory_ecosystem:
        ecosystem_match = ("matched" if version_ecosystem == advisory_ecosystem
                           else "mismatched")
    else:
        ecosystem_match = "unknown"
    hit = None
    version_in_range: bool | None = None
    if version.version and parse_version(version.version) is not None:
        hit = next((r for r in advisory.ranges
                    if r.contains(version.version)), None)
        version_in_range = hit is not None
    return {
        "package_match": package_match,
        "ecosystem": advisory_ecosystem or version_ecosystem,
        "ecosystem_match": ecosystem_match,
        "version_in_range": version_in_range,
        "range": hit,
        "confidence": _version_confidence(version),
        "affected_candidate": bool(
            package_match and ecosystem_match != "mismatched"
            and version_in_range is True),
    }


def match_versions(
    versions: list[ComponentVersion],
    advisories: list[Advisory],
    *,
    host: str,
    limit: int = 200,
) -> list[CveMatch]:
    """Every (version, advisory) pair whose range covers that version.

    Package, ecosystem and version-in-range are checked separately
    (see assess_match); only all three together make a candidate."""
    by_component: dict[str, list[Advisory]] = {}
    for advisory in advisories:
        by_component.setdefault(advisory.component, []).append(advisory)

    matches: list[CveMatch] = []
    seen: set[tuple[str, str]] = set()
    for version in versions:
        component = normalize_component(version.name)
        if not version.version or parse_version(version.version) is None:
            continue  # unknown/unparseable version stays unknown
        for advisory in by_component.get(component, []):
            key = (advisory.label, f"{component}:{version.version}")
            if key in seen:
                continue
            assessed = assess_match(version, advisory)
            if not assessed["affected_candidate"]:
                continue
            hit = assessed["range"]
            seen.add(key)
            ecosystem_note = (
                f"ecosystem {assessed['ecosystem']} matched"
                if assessed["ecosystem_match"] == "matched"
                else "ecosystem unknown (not verified)")
            matches.append(
                CveMatch(
                    cve_id=advisory.label,
                    component=component,
                    version=version.version,
                    version_source=version.source,
                    severity=advisory.severity,
                    summary=advisory.summary,
                    advisory_url=advisory.url,
                    matched_range=hit.label(),
                    package_match=True,
                    ecosystem=assessed["ecosystem"],
                    ecosystem_match=assessed["ecosystem_match"],
                    version_in_range=True,
                    confidence=assessed["confidence"],
                    note=(
                        f"package match, {ecosystem_note}, version "
                        f"{version.version} inside {hit.label()}; "
                        "advisory match only, nothing was tested"
                        if version.source is not VersionSource.AI_INFERRED
                        else "advisory match on a version the AI inferred "
                             "from a bundle: weakest evidence; "
                             f"{ecosystem_note}"
                    ),
                )
            )
            if len(matches) >= limit:
                return matches
    matches.sort(key=lambda m: (-SEVERITY_RANK.get(m.severity, 0), m.component, m.version))
    return matches


def correlate(state: RunState, *, advisories: list[Advisory] | None = None, limit: int = 200) -> int:
    """Fill `Host.cves` for every host that has a version. Returns the count."""
    table = advisories if advisories is not None else load()[0]
    total = 0
    for host in state.hosts.values():
        if not host.versions:
            host.cves = []
            continue
        host.cves = match_versions(host.versions, table, host=host.host, limit=limit)
        total += len(host.cves)
    return total


# --------------------------------------------------------------------------- #
# A model's proposal, checked against the table
# --------------------------------------------------------------------------- #

#: What an advisory identifier may look like. Anything else is refused before it
#: is looked up, so a model's free text can never reach the report as an ID.
ID_RE = re.compile(r"^(?:CVE-\d{4}-\d{4,7}|GHSA(?:-[0-9a-z]{4}){3})$", re.I)


def normalize_id(value: str) -> str:
    return (value or "").strip().upper().replace(" ", "")


def verify_proposal(
    proposed_id: str,
    *,
    component: str,
    version: str,
    proposed_component: str = "",
    advisories: list[Advisory],
) -> tuple[str, Advisory | None, VersionRange | None, str]:
    """(status, advisory, range, reason) for one model proposal.

    Three outcomes, and the difference is the whole design:

      * `verified` - the table holds this advisory, for this component, and the
        published range covers the version. It becomes a real match.
      * `rejected` - the table holds the advisory and says it does not apply:
        wrong component, or the version is outside the range.
      * `unverified` - the table does not hold the advisory at all. It stays a
        lead, marked as coming from the model.
    """
    wanted = normalize_id(proposed_id)
    if not ID_RE.match(wanted):
        return LeadStatus.REJECTED.value, None, None, "not an advisory identifier"
    known = [a for a in advisories if normalize_id(a.id) == wanted or normalize_id(a.cve) == wanted]
    if not known:
        return (
            LeadStatus.UNVERIFIED.value,
            None,
            None,
            "the held advisory data does not contain this identifier",
        )
    names = {normalize_component(component), normalize_component(proposed_component)}
    names.discard("")
    applicable = [a for a in known if a.component in names]
    if not applicable:
        held = sorted({a.component for a in known})
        return (
            LeadStatus.REJECTED.value,
            None,
            None,
            f"the table holds this advisory for {', '.join(held)}, not for {component}",
        )
    for advisory in applicable:
        for rng in advisory.ranges:
            if rng.contains(version):
                return (
                    LeadStatus.VERIFIED.value,
                    advisory,
                    rng,
                    f"the table holds {advisory.label} for {advisory.component} and {rng.label()} covers {version}",
                )
    return (
        LeadStatus.REJECTED.value,
        applicable[0],
        None,
        f"the table holds {applicable[0].label} for {applicable[0].component} but no range covers {version}",
    )


def apply_proposal(
    state: RunState,
    *,
    host: Host,
    component: str,
    version: ComponentVersion,
    proposed_id: str,
    proposed_component: str,
    advisories: list[Advisory],
    model: str = "",
) -> str:
    """Turn one proposal into either a verified match or a recorded lead."""
    status, advisory, rng, reason = verify_proposal(
        proposed_id,
        component=component,
        version=version.version,
        proposed_component=proposed_component,
        advisories=advisories,
    )
    if status == LeadStatus.VERIFIED.value and advisory is not None and rng is not None:
        if any(m.cve_id == advisory.label and m.version == version.version for m in host.cves):
            return LeadStatus.VERIFIED.value
        host.cves.append(
            CveMatch(
                cve_id=advisory.label,
                component=advisory.component,
                version=version.version,
                version_source=version.source,
                severity=advisory.severity,
                summary=advisory.summary,
                advisory_url=advisory.url,
                matched_range=rng.label(),
                package_match=True,
                ecosystem=normalize_ecosystem(advisory.ecosystem),
                ecosystem_match=assess_match(version, advisory)["ecosystem_match"],
                version_in_range=True,
                confidence=Confidence.INFERRED,
                origin="model_verified",
                note="proposed by the model, confirmed against the advisory table; nothing was tested",
            )
        )
        return LeadStatus.VERIFIED.value
    host.advisory_leads.append(
        AdvisoryLead(
            host=host.host,
            component=component,
            version=version.version,
            proposed_id=normalize_id(proposed_id)[:40],
            proposed_component=proposed_component[:60],
            status=LeadStatus(status),
            reason=reason,
            model=model,
            evidence_ref=version.evidence_ref,
        )
    )
    return status


def proposal_candidates(
    state: RunState, advisories: list[Advisory]
) -> list[tuple[Host, ComponentVersion]]:
    """Components worth asking a model about: a version we trust, no table match.

    A version the model itself inferred is excluded on purpose. If both the
    version and the advisory came from the model, checking one against a table
    would only prove the model agrees with itself.
    """
    table_components = {a.component for a in advisories}
    out: list[tuple[Host, ComponentVersion]] = []
    for host in sorted(state.hosts.values(), key=lambda h: h.host):
        matched = {m.component for m in host.cves}
        for version in host.versions:
            if version.source is VersionSource.AI_INFERRED:
                continue
            if not version.version:
                continue
            name = normalize_component(version.name)
            if name in matched:
                continue
            # Asked even when the name is unknown to the table: bridging a naming
            # gap is the one thing a model can do that the table cannot. The
            # packet lists the components the table actually holds.
            out.append((host, version))
    return out


_ACTIVE: list[Advisory] = []


def set_active_table(advisories: list[Advisory]) -> None:
    """The table this process verifies proposals against.

    One run per process, so a module-level holder is enough, and it keeps the
    verification on exactly the data the matching used, including an imported
    feed rather than silently falling back to the bundled snapshot.
    """
    _ACTIVE[:] = list(advisories)


def active_table() -> list[Advisory]:
    if not _ACTIVE:
        set_active_table(load()[0])
    return _ACTIVE


def worst_severity(host: Host) -> str:
    if not host.cves:
        return ""
    return max(host.cves, key=lambda m: SEVERITY_RANK.get(m.severity, 0)).severity


# --------------------------------------------------------------------------- #
# Deterministic CVE lookup (no AI): local table, --feed, searchsploit
# --------------------------------------------------------------------------- #
#
# The AI never proposes a CVE. A CVE reaches a host only through one of
# these two deterministic paths:
#
#   1. the local advisory table (bundled snapshot, or a fuller export the
#      operator imports with `--feed`): a version inside a published
#      range is a candidate, with the table as its source;
#   2. searchsploit, when installed on Kali: its output is parsed, and a
#      CVE is recorded only when the exploit title literally contains a
#      CVE id. An EDB id without a CVE in the title stays an EDB id —
#      no CVE is invented for it, and a hit for another component or
#      version never matches.
#
# `verify_proposal` / `apply_proposal` below are kept as pure, deterministic
# checkers for a proposed identifier (used by tests and by any future
# operator-supplied list): they check an id against the table, they never
# ask a model for one.


def load_table(*, feed: str | None = None) -> tuple[list[Advisory], str]:
    """The advisory table for a run: `--feed` export first, bundled snapshot else."""
    if feed:
        try:
            advisories = import_feed(feed)
        except (OSError, ValueError) as exc:
            return [], f"advisory feed unreadable ({feed}): {type(exc).__name__}"
        return advisories, f"imported feed {feed} ({len(advisories)} advisories)"
    return load()


def lookup_advisories(
    component: str,
    version: str,
    advisories: list[Advisory],
    *,
    host: str = "",
    source: VersionSource = VersionSource.BANNER,
) -> list[CveMatch]:
    """Table matches for one component/version, with no model involved."""
    if not version:
        return []
    return match_versions(
        [ComponentVersion(name=component, version=version, source=source,
                          evidence_ref="deterministic extraction", confidence=Confidence.INFERRED)],
        advisories,
        host=host,
    )


def apply_searchsploit_hits(
    state: RunState,
    *,
    host: Host,
    component: str,
    version: ComponentVersion,
    hits: list,
) -> int:
    """Record searchsploit hits on a host. Returns matches added.

    Only a hit whose title literally contains a CVE id becomes a
    `CveMatch` (origin ``"searchsploit"``, severity unknown, note naming
    the EDB id). A hit with no CVE in its title is recorded as an
    `AdvisoryLead` with the EDB id as the proposed id and status
    unverified — kept for a human to check, never promoted to a CVE.
    """
    from .discovery import match_searchsploit_hits

    matched = match_searchsploit_hits(hits, component=component, version=version.version)
    added = 0
    for hit in matched:
        if hit.cve_id:
            if any(m.cve_id == hit.cve_id and m.version == version.version for m in host.cves):
                continue
            host.cves.append(
                CveMatch(
                    cve_id=hit.cve_id,
                    component=normalize_component(component),
                    version=version.version,
                    version_source=version.source,
                    severity="unknown",
                    summary=hit.title[:200],
                    advisory_url=f"https://www.exploit-db.com/exploits/{hit.edb_id}" if hit.edb_id else "",
                    matched_range="",
                    # Title match only: no advisory range was checked,
                    # so version_in_range stays unknown (None).
                    package_match=True,
                    ecosystem=normalize_ecosystem(
                        getattr(version, "ecosystem", "")),
                    ecosystem_match="unknown",
                    version_in_range=None,
                    confidence=Confidence.INFERRED,
                    origin="searchsploit",
                    note=(
                        f"searchsploit hit (EDB-ID {hit.edb_id or '?'}) whose title "
                        "contains this CVE id; nothing was tested"
                    ),
                )
            )
            added += 1
        else:
            proposed = f"EDB-{hit.edb_id}" if hit.edb_id else "searchsploit"
            if any(l.proposed_id == proposed and l.version == version.version for l in host.advisory_leads):
                continue
            host.advisory_leads.append(
                AdvisoryLead(
                    host=host.host,
                    component=component,
                    version=version.version,
                    proposed_id=proposed[:40],
                    proposed_component=component[:60],
                    status=LeadStatus.UNVERIFIED,
                    reason=f"searchsploit hit without a CVE in its title: {hit.title[:120]}",
                    model="",
                    evidence_ref=version.evidence_ref,
                )
            )
    return added

