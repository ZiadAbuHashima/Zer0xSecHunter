"""The model proposes, the held data confirms. These tests are that sentence.

Three outcomes, and each one is checked here against the real bundled table:

  * verified   -> a match, marked `origin="model_verified"`, with the advisory URL
  * rejected   -> the table holds the advisory and says it does not apply
  * unverified -> the table does not hold it at all: a lead, marked, never a match
"""

import json
from datetime import date

import pytest

from zer0x import cve as cve_mod
from zer0x.actions import DecisionKind
from zer0x.ai import QUOTAS, worst_case_calls
from zer0x.report import build_payload, render_markdown
from zer0x.state import (
    AssetState,
    Authorization,
    ComponentVersion,
    Confidence,
    Host,
    LeadStatus,
    RunState,
    TargetScope,
    VersionSource,
)

ADVISORIES, TABLE_LABEL = cve_mod.load()


def make_state(*versions: ComponentVersion) -> RunState:
    state = RunState(
        authorization=Authorization(
            program="fixture program",
            authorized_by="program owner",
            scope_text="*.example.com",
            issued_on=date(2026, 12, 1),
        ),
        scope=TargetScope(apex="example.com", allowed_domains=["example.com"]),
        advisory_source=TABLE_LABEL,
        ai_model="test-model",
    )
    host = Host(host="www.example.com", state=AssetState.ALIVE, state_reason="200 on /")
    host.versions = list(versions)
    state.hosts[host.host] = host
    return state


def version(name: str, value: str, source=VersionSource.FILENAME) -> ComponentVersion:
    return ComponentVersion(name=name, version=value, source=source, evidence_ref="static/app.js")


# -- the three outcomes ------------------------------------------------------ #


def test_a_held_advisory_that_covers_the_version_is_verified():
    status, advisory, rng, reason = cve_mod.verify_proposal(
        "CVE-2020-11022", component="jquery", version="3.4.1", advisories=ADVISORIES
    )
    assert status == LeadStatus.VERIFIED.value
    assert advisory is not None and advisory.component == "jquery"
    assert rng is not None and rng.contains("3.4.1")
    assert "covers 3.4.1" in reason


def test_an_id_the_table_does_not_hold_is_unverified_not_a_match():
    status, advisory, rng, reason = cve_mod.verify_proposal(
        "CVE-2019-99999", component="jquery", version="3.4.1", advisories=ADVISORIES
    )
    assert status == LeadStatus.UNVERIFIED.value
    assert advisory is None and rng is None
    assert "does not contain this identifier" in reason


def test_a_held_advisory_that_does_not_apply_is_rejected():
    status, advisory, rng, reason = cve_mod.verify_proposal(
        "CVE-2021-41773", component="jquery", version="3.4.1", advisories=ADVISORIES
    )
    assert status == LeadStatus.REJECTED.value
    assert advisory is None
    assert "not for jquery" in reason


def test_a_version_outside_the_range_is_rejected():
    status, advisory, _rng, reason = cve_mod.verify_proposal(
        "CVE-2020-11022", component="jquery", version="3.7.0", advisories=ADVISORIES
    )
    assert status == LeadStatus.REJECTED.value
    assert advisory is not None  # the table holds it, for the right component
    assert "no range covers 3.7.0" in reason


def test_something_that_is_not_an_identifier_never_reaches_a_lookup():
    status, advisory, _rng, reason = cve_mod.verify_proposal(
        "the latest jquery bug", component="jquery", version="3.4.1", advisories=ADVISORIES
    )
    assert status == LeadStatus.REJECTED.value
    assert advisory is None
    assert reason == "not an advisory identifier"


def test_ghsa_ids_are_accepted_and_lowercase_is_normalised():
    status, advisory, _rng, _reason = cve_mod.verify_proposal(
        "ghsa-gxr4-xjj5-5px2", component="jquery", version="3.4.1", advisories=ADVISORIES
    )
    assert status == LeadStatus.VERIFIED.value
    assert advisory is not None


# -- what lands in the state ------------------------------------------------ #


def test_a_verified_proposal_becomes_a_match_with_its_source():
    state = make_state(version("jquery", "3.4.1"))
    host = state.hosts["www.example.com"]
    status = cve_mod.apply_proposal(
        state,
        host=host,
        component="jquery",
        version=host.versions[0],
        proposed_id="CVE-2020-11022",
        proposed_component="jquery",
        advisories=ADVISORIES,
        model="test-model",
    )
    assert status == LeadStatus.VERIFIED.value
    assert host.advisory_leads == []
    match = next(m for m in host.cves if m.cve_id == "CVE-2020-11022")
    assert match.origin == "model_verified"
    assert match.advisory_url.startswith("https://")
    assert match.confidence is not Confidence.CONFIRMED
    assert "nothing was tested" in match.note


def test_an_unverified_proposal_is_a_lead_and_never_a_match():
    state = make_state(version("jquery", "3.4.1"))
    host = state.hosts["www.example.com"]
    status = cve_mod.apply_proposal(
        state,
        host=host,
        component="jquery",
        version=host.versions[0],
        proposed_id="CVE-2019-99999",
        proposed_component="jquery",
        advisories=ADVISORIES,
        model="test-model",
    )
    assert status == LeadStatus.UNVERIFIED.value
    assert host.cves == []
    lead = host.advisory_leads[0]
    assert lead.status is LeadStatus.UNVERIFIED
    assert lead.model == "test-model"
    assert lead.proposed_id == "CVE-2019-99999"
    assert "does not contain this identifier" in lead.reason


def test_a_rejected_proposal_is_kept_as_a_lead_with_its_reason():
    state = make_state(version("jquery", "3.4.1"))
    host = state.hosts["www.example.com"]
    cve_mod.apply_proposal(
        state,
        host=host,
        component="jquery",
        version=host.versions[0],
        proposed_id="CVE-2021-41773",
        proposed_component="apache",
        advisories=ADVISORIES,
        model="test-model",
    )
    assert host.cves == []
    assert host.advisory_leads[0].status is LeadStatus.REJECTED


def test_the_same_advisory_is_not_added_twice():
    state = make_state(version("jquery", "3.4.1"))
    host = state.hosts["www.example.com"]
    host.cves = cve_mod.match_versions(host.versions, ADVISORIES, host=host.host)
    before = len(host.cves)
    cve_mod.apply_proposal(
        state,
        host=host,
        component="jquery",
        version=host.versions[0],
        proposed_id="CVE-2020-11022",
        proposed_component="jquery",
        advisories=ADVISORIES,
        model="test-model",
    )
    assert len(host.cves) == before


def test_a_naming_gap_is_the_one_thing_the_model_can_bridge():
    """`jq-lib` is unknown to the table; `jquery` is not. That is the bridge."""
    status, advisory, _rng, _reason = cve_mod.verify_proposal(
        "CVE-2020-11022",
        component="jq-lib",
        version="3.4.1",
        proposed_component="jquery",
        advisories=ADVISORIES,
    )
    assert status == LeadStatus.VERIFIED.value
    assert advisory is not None and advisory.component == "jquery"


# -- who is allowed to be asked --------------------------------------------- #


def test_a_version_the_model_inferred_is_never_asked_about():
    """Checking one model answer against another proves nothing."""
    state = make_state(
        version("jquery", "3.4.1", source=VersionSource.AI_INFERRED),
        version("lodash", "4.17.11"),
    )
    candidates = cve_mod.proposal_candidates(state, ADVISORIES)
    names = [v.name for _host, v in candidates]
    assert "jquery" not in names
    assert "lodash" in names


def test_a_component_the_table_already_matched_is_not_asked_about():
    state = make_state(version("jquery", "3.4.1"))
    host = state.hosts["www.example.com"]
    host.cves = cve_mod.match_versions(host.versions, ADVISORIES, host=host.host)
    assert host.cves
    assert cve_mod.proposal_candidates(state, ADVISORIES) == []


def test_a_version_with_no_string_is_not_asked_about():
    state = make_state(version("mystery", ""))
    assert cve_mod.proposal_candidates(state, ADVISORIES) == []


# -- the report ------------------------------------------------------------- #


def test_the_report_gives_leads_their_own_section_and_never_the_table():
    state = make_state(version("jquery", "3.4.1"), version("jq-lib", "3.4.0"))
    host = state.hosts["www.example.com"]
    for item in host.versions:
        cve_mod.apply_proposal(
            state,
            host=host,
            component=item.name,
            version=item,
            proposed_id="CVE-2019-99999" if item.name == "jquery" else "CVE-2020-11022",
            proposed_component="jquery",
            advisories=ADVISORIES,
            model="test-model",
        )
    payload = build_payload(state)
    markdown = render_markdown(state, payload)

    assert "### Items needing confirmation - proposed by the model" in markdown
    assert "`CVE-2019-99999`" in markdown
    assert "come from the model" in markdown
    # the unverified id is not a match anywhere in the payload
    matches = [m["cve_id"] for h in payload["hosts"] for m in h["cves"]]
    assert "CVE-2019-99999" not in matches
    # the verified one is, and it says where it came from
    origins = {m["cve_id"]: m["origin"] for h in payload["hosts"] for m in h["cves"]}
    assert origins.get("CVE-2020-11022") == "model_verified"
    assert payload["totals"]["advisory_leads"] == 1
    # and the table column names the model as the source of that row
    assert "model + verified" in markdown


def test_a_run_with_no_leads_says_nothing_about_leads():
    state = make_state(version("jquery", "3.4.1"))
    state.hosts["www.example.com"].cves = cve_mod.match_versions(
        state.hosts["www.example.com"].versions, ADVISORIES, host="www.example.com"
    )
    payload = build_payload(state)
    assert payload["totals"]["advisory_leads"] == 0


# -- cost ------------------------------------------------------------------- #


def test_the_advisory_quota_stays_inside_the_call_cap():
    # The model no longer proposes advisories at all (senior review):
    # there is no ADVISORY_LEAD quota, and the worst case dropped from
    # 54 to 44 planned calls (the retired version-inference and
    # correlate quotas went with it). The table / searchsploit lookup
    # that replaced it costs no model calls.
    assert DecisionKind.ADVISORY_LEAD not in QUOTAS
    assert DecisionKind.VERSION_INFERENCE not in QUOTAS
    assert DecisionKind.CORRELATE not in QUOTAS
    assert worst_case_calls() == 48
    assert worst_case_calls() <= 60
