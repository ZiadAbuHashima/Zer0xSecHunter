"""End to end: a complete run against the fixture must produce a complete report.

This is the test that decides whether the pipeline is done. Everything else in
the suite checks one rule; this one checks that the rules, the stages, the tool
fallbacks, the model client and the report writer work together on a target that
is really listening on a socket.

It is slower than the rest (a real server, real requests, ~10s), and it is the
one test that would catch "works in unit tests, not in a real run".
"""

import json

import pytest

from zer0x.fixture import FIXTURE_SECRETS
from zer0x.selftest import run_self_test


@pytest.fixture(scope="module")
def result(tmp_path_factory):
    return run_self_test(tmp_path_factory.mktemp("e2e"))


def test_the_run_finishes_and_writes_both_files(result):
    assert result.report_path.exists()
    assert result.payload_path.exists()
    assert result.report_path.stat().st_size > 2000


def test_every_stage_ran_and_reached_done(result):
    payload = json.loads(result.payload_path.read_text(encoding="utf-8"))
    stages = {s["stage"]: s for s in payload["coverage"]["stages"]}
    assert len(stages) == 11
    # Every stage that finished says so; the report stage is the one writing the
    # file, so it is listed as running at the moment it is read.
    assert stages["report"]["status"] == "running"
    for name, stage in stages.items():
        if name != "report":
            assert stage["status"] == "done", stage


def test_the_fixture_host_answered_and_was_analysed(result):
    payload = json.loads(result.payload_path.read_text(encoding="utf-8"))
    totals = payload["totals"]
    assert totals["hosts"] == 1
    assert totals["answering"] == 1
    assert totals["pages"] >= 3
    assert totals["js_assets"] == 4  # app + framework + seeded admin + jquery
    assert totals["endpoints"] >= 3, "the spec and the page both list endpoints"


def test_the_secrets_in_the_bundle_were_found_visible(result):
    # Operator rule: secret values are shown IN FULL by default so each
    # candidate can be judged real-or-garbage at once; the report warns
    # it must not be shared. Masking is opt-in (--mask-secrets).
    payload = json.loads(result.payload_path.read_text(encoding="utf-8"))
    values = {s["value"] for s in payload["secrets"]}
    assert FIXTURE_SECRETS["connection"] in values
    assert FIXTURE_SECRETS["bearer"] in values
    assert payload["secret_values_visible"] is True
    assert "contains full secret values" in result.report_path.read_text(encoding="utf-8")
    assert payload["totals"]["secrets"] >= 3


def test_the_old_jquery_produced_advisory_candidates(result):
    payload = json.loads(result.payload_path.read_text(encoding="utf-8"))
    assert payload["totals"]["cve_candidates"] >= 1
    jquery = [
        m for host in payload["hosts"] for m in host["cves"] if m["component"] == "jquery"
    ]
    assert jquery
    from_table = [m for m in jquery if m["origin"] == "table"]
    assert from_table and all(m["version_source"] == "filename" for m in from_table)
    assert all(m["confidence"] != "confirmed" for m in jquery)


def test_the_host_was_scored_with_its_reasons(result):
    payload = json.loads(result.payload_path.read_text(encoding="utf-8"))
    risk = payload["hosts"][0]["risk"]
    assert risk["total"] > 0
    assert risk["factors"]
    assert all(f["reason"] for f in risk["factors"])


def test_every_finding_carries_a_confidence_and_a_source(result):
    payload = json.loads(result.payload_path.read_text(encoding="utf-8"))
    assert payload["findings"]
    for finding in payload["findings"]:
        # UNKNOWN is allowed only for a demoted finding: a secret the model
        # called a placeholder is kept at unknown confidence for a human
        # to check, never deleted — see secret_possible_placeholder.
        assert finding["confidence"] in {"confirmed", "inferred", "unknown"}, finding
        if finding["confidence"] == "unknown":
            assert finding["category"] == "secret_possible_placeholder", finding
        assert finding["evidence"], finding["id"]
        assert finding["classes"]


def test_the_report_contains_the_sections_it_promises(result):
    markdown = result.report_path.read_text(encoding="utf-8")
    for heading in ("## 1.", "## 2.", "## 3.", "## 4.", "## 5.", "## 6.", "## 7.", "## 8.", "## 9."):
        assert heading in markdown


def test_the_model_wrote_its_own_section_and_the_report_says_so(result):
    payload = json.loads(result.payload_path.read_text(encoding="utf-8"))
    markdown = result.report_path.read_text(encoding="utf-8")
    assert payload["coverage"]["ai_used"] is True
    assert payload["coverage"]["ai_model"] == "stub-model"
    section = markdown.split("## 8.")[1]
    assert "stub-model" in section
    assert "not evidence" in section
    explained = [f for f in payload["findings"] if f["explanation"]]
    assert explained, "the model's answers must reach the report"
    assert all(f["explanation_source"] == "ai" for f in explained)


def test_nothing_outside_loopback_was_touched(result):
    payload = json.loads(result.payload_path.read_text(encoding="utf-8"))
    assert all(host["host"].startswith("127.0.0.1") for host in payload["hosts"])
    assert all(s["host"].startswith("127.0.0.1") for s in payload["secrets"])
    assert payload["target"]["fixture_mode"] is True
    assert "Local self-test run" in result.report_path.read_text(encoding="utf-8")


def test_the_export_still_works_after_a_full_run(result):
    from zer0x.export import build_export

    payload = build_export(result.state)
    assert payload["summary"]["hosts"] == 1
    assert payload["summary"]["cve_candidates"] if "cve_candidates" in payload["summary"] else True


def test_deterministic_security_checks_classification(result):
    """Checks phase E2E: admin dictionary + weak CSP + exposed source
    map confirmed; enumeration/OTP VERIFY only; exposed files 404,
    other source maps 404, rate-limit headers and public key are
    positive controls; nothing invented on the clean parts."""
    payload = json.loads(result.payload_path.read_text(encoding="utf-8"))
    checks = {(c["kind"], c["status"]) for c in payload["security_checks"]}
    assert ("admin_dictionary_disclosure", "confirmed") in checks
    assert ("admin_login_public", "info") in checks
    assert ("admin_auth_required", "positive_control") in checks
    assert ("username_enumeration_surface", "verify") in checks
    assert ("otp_policy", "verify") in checks
    assert ("rate_limit_controls", "positive_control") in checks
    assert ("security_headers", "confirmed") in checks
    assert ("security_headers_present", "positive_control") in checks
    assert ("source_map_exposed", "confirmed") in checks
    assert ("source_map_absent", "positive_control") in checks
    assert ("exposed_file_absent", "positive_control") in checks
    assert not [c for c in payload["security_checks"]
                if c["kind"] == "exposed_file"]
    otp = next(c for c in payload["security_checks"]
               if c["kind"] == "otp_policy")
    assert otp["severity"] == "medium"  # 4-digit fallback signal
    assert payload["totals"]["public_site_keys"] == 1
    assert any(c["kind"] == "public_by_design_keys"
               for c in payload["positive_controls"])
    assert payload["checks_not_checked"] == []
    findings = {(f["category"], f["status"]) for f in payload["findings"]}
    assert ("admin_dictionary_disclosure", "confirmed") in findings
    assert ("weak_security_header", "confirmed") in findings
    assert ("source_map_exposed", "confirmed") in findings
    assert ("username_enumeration_surface", "verify") in findings
    assert ("otp_policy", "verify") in findings
    assert ("username_enumeration_surface", "confirmed") not in findings
    markdown = result.report_path.read_text(encoding="utf-8")
    for needle in ("### Confirmed findings", "### VERIFY items",
                   "### Positive controls observed",
                   "### Highlighted auth / admin / OTP endpoints",
                   "public by design", "unsafe-inline",
                   "Admin panel — Fixture"):
        assert needle in markdown, needle
    highlighted = {row["highlight"]
                   for row in payload["highlighted_endpoints"]}
    assert {"admin", "auth", "otp"} <= highlighted


def test_deeper_ai_analysis_e2e_bounded_calls(result):
    """v1.12: JS/API/parameter/scenario AI roles run on the fixture
    in exactly three new sent calls, produce VERIFY observations and
    one hypothesis, and never inflate findings."""
    payload = json.loads(result.payload_path.read_text(encoding="utf-8"))
    totals = payload["totals"]
    assert totals["js_review_candidates"] >= 3
    assert totals["ai_observations"] >= 10
    assert totals["attack_scenarios"] == 1
    assert totals["parameters_risky"] >= 4
    by_kind = payload["coverage"]["ai_usage_summary"]["by_kind"]
    assert by_kind["js_logic_review"] == 1
    assert by_kind["api_surface_review+parameter_risk"] == 1
    assert by_kind["scenario_correlation"] == 1
    observations = payload["ai_analysis"]["observations"]
    assert {o["kind"] for o in observations} == {"js_logic", "api_surface"}
    assert all(o["status"] in ("supported", "verify", "demoted")
               for o in observations)
    scenario = payload["ai_analysis"]["scenarios"][0]
    assert scenario["hypothesis"] is True
    assert scenario["evidence_refs"]
    risk_labels = {group["label"]
                   for group in payload["ai_analysis"]["parameter_risk_groups"]}
    assert {"object_id", "redirect_url", "amount_price"} <= risk_labels
    markdown = result.report_path.read_text(encoding="utf-8")
    for needle in ("### Parameter risk", "### AI observations",
                   "### Attack-surface scenarios", "hypothesis"):
        assert needle in markdown, needle
