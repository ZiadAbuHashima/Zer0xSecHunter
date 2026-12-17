import json
from datetime import date

import pytest

from zer0x.report import (
    NO_EXPLANATION,
    build_payload,
    render_markdown,
    write_report,
)
from zer0x.state import (
    AssetState,
    Authorization,
    ComponentVersion,
    Confidence,
    CveMatch,
    Endpoint,
    DiscoveryMethod,
    Finding,
    Host,
    HttpFingerprint,
    IndicatorClass,
    PipelineStage,
    PortFinding,
    RiskBand,
    RiskFactor,
    RiskScore,
    RunState,
    ScanProfile,
    Secret,
    SecretKind,
    StageRun,
    StageStatus,
    TargetScope,
    VersionSource,
)


def make_state() -> RunState:
    state = RunState(
        authorization=Authorization(
            program="HackerOne: fixture",
            authorized_by="program owner",
            scope_text="*.example.com",
            issued_on=date(2026, 12, 1),
        ),
        scope=TargetScope(apex="example.com"),
        profile=ScanProfile(),
    )
    host = Host(
        host="app.example.com",
        state=AssetState.ALIVE,
        state_reason="HTTP 200",
        kind="login_page",
        http=HttpFingerprint(url="https://app.example.com", status_code=200, title="Console"),
        ports=[PortFinding(port=443), PortFinding(port=8443)],
        versions=[
            ComponentVersion(
                name="jquery", version="3.4.1", source=VersionSource.FILENAME, evidence_ref="jquery-3.4.1.min.js"
            )
        ],
        cves=[
            CveMatch(
                cve_id="CVE-2020-11022",
                component="jquery",
                version="3.4.1",
                version_source=VersionSource.FILENAME,
                severity="medium",
                summary="XSS in htmlPrefilter",
                advisory_url="https://osv.dev/vulnerability/GHSA-gxr4-xjj5-5px2",
                matched_range=">=1.12.0, <3.5.0",
            )
        ],
        risk=RiskScore(
            total=42,
            band=RiskBand.MEDIUM,
            factors=[RiskFactor(name="kind", points=6, reason="a login page is exposed")],
        ),
    )
    state.hosts["app.example.com"] = host
    state.hosts["silent.example.com"] = Host(
        host="silent.example.com", state=AssetState.FILTERED, state_reason="no HTTP answer"
    )
    state.secrets.append(
        Secret(
            host="app.example.com",
            file="app.js",
            line=4,
            kind=SecretKind.API_KEY,
            pattern="generic_assignment",
            value="a8f5f167f44f4964e6c998dee827110c",
            confidence=Confidence.INFERRED,
        )
    )
    state.endpoints["GET /api/v1/users"] = Endpoint(
        key="GET /api/v1/users",
        host="app.example.com",
        discovery=DiscoveryMethod.OPENAPI,
        auth="none",
        response_shape={"status": "200"},
    )
    state.findings.append(
        Finding(
            id="fnd_aaaaaaaaaaaa",
            host="app.example.com",
            category="unauthenticated_endpoint",
            confidence=Confidence.INFERRED,
            indicator_classes=[IndicatorClass.HTTP],
            evidence=["GET /api/v1/users -> 200"],
            note="answered without authentication",
            explanation="This endpoint returns data without a token.",
            explanation_source="ai",
        )
    )
    state.findings.append(
        Finding(
            id="fnd_bbbbbbbbbbbb",
            host="app.example.com",
            category="cve_candidate",
            confidence=Confidence.INFERRED,
            indicator_classes=[IndicatorClass.CONTENT, IndicatorClass.EXTERNAL],
            evidence=["1 advisory match across 1 component"],
            note="candidate only",
        )
    )
    state.stage_runs.append(
        StageRun(
            stage=PipelineStage.CRAWL,
            status=StageStatus.DONE,
            count=6,
            notes=["katana is not installed: the crawl used the built-in bounded crawler"],
        )
    )
    state.tool_paths[PipelineStage.CRAWL.value] = "builtin"
    state.ai_model = "gemini-test"
    state.ai_used = True
    state.advisory_source = "osv.dev fetched 2026-12-10"
    return state


def test_the_payload_is_built_from_state_only():
    state = make_state()
    payload = build_payload(state)
    assert payload["target"]["apex"] == "example.com"
    assert payload["totals"]["answering"] == 1
    assert payload["totals"]["silent"] == 1
    assert payload["totals"]["cve_candidates"] == 1
    assert payload["hosts"][0]["risk"]["total"] == 42
    assert payload["silent"][0]["state"] == "filtered"


def test_a_fact_that_is_not_in_the_state_is_not_in_the_report():
    state = make_state()
    markdown = render_markdown(state)
    assert "app.example.com" in markdown
    assert "not-in-state.example.com" not in markdown


def test_the_model_section_is_separate_and_says_it_is_not_evidence():
    markdown = render_markdown(make_state())
    section = markdown.split("## 8.")[1]
    assert "not evidence" in section
    assert "gemini-test" in section
    assert "fnd_aaaaaaaaaaaa" in section
    # and the prose sits only there, never inside a finding's evidence block
    findings_section = markdown.split("## 4.")[1].split("## 5.")[0]
    assert "returns data" not in findings_section


def test_a_finding_without_an_explanation_says_so_instead_of_vanishing():
    state = make_state()
    for finding in state.findings:
        finding.explanation = ""
        finding.explanation_source = ""
    markdown = render_markdown(state)
    assert NO_EXPLANATION in markdown


def test_each_finding_carries_its_evidence_state_and_source():
    markdown = render_markdown(make_state())
    findings_section = markdown.split("## 4.")[1].split("## 5.")[0]
    assert "inferred" in findings_section
    assert "GET /api/v1/users -> 200" in findings_section
    assert "answered without authentication" in findings_section


def test_a_candidate_is_never_printed_as_confirmed():
    payload = build_payload(make_state())
    candidate = [f for f in payload["findings"] if f["category"] == "cve_candidate"][0]
    assert candidate["confidence"] == "inferred"


def test_the_secret_value_is_visible_by_default_with_warning():
    markdown = render_markdown(make_state(), build_payload(make_state()))
    assert "a8f5f167f44f4964e6c998dee827110c" in markdown
    assert "contains full secret values" in markdown


def test_the_secret_value_is_masked_only_when_opted_in():
    markdown = render_markdown(make_state(), build_payload(make_state(), mask_secrets=True))
    assert "a8f5f167f44f4964e6c998dee827110c" not in markdown
    assert "a8f5…110c" in markdown


def test_the_coverage_section_names_the_path_and_the_notes():
    markdown = render_markdown(make_state())
    coverage = markdown.split("## 2.")[1].split("## 3.")[0]
    assert "builtin" in coverage
    assert "katana is not installed" in coverage


def test_the_silent_host_is_listed_and_kept_out_of_the_body():
    markdown = render_markdown(make_state())
    body = markdown.split("## 3.")[1].split("## 4.")[0]
    assert "silent.example.com" not in body
    coverage = markdown.split("## 2.")[1].split("## 3.")[0]
    assert "silent.example.com" in coverage


def test_the_advisory_section_carries_the_range_and_the_source():
    markdown = render_markdown(make_state())
    section = markdown.split("## 6.")[1].split("## 7.")[0]
    assert "CVE-2020-11022" in section
    assert ">=1.12.0, <3.5.0" in section
    assert "osv.dev" in section


def test_both_files_are_written(tmp_path):
    state = make_state()
    md_path, json_path = write_report(state, tmp_path)
    assert md_path.exists() and json_path.exists()
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["run_id"] == state.run_id
    assert md_path.read_text(encoding="utf-8").startswith("# Zer0xSecHunter report")
