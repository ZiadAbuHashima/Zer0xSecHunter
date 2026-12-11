"""Twelve matches must not read as twelve vulnerabilities.

The report groups advisory matches by component and version, keeps every
individual advisory under its group with its own link, and says plainly when a
run found none - a quiet target is not a broken run.
"""

from __future__ import annotations

from zer0x.report import _advisory_section


def _match(cve, component, version, severity, source="table"):
    return {
        "cve_id": cve, "component": component, "version": version,
        "version_source": "header", "severity": severity,
        "matched_range": "<9.9.9", "advisory_url": f"https://nvd.nist.gov/vuln/detail/{cve}",
        "summary": f"{cve} summary", "origin": source,
    }


def _payload(hosts):
    return {"hosts": hosts}


def test_matches_are_grouped_by_component_and_version():
    payload = _payload([
        {"host": "a.example.com", "cves": [
            _match("CVE-1", "nginx", "1.18.0", "high"),
            _match("CVE-2", "nginx", "1.18.0", "medium"),
        ]},
        {"host": "b.example.com", "cves": [_match("CVE-3", "jquery", "1.8.3", "critical")]},
    ])
    text = "\n".join(_advisory_section(payload))
    assert "**3** advisory match" in text
    assert "**2** component/version" in text
    assert "**2** host" in text
    assert "### nginx 1.18.0" in text
    assert "### jquery 1.8.3" in text
    # every advisory keeps its own link
    for cve in ("CVE-1", "CVE-2", "CVE-3"):
        assert f"https://nvd.nist.gov/vuln/detail/{cve}" in text
    # the group count is stated, not implied
    assert "Matches: **2**" in text


def test_the_worst_severity_leads_the_group_order():
    payload = _payload([
        {"host": "a", "cves": [_match("CVE-LOW", "lib", "1.0", "low")]},
        {"host": "a", "cves": [_match("CVE-CRIT", "other", "2.0", "critical")]},
    ])
    text = "\n".join(_advisory_section(payload))
    assert text.index("### other 2.0") < text.index("### lib 1.0")


def test_a_run_with_no_matches_says_so_without_reading_as_failure():
    text = "\n".join(_advisory_section(_payload([{"host": "a", "cves": []}])))
    assert "No advisory matches" in text
    assert "does not mean the target is clean" in text
