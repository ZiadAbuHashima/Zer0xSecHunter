import json
from pathlib import Path

import pytest

from zer0x.cve import (
    Advisory,
    VersionRange,
    compare,
    correlate,
    import_feed,
    load,
    match_versions,
    normalize_component,
    parse_version,
)
from zer0x.state import (
    ComponentVersion,
    Confidence,
    CveMatch,
    Host,
    RunState,
    VersionSource,
    Authorization,
    TargetScope,
)
from datetime import date


def version(name, value, source=VersionSource.MANIFEST):
    return ComponentVersion(name=name, version=value, source=source)


# -- comparison ------------------------------------------------------------- #


def test_a_letter_suffix_sorts_above_the_bare_version():
    # OpenSSL's own scheme: 1.0.1g is a fix for 1.0.1f, and 1.0.1 is the first.
    assert compare("1.0.1g", "1.0.1") == 1
    assert compare("1.0.1f", "1.0.1g") == -1


def test_a_minor_bump_is_not_a_string_comparison():
    assert compare("1.20.1", "1.21.0") == -1
    assert compare("1.9.0", "1.10.0") == -1


def test_a_prerelease_is_compared_as_its_release():
    assert compare("18.2.0-canary.1", "18.2.0") == 0


def test_a_non_version_is_not_compared():
    assert parse_version("latest") is None
    assert compare("latest", "1.0.0") is None


# -- ranges ----------------------------------------------------------------- #


def test_a_half_open_range_excludes_the_fix():
    rng = VersionRange(introduced="1.0.0", fixed="3.5.0")
    assert rng.contains("3.4.1")
    assert not rng.contains("3.5.0")
    assert not rng.contains("0.9.9")


def test_a_last_affected_range_includes_its_bound():
    rng = VersionRange(introduced="0", last_affected="4.17.11")
    assert rng.contains("4.17.11")
    assert not rng.contains("4.17.12")


def test_a_range_with_no_lower_bound_covers_everything_below_the_fix():
    assert VersionRange(fixed="2.0.0").contains("0.0.1")


# -- matching --------------------------------------------------------------- #


def test_an_old_jquery_matches_and_a_new_one_does_not():
    advisories, label = load()
    assert advisories and "osv" in label
    old = match_versions([version("jquery", "3.4.1")], advisories, host="h")
    assert old, "jquery 3.4.1 must match something"
    assert all(m.version_source is VersionSource.MANIFEST for m in old)
    new = match_versions([version("jquery", "3.7.1")], advisories, host="h")
    assert new == []


def test_a_component_without_an_advisory_matches_nothing():
    advisories, _ = load()
    assert match_versions([version("fixturecms", "2.1")], advisories, host="h") == []


def test_the_same_match_is_not_reported_twice():
    advisories, _ = load()
    matches = match_versions(
        [version("jquery", "3.4.1"), version("jquery", "3.4.1")], advisories, host="h"
    )
    keys = [(m.cve_id, m.component, m.version) for m in matches]
    assert len(keys) == len(set(keys))


def test_a_version_the_ai_inferred_produces_only_a_weak_match():
    advisories, _ = load()
    matches = match_versions(
        [version("jquery", "3.4.1", source=VersionSource.AI_INFERRED)], advisories, host="h"
    )
    assert matches
    assert all(m.confidence is Confidence.UNKNOWN for m in matches)
    assert "weakest evidence" in matches[0].note


def test_an_ai_version_can_never_be_a_confirmed_match():
    with pytest.raises(ValueError):
        CveMatch(
            cve_id="CVE-1",
            component="jquery",
            version="3.4.1",
            version_source=VersionSource.AI_INFERRED,
            confidence=Confidence.CONFIRMED,
        )


def test_a_header_version_still_does_not_confirm_a_vulnerability():
    advisories, _ = load()
    matches = match_versions(
        [version("nginx", "1.18.0", source=VersionSource.HEADER)], advisories, host="h"
    )
    assert matches and matches[0].cve_id == "CVE-2021-23017"
    assert matches[0].confidence is not Confidence.CONFIRMED
    assert "nothing was tested" in matches[0].note


def test_a_fixed_nginx_version_does_not_match():
    advisories, _ = load()
    assert match_versions(
        [version("nginx", "1.20.1", source=VersionSource.HEADER)], advisories, host="h"
    ) == []


# -- names ------------------------------------------------------------------ #


def test_component_aliases_map_onto_advisory_names():
    assert normalize_component("jQuery") == "jquery"
    assert normalize_component("vue.js") == "vue"
    assert normalize_component("Apache HTTPD") == "apache"
    assert normalize_component("react-dom") == "react"


# -- state ------------------------------------------------------------------ #


def test_correlate_fills_hosts_and_skips_the_ones_without_versions():
    state = RunState(
        authorization=Authorization(program="p", scope_text="s", issued_on=date(2026, 1, 1)),
        scope=TargetScope(apex="example.com"),
    )
    state.hosts["a.example.com"] = Host(
        host="a.example.com", versions=[version("jquery", "3.4.1")]
    )
    state.hosts["b.example.com"] = Host(host="b.example.com")
    total = correlate(state)
    assert total == len(state.hosts["a.example.com"].cves)
    assert total > 0
    assert state.hosts["b.example.com"].cves == []


# -- feed import ------------------------------------------------------------ #


def test_an_osv_export_can_be_imported_from_disk(tmp_path):
    payload = {
        "vulns": [
            {
                "id": "GHSA-test",
                "aliases": ["CVE-2020-0001"],
                "summary": "test",
                "database_specific": {"severity": "HIGH"},
                "affected": [
                    {
                        "package": {"name": "jquery", "ecosystem": "npm"},
                        "ranges": [
                            {
                                "type": "SEMVER",
                                "events": [{"introduced": "0"}, {"fixed": "3.5.0"}],
                            }
                        ],
                    }
                ],
            }
        ]
    }
    path = Path(tmp_path) / "feed.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    advisories = import_feed(path)
    assert len(advisories) == 1
    assert advisories[0].cve == "CVE-2020-0001"
    assert advisories[0].ranges[0].contains("3.4.1")
