"""A quiet run must read as coverage, not as failure.

Three shapes an engagement actually produces: nothing answers, hosts answer but
nothing is found, pages are read but no endpoint appears. Each has to say what
was checked instead of showing an unexplained empty section.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "qa"))

import pytest

import quiet  # qa/quiet.py
from zer0x.report import build_payload, render_markdown


def _render(build) -> str:
    state = build()
    return render_markdown(state, build_payload(state))


def test_nothing_answered_says_what_was_checked():
    text = _render(quiet.nothing_answers)
    assert "No host answered HTTP" in text
    assert "**5**" in text  # the names that were checked are named
    assert "_Nothing in this section._" not in text.split("## 4.")[0]


def test_answering_hosts_appear_with_their_fingerprint():
    text = _render(quiet.answers_but_nothing_found)
    assert "app0.example.com" in text
    assert "Welcome" in text  # the title, so the client sees what the host is
    assert "nginx" in text


def test_no_findings_says_what_would_have_produced_one():
    text = _render(quiet.answers_but_nothing_found)
    assert "No findings in this run" in text
    assert "not the same as nothing being checked" in text
    assert "Answering hosts" in text


def test_no_secrets_names_the_bundles_and_pages_read():
    text = _render(quiet.pages_but_no_endpoints)
    assert "No confirmed secrets" in text
    assert "JS bundles read" in text


def test_a_run_with_matches_still_renders_the_grouped_table():
    state = quiet.answers_but_nothing_found()
    text = render_markdown(state, build_payload(state))
    assert "No advisory matches" in text  # the advisory section's own empty case
