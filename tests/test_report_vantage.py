"""Three things the report must not leave the reader to guess.

  * whether the model was used, and whether any decision fell back to rules
  * that `filtered` is one vantage point, not a verdict on the host
  * the date the advisory data was fetched, and whether it has gone stale

Each of these is the difference between a report a client can rely on and one
that quietly overclaims.
"""

from __future__ import annotations

from tests.test_report import make_state
from zer0x.state import AssetState

from zer0x.report import ADVISORY_STALE_DAYS, advisory_freshness, build_payload, render_markdown


def _render(state) -> str:
    return render_markdown(state, build_payload(state))


def test_a_run_that_skipped_no_decisions_says_so_by_omission_not_by_noise():
    state = make_state()
    text = _render(state)
    assert "decisions not taken" not in text


def test_skipped_decisions_are_counted_and_named_at_the_top():
    state = make_state()
    from zer0x.state import SkippedDecision

    state.ai_errors = 3
    state.ai_error_reasons = ["explain: model error", "tool_remedy: model error (TimeoutError)"]
    state.skipped_decisions = [
        SkippedDecision(kind="explain", item=f"fnd_{n}", reason="model error") for n in range(3)
    ]
    head = _render(state).split("## 1.")[0]  # the header block, above section 1
    assert "decisions settled by rules: 3" in head
    assert "**3** model call(s) failed" in head
    assert "tool_remedy: model error (TimeoutError)" in head


def test_the_header_says_whether_the_model_was_used():
    state = make_state()
    state.ai_model = "gemini-3.5-flash-lite"
    state.ai_used = True
    head = _render(state).split("## 1.")[0]
    assert "gemini-3.5-flash-lite" in head
    assert "used in this run: yes" in head


def test_a_run_without_a_model_says_no_in_the_header():
    state = make_state()
    state.ai_model = ""
    state.ai_used = False
    head = _render(state).split("## 1.")[0]
    assert "not configured" in head
    assert "used in this run: no" in head


def test_a_filtered_host_is_reported_as_a_vantage_point_not_as_down():
    state = make_state()
    state.hosts["app.example.com"].state = AssetState.FILTERED
    state.hosts["app.example.com"].state_reason = "no answer on 80/443"
    text = _render(state)
    assert "no answer to this measuring host" in text
    assert "not that the name does not exist" in text


def test_the_report_states_the_measurement_came_from_one_machine():
    state = make_state()
    state.hosts["app.example.com"].state = AssetState.FILTERED
    assert "done from one host" in _render(state)


def test_the_advisory_snapshot_date_is_in_the_summary_not_only_the_appendix():
    state = make_state()
    state.advisory_source = "osv.dev (npm) + server advisories fetched 2026-12-10"
    summary = _render(state).split("## 2.")[0]
    assert "2026-12-10" in summary


def test_an_old_snapshot_is_flagged_in_the_summary():
    state = make_state()
    state.advisory_source = "osv.dev fetched 2020-01-01"
    summary = _render(state).split("## 2.")[0]
    assert "2020-01-01" in summary
    assert "review before relying" in summary


def test_a_month_old_snapshot_is_flagged_and_a_fortnight_is_not():
    _, fresh = advisory_freshness("osv.dev fetched 2026-11-26", "2026-12-10T00:00:00+00:00")
    _, old = advisory_freshness("osv.dev fetched 2026-10-20", "2026-12-10T00:00:00+00:00")
    assert fresh is not None and fresh < ADVISORY_STALE_DAYS
    assert old is not None and old > ADVISORY_STALE_DAYS


def test_a_fresh_snapshot_is_not_flagged():
    fetched, age = advisory_freshness("osv.dev fetched 2026-12-01", "2026-12-10T00:00:00+00:00")
    assert fetched == "2026-12-01"
    assert age == 9
    assert age < ADVISORY_STALE_DAYS


def test_a_source_with_no_date_says_nothing_instead_of_guessing():
    assert advisory_freshness("osv.dev", "2026-12-10T00:00:00+00:00") == ("", None)
    state = make_state()
    state.advisory_source = "osv.dev"
    assert "advisory data dated" not in _render(state)


# --------------------------------------------------------------------------- #
# the counter has to reach the state from both places that skip a decision
# --------------------------------------------------------------------------- #

def test_the_runner_hands_the_run_state_to_the_executor(tmp_path):
    from zer0x.runner import build_context
    from zer0x.state import StateStore

    state = make_state()
    ctx = build_context(state=state, store=StateStore(tmp_path / "run.json"), workdir=tmp_path)
    assert ctx.executor.state is state


def test_a_remedy_the_model_could_not_answer_is_counted(tmp_path):
    from zer0x.executor import Executor
    from zer0x.interfaces import ToolResult

    class BrokenAi:
        def remedy(self, packet):
            raise TimeoutError("no answer")

        def price_remedy(self, packet):
            return 0

    state = make_state()
    executor = Executor(tools=None, limiter=None, budget=None, ai=BrokenAi(),
                        max_retries=1, headless_timeout_s=5, max_remedy_calls=2)
    executor.state = state
    result = ToolResult(argv=["httpx", "-l", "hosts.txt"], exit_code=2, stdout_path=str(tmp_path / "o"), stderr_tail="boom")
    executor._remedy(result, host="app.example.com", tool="httpx")
    assert state.ai_errors == 1
    assert state.ai_error_reasons == ["tool_remedy: model error (TimeoutError)"]


def test_a_skipped_decision_reaches_the_report_text(tmp_path):
    state = make_state()
    from zer0x.state import SkippedDecision

    state.ai_errors = 1
    state.ai_error_reasons = ["explain: model error (TimeoutError)"]
    state.skipped_decisions = [SkippedDecision(kind="explain", item="fnd_x", reason="model error")]
    head = _render(state).split("## 1.")[0]
    assert "**1** model call(s) failed" in head
    assert "explain: model error" in head


def test_a_model_that_raises_shows_up_as_skipped_decisions_end_to_end(tmp_path):
    """The whole path: decide() fails, the state records it, the report says it."""
    from zer0x.actions import DecisionKind
    from zer0x.decide import run_decisions
    from zer0x.runner import build_context
    from zer0x.state import StateStore

    class BrokenAi:
        def decide(self, request):
            raise TimeoutError("no answer")

        def price(self, request):
            return 0

        def price_request(self, request):
            return 0

    state = make_state()
    for host in state.hosts.values():
        host.kind = ""  # a host with a fingerprint and no kind is the question
    ctx = build_context(state=state, store=StateStore(tmp_path / "run.json"),
                        workdir=tmp_path, ai=BrokenAi())
    run_decisions(ctx, [DecisionKind.HOST_KIND], state=state)
    assert state.ai_errors >= 1
    assert state.ai_error_reasons and "TimeoutError" in state.ai_error_reasons[0]
    head = _render(state).split("## 1.")[0]
    assert "model call(s) failed" in head
