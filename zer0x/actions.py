"""The closed set of actions, and which decision may produce which.

Widening what the AI decides must not widen what it can do. So the actions are
an enum that no model output can extend, and every decision kind declares the
subset it is allowed to return. An answer outside its subset is discarded, not
coerced: the run falls back to the deterministic path.

No action here spends a request on its own. Retries are executed by
`executor.Executor`, which counts them against the same budget and rate limiter
as the first attempt; skip and stop only ever remove work.
"""

from __future__ import annotations

from enum import Enum


class AiAction(str, Enum):
    # tool remedies
    RETRY_SAME = "retry_same"
    RETRY_PN = "retry_pn"
    RETRY_HEADLESS = "retry_headless"
    REDUCE_RATE = "reduce_rate"
    SKIP_HOST = "skip_host"
    STOP_TOOL = "stop_tool"
    # crawl depth
    CRAWL_DEEP = "crawl_deep"
    CRAWL_SHALLOW = "crawl_shallow"
    # result reality
    KEEP_RESULT = "keep_result"
    DROP_RESULT = "drop_result"
    # annotations, no side effect beyond a label
    TAG_HOST = "tag_host"
    GROUP_HOSTS = "group_hosts"
    EXPLAIN = "explain"
    # deeper analysis (v1.12): observations/hypotheses only. None of
    # these can create a finding, probe a target, or raise confidence;
    # deterministic evidence confirms/demotes them in apply_answer.
    RECORD_JS_OBSERVATION = "record_js_observation"
    RECORD_API_OBSERVATION = "record_api_observation"
    CLASSIFY_PARAMETER = "classify_parameter"
    RECORD_SCENARIO = "record_scenario"
    NO_OBSERVATION = "no_observation"
    # versions read out of a bundle
    RECORD_VERSION = "record_version"
    # an advisory the model proposes, which the table then has to confirm
    PROPOSE_ADVISORY = "propose_advisory"


class DecisionKind(str, Enum):
    HOST_KIND = "host_kind"
    TOOL_REMEDY = "tool_remedy"
    RESULT_REALITY = "result_reality"
    DEEP_CRAWL = "deep_crawl"
    EXPLAIN = "explain"  # opt-in only (--explain); off by default
    SECRET_TRIAGE = "secret_triage"        # is this string in a bundle sensitive?
    # Deeper, strictly bounded analysis (v1.12). Each kind is planned
    # at most once per run (see ai.QUOTAS): JS logic snippets, API
    # surface proposals, ambiguous-parameter classification, and one
    # attack-surface scenario hypothesis. Deterministic rules run
    # first; these only see the ambiguous/high-value residue.
    JS_LOGIC_REVIEW = "js_logic_review"
    API_SURFACE_REVIEW = "api_surface_review"
    PARAMETER_RISK = "parameter_risk"
    SCENARIO_CORRELATION = "scenario_correlation"
    # Retired (senior review, v1.4) — kept as enum members so old run.db rows
    # and cached answers still parse, but with no allowed actions: nothing
    # may be asked or applied under them any more. Versions are extracted
    # deterministically, CVEs come from the local table / searchsploit,
    # and grouping is deterministic only.
    CORRELATE = "correlate"
    VERSION_INFERENCE = "version_inference"  # which version is this component?
    ADVISORY_LEAD = "advisory_lead"        # which advisories might this version have?


class HostKind(str, Enum):
    ADMIN_PANEL = "admin_panel"
    LOGIN = "login_page"
    API_DOCS = "api_docs"
    PARKED = "parked"
    APPLICATION = "application"
    UNKNOWN = "unknown"


ALLOWED: dict[DecisionKind, frozenset[AiAction]] = {
    DecisionKind.HOST_KIND: frozenset({AiAction.TAG_HOST}),
    DecisionKind.TOOL_REMEDY: frozenset(
        {
            AiAction.RETRY_SAME,
            AiAction.RETRY_PN,
            AiAction.RETRY_HEADLESS,
            AiAction.REDUCE_RATE,
            AiAction.SKIP_HOST,
            AiAction.STOP_TOOL,
        }
    ),
    DecisionKind.RESULT_REALITY: frozenset({AiAction.KEEP_RESULT, AiAction.DROP_RESULT}),
    DecisionKind.DEEP_CRAWL: frozenset({AiAction.CRAWL_DEEP, AiAction.CRAWL_SHALLOW}),
    DecisionKind.EXPLAIN: frozenset({AiAction.EXPLAIN}),
    DecisionKind.SECRET_TRIAGE: frozenset({AiAction.KEEP_RESULT, AiAction.DROP_RESULT}),
    DecisionKind.JS_LOGIC_REVIEW: frozenset(
        {AiAction.RECORD_JS_OBSERVATION, AiAction.NO_OBSERVATION}),
    DecisionKind.API_SURFACE_REVIEW: frozenset(
        {AiAction.RECORD_API_OBSERVATION, AiAction.NO_OBSERVATION}),
    DecisionKind.PARAMETER_RISK: frozenset(
        {AiAction.CLASSIFY_PARAMETER, AiAction.NO_OBSERVATION}),
    DecisionKind.SCENARIO_CORRELATION: frozenset(
        {AiAction.RECORD_SCENARIO, AiAction.NO_OBSERVATION}),
    # Retired kinds: no actions. `is_allowed` refuses every answer for them.
    DecisionKind.CORRELATE: frozenset(),
    DecisionKind.VERSION_INFERENCE: frozenset(),
    DecisionKind.ADVISORY_LEAD: frozenset(),
}


def actions_for(kind: DecisionKind) -> frozenset[AiAction]:
    return ALLOWED[kind]


def is_allowed(kind: DecisionKind, action: AiAction) -> bool:
    return action in ALLOWED[kind]


class ActionRefused(RuntimeError):
    """An answer tried to leave its decision's action set."""

    def __init__(self, kind: DecisionKind, action: str) -> None:
        super().__init__(f"{kind.value}: action {action!r} is not in the closed set for this decision")
        self.kind = kind
        self.action = action
