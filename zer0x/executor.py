"""Tool execution with a deterministic error table, and one narrow AI fallback.

Order is fixed:

  1. run the tool;
  2. if it failed, match stderr against the known-error table and take that
     remedy (deterministic, no model);
  3. only when nothing matches does the AI get asked, and its answer must be one
     of the six remedies in `actions.AiAction`;
  4. an answer outside the set, or no AI configured, means STOP_TOOL.

Every attempt - the first one and each retry - goes through the same limiter,
so a retry is never unpaced. There is no per-tool-attempt budget counter:
the budget here charges only AI remedy calls (take_ai in _remedy); stage
budgets (pages/probes/kiterunner) are charged by the stages themselves.
Retries per tool are capped
at `max_retries` (2, from the profile).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .actions import AiAction, DecisionKind, is_allowed
from .interfaces import BudgetExhausted, HostRateLimiter, ToolResult, ToolRunner


@dataclass(frozen=True)
class KnownError:
    name: str
    pattern: re.Pattern[str]
    remedy: AiAction
    note: str


#: Deterministic first: these are the errors we have actually seen tools emit.
KNOWN_ERRORS: tuple[KnownError, ...] = (
    KnownError("icmp_host_unreachable", re.compile(r"host seems? down|no response from host|icmp", re.I),
               AiAction.RETRY_PN, "ICMP filtered: retry with -Pn"),
    KnownError("dns_timeout", re.compile(r"could not resolve|dns lookup failed|no such host", re.I),
               AiAction.SKIP_HOST, "name did not resolve: skip this host"),
    KnownError("rate_limited", re.compile(r"429|too many requests|rate limit", re.I),
               AiAction.REDUCE_RATE, "rate limited: halve the rate and retry"),
    KnownError("tls_handshake", re.compile(r"tls handshake|certificate verify|x509", re.I),
               AiAction.RETRY_SAME, "TLS handshake failed: one clean retry"),
    # NOTE: no retry_headless remedy here. A browser attempt is
    # planned by the crawl stage under its per-host/run-wide cap;
    # an executor retry adding -headless would bypass that cap and
    # launch browsers on dead/challenged hosts until the VM froze.
    KnownError("challenge_page", re.compile(r"captcha|challenge|cf-ray|just a moment", re.I),
               AiAction.SKIP_HOST, "interstitial: skip host, headless only via crawl plan"),
    KnownError("binary_missing", re.compile(r"not found|no such file or directory|command not found", re.I),
               AiAction.STOP_TOOL, "the binary is not installed: stop this tool"),
    # A tool that just ate its whole timeout must not be retried at the
    # same timeout: that turned one hung binary into three hangs.
    KnownError("tool_timeout", re.compile(r"^timeout$", re.I),
               AiAction.STOP_TOOL, "tool timed out: stop it, fall back, do not retry the hang"),
)


def match_known_error(stderr: str) -> KnownError | None:
    for known in KNOWN_ERRORS:
        if known.pattern.search(stderr or ""):
            return known
    return None


@dataclass
class Attempt:
    argv: list[str]
    remedy: str
    exit_code: int = 0
    note: str = ""


@dataclass
class Executor:
    tools: ToolRunner
    limiter: HostRateLimiter | None = None
    budget: object | None = None
    ai: object | None = None            # something with .remedy(packet) -> str | None
    max_retries: int = 2
    attempts: list[Attempt] = field(default_factory=list)
    #: Kept for config compatibility. It no longer truncates a crawl:
    #: crawl passes timeout_s=None (no crawl time limit, operator
    #: rule) and that None is honoured for headless too.
    headless_timeout_s: float = 60.0
    #: `tool_remedy` quota, counted here because this is where the calls are made.
    max_remedy_calls: int = 10
    remedy_calls: int = 0
    #: Single-shot mode: no model call is made while a stage is running.
    #: An unknown tool error therefore ends the tool by rule instead of
    #: asking the model for a remedy; the decision is not re-asked later,
    #: because a remedy answers a failure while the tool is still running.
    single_shot: bool = False

    def run(self, argv: list[str], *, host: str, timeout_s: float | None = 120.0,
            progress_callback=None) -> ToolResult:
        current = list(argv)
        result: ToolResult | None = None
        for attempt in range(self.max_retries + 1):
            if self.limiter is not None and host:
                self.limiter.acquire(host)
            headless = "-hl" in current or "-headless" in current
            run_kwargs = {}
            if progress_callback is not None:
                try:
                    import inspect

                    if "progress_callback" in inspect.signature(
                            self.tools.run).parameters:
                        run_kwargs["progress_callback"] = progress_callback
                except (TypeError, ValueError):
                    pass
            result = self.tools.run(
                current,
                host=host,
                **run_kwargs,
                # No imposed clock on headless crawl: caller's
                # timeout (None for crawl) stands. An explicit
                # caller timeout is only ever lengthened to the
                # headless floor, never shortened.
                timeout_s=(None if timeout_s is None else
                           max(timeout_s, self.headless_timeout_s)
                           if headless else timeout_s),
            )
            self.attempts.append(Attempt(argv=list(current), remedy="first" if attempt == 0 else "", exit_code=result.exit_code))
            if result.exit_code == 0:
                return result
            if attempt == self.max_retries:
                return result
            remedy, note = self._remedy(result, host=host, tool=current[0])
            self.attempts[-1].remedy = remedy.value
            self.attempts[-1].note = note
            if remedy in (AiAction.SKIP_HOST, AiAction.STOP_TOOL):
                result.note = f"{remedy.value}: {note}"
                return result
            current = self._apply(remedy, current)
        return result  # pragma: no cover - loop always returns

    # -- remedies ------------------------------------------------------- #

    def _remedy(self, result: ToolResult, *, host: str, tool: str) -> tuple[AiAction, str]:
        if getattr(result, "truncated", False) or "output_cap" in str(result.note):
            # Retrying a tool we just stopped for flooding output would
            # flood again. Keep the partial result, record the cap.
            return AiAction.STOP_TOOL, "output cap reached: partial output kept, not retried"
        known = match_known_error(result.stderr_tail)
        if known is not None:
            return known.remedy, known.note
        if self.ai is None:
            return AiAction.STOP_TOOL, "unknown error and no AI configured"
        if self.single_shot:
            return AiAction.STOP_TOOL, (
                "single-shot mode: no AI remedy during a stage; "
                "unknown error stops the tool by rule"
            )
        if self.remedy_calls >= self.max_remedy_calls:
            return AiAction.STOP_TOOL, f"tool_remedy quota ({self.max_remedy_calls} calls) already used"
        packet = {
            "tool": tool,
            "host": host,
            "exit_code": result.exit_code,
            "stderr_tail": (result.stderr_tail or "")[:300],
        }
        if self.budget is not None:
            price = getattr(self.ai, "price_remedy", None)
            cost = int(price(packet)) if callable(price) else 0
            try:
                self.budget.take_ai(cost)
            except BudgetExhausted:
                return AiAction.STOP_TOOL, "ai budget exhausted: no remedy call made"
        self.remedy_calls += 1
        try:
            answer = self.ai.remedy(packet)
        except Exception as exc:  # a model failure is not a reason to kill the run
            state = getattr(self, "state", None)
            if state is not None:
                state.ai_errors += 1
                state.ai_error_reasons.append(f"tool_remedy: model error ({type(exc).__name__})")
            return AiAction.STOP_TOOL, f"model error, no remedy: {type(exc).__name__}"
        try:
            action = AiAction(answer)
        except (ValueError, TypeError):
            return AiAction.STOP_TOOL, f"AI answer {answer!r} is not a known action"
        if not is_allowed(DecisionKind.TOOL_REMEDY, action):
            return AiAction.STOP_TOOL, f"AI answer {action.value} is not allowed for tool_remedy"
        if action is AiAction.RETRY_HEADLESS:
            return AiAction.STOP_TOOL, ("retry_headless refused: browsers only "
                                        "via the capped crawl plan")
        return action, "AI remedy for an unknown error"

    def _apply(self, remedy: AiAction, argv: list[str]) -> list[str]:
        args = list(argv)
        from .toolpaths import logical_name

        tool = logical_name(args[0]) if args else ""
        if remedy is AiAction.RETRY_PN:
            if tool == "nmap" and "-Pn" not in args:
                return args + ["-Pn"]
            return args
        if remedy is AiAction.RETRY_HEADLESS:
            # Refused: headless is crawl-plan-only (capped, sequential,
            # warned). Returning argv unchanged would retry the same
            # failure; the caller treats an unchanged retry as stop
            # via max_retries, and no browser is launched here.
            return args
        if remedy is AiAction.REDUCE_RATE:
            for i, value in enumerate(args):
                if value in ("-rl", "-rate") and i + 1 < len(args):
                    try:
                        args[i + 1] = str(max(1, int(args[i + 1]) // 2))
                    except ValueError:
                        pass
                    break
            return args
        return args
