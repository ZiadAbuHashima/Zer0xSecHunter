"""How the report reads when a run finds almost nothing.

Three shapes an engagement actually produces: nothing answers, hosts answer but
nothing is found, pages are crawled but no endpoint appears. A client must read
"here is what was checked and here is what was not", not a blank table or a
failure.
"""

from __future__ import annotations

import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from zer0x.report import build_payload, render_markdown
from zer0x.state import (
    AssetState, Authorization, CrawlPage, CrawlPhase, Host, HttpFingerprint, RunState, TargetScope,
)


def base() -> RunState:
    return RunState(
        authorization=Authorization(program="quiet", scope_text="loopback", issued_on=date(2026, 12, 10)),
        scope=TargetScope(apex="127.0.0.1", allowed_domains=["127.0.0.1"], fixture_mode=True),
    )


def nothing_answers() -> RunState:
    state = base()
    for index in range(5):
        name = f"dead{index}.example.com"
        host = Host(host=name, state=AssetState.FILTERED, state_reason="no HTTP answer on the probed ports")
        state.hosts[name] = host
    return state


def answers_but_nothing_found() -> RunState:
    state = base()
    for index in range(4):
        name = f"app{index}.example.com"
        host = Host(host=name, state=AssetState.ALIVE, state_reason="200 on /")
        host.http = HttpFingerprint(url=f"https://{name}/", status_code=200, title="Welcome",
                                    server="nginx", tech=["nginx"], content_type="text/html")
        state.hosts[name] = host
    return state


def pages_but_no_endpoints() -> RunState:
    state = answers_but_nothing_found()
    for index, host_name in enumerate(list(state.hosts)[:2]):
        for page in ("/", "/about"):
            url = f"https://{host_name}{page}"
            state.pages[url] = CrawlPage(url=url, host=host_name, status_code=200,
                                         content_type="text/html", depth=0,
                                         phase=CrawlPhase.SHALLOW, source="katana")
    return state


SCENARIOS = {
    "nothing_answers": nothing_answers,
    "answers_but_nothing_found": answers_but_nothing_found,
    "pages_but_no_endpoints": pages_but_no_endpoints,
}


def main() -> int:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp/quiet")
    out.mkdir(parents=True, exist_ok=True)
    for name, build in SCENARIOS.items():
        state = build()
        payload = build_payload(state)
        markdown = render_markdown(state, payload)
        path = out / f"{name}.md"
        path.write_text(markdown, encoding="utf-8")
        print("=" * 70)
        print(name, "|", json_totals(payload["totals"]))
        print("-" * 70)
        # the sections a client reads first
        keep = False
        for line in markdown.splitlines():
            if line.startswith("## ١."):
                keep = True
            if line.startswith("## ٥."):
                keep = False
            if keep:
                print(line)
        print()
    print("written to", out)
    return 0


def json_totals(totals: dict) -> str:
    keys = ("hosts", "answering", "silent", "pages", "endpoints", "findings", "secrets", "cve_candidates")
    return " ".join(f"{k}={totals.get(k)}" for k in keys)


if __name__ == "__main__":
    raise SystemExit(main())
