"""Differential test: the real ProjectDiscovery binaries against our built-in path.

The build environment has no tools, so every stage has a built-in Python path.
This script fetches nothing itself; it expects the binaries in /tmp/pd/bin (the
official linux_amd64 release zips) and runs them against the *same live loopback
fixture* the built-in path just crawled. Same server, same moment, two readers.

What is compared, stage by stage:

  * liveness + fingerprint   httpx     vs `Host.http` (status, title, tech)
  * crawl + JS + API         katana    vs `state.pages` / `js_assets` / endpoints
  * open ports               naabu     vs `Host.ports` (built-in TCP connect scan)
  * resolution               dnsx      vs `recon.resolve_name`

What is not compared, and why: `subfinder` enumerates through third-party
passive sources. There is no offline way to ask it about a fixture, and asking
it about a domain we do not own is a third-party query. It is installed and its
interface is checked; its results are not compared.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from zer0x import recon
from zer0x.selftest import run_self_test

BIN = Path("/tmp/pd/bin")


def run_tool(args: list[str], *, stdin: str = "", timeout: int = 120) -> tuple[int, str, str]:
    proc = subprocess.run(
        [str(BIN / args[0]), *args[1:]],
        capture_output=True,
        text=True,
        input=stdin or None,
        timeout=timeout,
    )
    return proc.returncode, proc.stdout, proc.stderr


def jsonl(text: str) -> list[dict]:
    rows = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except ValueError:
            continue
    return rows


def main() -> int:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp/qa-diff")
    out.mkdir(parents=True, exist_ok=True)

    result = run_self_test(out / "run", keep_servers=True)
    state = result.state
    site = result.site_url
    port = urlsplit(site).port
    host_key = next(iter(state.hosts))
    host = state.hosts[host_key]

    findings: dict = {"site": site, "builtin": {}, "tools": {}, "differences": []}

    # -- what the built-in path found ------------------------------------- #
    builtin_pages = {p.url for p in state.pages.values()}
    builtin_js = set(state.js_assets)
    builtin_endpoints = set(state.endpoints)
    builtin_http = host.http.model_dump(mode="json") if host.http else {}
    builtin_ports = [p.port for p in host.ports]
    findings["builtin"] = {
        "host_state": host.state.value,
        "status": builtin_http.get("status_code"),
        "title": builtin_http.get("title"),
        "tech": builtin_http.get("tech", []),
        "pages": len(builtin_pages),
        "js_assets": len(builtin_js),
        "endpoints": len(builtin_endpoints),
        "ports": builtin_ports,
    }

    try:
        # -- httpx --------------------------------------------------------- #
        code, stdout, stderr = run_tool(
            ["httpx", "-u", site, "-silent", "-json", "-status-code", "-title", "-tech-detect", "-server"]
        )
        rows = jsonl(stdout)
        findings["tools"]["httpx"] = {
            "exit": code,
            "rows": [
                {
                    "status": row.get("status_code"),
                    "title": row.get("title"),
                    "tech": row.get("tech") or row.get("technologies"),
                    "server": row.get("webserver") or row.get("server"),
                }
                for row in rows
            ],
            "stderr_tail": stderr[-300:],
        }
        tool_status = rows[0].get("status_code") if rows else None
        if tool_status != builtin_http.get("status_code"):
            findings["differences"].append(
                f"status: builtin={builtin_http.get('status_code')} httpx={tool_status}"
            )
        tool_tech = set(rows[0].get("tech") or []) if rows else set()
        ours_tech = set(builtin_http.get("tech") or [])
        if tool_tech != ours_tech:
            findings["differences"].append(
                f"tech: builtin={sorted(ours_tech)} httpx={sorted(tool_tech)}"
            )
        if rows and (rows[0].get("title") or "") != (builtin_http.get("title") or ""):
            findings["differences"].append(
                f"title: builtin={builtin_http.get('title')!r} httpx={rows[0].get('title')!r}"
            )

        # -- katana -------------------------------------------------------- #
        code, stdout, stderr = run_tool(
            ["katana", "-u", site, "-silent", "-jc", "-jsl", "-d", "3", "-fs", "rdn", "-c", "5", "-timeout", "10"]
        )
        crawled = [line.strip() for line in stdout.splitlines() if line.strip().startswith("http")]
        findings["tools"]["katana"] = {
            "exit": code,
            "urls": len(crawled),
            "js": sorted(u for u in crawled if u.lower().endswith(".js")),
            "sample": crawled[:12],
            "stderr_tail": stderr[-300:],
        }
        katana_js = {u for u in crawled if u.lower().endswith(".js")}
        ours_all = builtin_pages | builtin_js | {
            f"{site}{key}" for key in builtin_endpoints
        }
        tool_all = {u.rstrip("/") for u in crawled}
        ours_norm = {u.rstrip("/") for u in ours_all}
        findings["tools"]["katana"]["urls_missing_from_builtin"] = sorted(tool_all - ours_norm)[:10]
        findings["tools"]["katana"]["urls_builtin_had_and_katana_did_not"] = sorted(ours_norm - tool_all)[:10]
        if katana_js - builtin_js:
            findings["differences"].append(
                f"katana found JS the built-in crawl missed: {sorted(katana_js - builtin_js)[:5]}"
            )
        if builtin_js - katana_js:
            findings["differences"].append(
                f"built-in found JS katana missed: {sorted(builtin_js - katana_js)[:5]}"
            )

        # -- naabu --------------------------------------------------------- #
        code, stdout, stderr = run_tool(
            ["naabu", "-host", "127.0.0.1", "-p", f"1-{max(port + 50, 200)}", "-silent", "-rate", "2000"]
        )
        ports = []
        for line in stdout.splitlines():
            line = line.strip()
            if ":" in line:
                try:
                    ports.append(int(line.rsplit(":", 1)[1]))
                except ValueError:
                    continue
        findings["tools"]["naabu"] = {
            "exit": code,
            "ports": sorted(set(ports)),
            "range": f"1-{max(port + 50, 200)}",
            "stderr_tail": stderr[-300:],
        }
        if port not in ports:
            findings["differences"].append(f"naabu did not report the fixture port {port}")
        elif port not in builtin_ports:
            findings["differences"].append(
                f"built-in scan missed the fixture port {port} (builtin saw {builtin_ports})"
            )

        # -- dnsx ---------------------------------------------------------- #
        code, stdout, stderr = run_tool(["dnsx", "-silent", "-a", "-resp"], stdin="localhost\n")
        findings["tools"]["dnsx"] = {
            "exit": code,
            "output": stdout.strip()[:300],
            "stderr_tail": stderr[-300:],
        }
        ours_ips, _cnames = recon.resolve_name("localhost")
        findings["builtin"]["resolve_localhost"] = ours_ips

        # -- subfinder: installed, interface only -------------------------- #
        code, stdout, stderr = run_tool(["subfinder", "-version"], timeout=30)
        findings["tools"]["subfinder"] = {
            "exit": code,
            "version": stdout.strip().splitlines()[:2],
            "note": "not compared: passive sources only, and no fixture can answer them",
        }
    finally:
        try:
            result.site.shutdown()  # type: ignore[attr-defined]
            result.model.shutdown()  # type: ignore[attr-defined]
        except Exception:
            pass

    path = out / "diff.json"
    path.write_text(json.dumps(findings, indent=2), encoding="utf-8")
    print(json.dumps(findings, indent=2)[:6000])
    print("written:", path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
