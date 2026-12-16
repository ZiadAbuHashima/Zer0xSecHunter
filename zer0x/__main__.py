"""python -m zer0x export run.db -o run.json [--include-secret-values]

Secret values are shown in full by default in report/export (with a
do-not-share warning, mode 0600); `--mask-secrets` is opt-in masking.
`run.db` and `config.yaml` must never be shared or committed.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .export import export_run_json
from .state import StateStore


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="zer0x", description="Zer0xSecHunter run tools")
    sub = parser.add_subparsers(dest="command", required=True)

    export = sub.add_parser("export", help="write the clean end-of-run JSON")
    export.add_argument("db", help="path to run.db")
    export.add_argument("-o", "--out", help="output path (default: next to the db)")
    export.add_argument(
        "--mask-secrets",
        action="store_true",
        dest="mask_secrets",
        default=False,
        help="mask secret values (opt-in; default shows them in full)",
    )
    export.add_argument(
        "--include-secret-values",
        action="store_false",
        dest="mask_secrets",
        help="print secret values in full (the default; kept for compatibility)",
    )

    summary = sub.add_parser("summary", help="print host counts for a run")
    summary.add_argument("db")

    scan = sub.add_parser("scan-js", help="scan a local JS file or bundle for secrets")
    scan.add_argument("file")
    scan.add_argument("--host", default="", help="host to record on each hit")
    scan.add_argument("--mask", action="store_true", dest="mask", default=False,
                      help="print masked values (opt-in; default shows full values)")
    scan.add_argument("--show-values", action="store_false", dest="mask",
                      help="print secret values in full (the default)")

    plan = sub.add_parser("crawl-plan", help="print the crawl decision for every host in a run")
    plan.add_argument("db")

    check = sub.add_parser("config-check", help="verify wordlist paths before a run")
    check.add_argument("--config", help="path to config.json; omit to check the defaults")
    check.add_argument("--kiterunner", action="store_true", help="also require the kiterunner wordlist")
    check.add_argument("--api-config", default="config.yaml", help="path to the api key config (default: config.yaml)")

    doctor = sub.add_parser("doctor", help="check the key, the model, the tools and what this key has spent")
    doctor.add_argument("--api-config", default="config.yaml", help="path to the api key config")
    doctor.add_argument("--config", default="config.json", help="path to the scan config")
    doctor.add_argument("--offline", action="store_true", help="skip the network probe of the model")

    run = sub.add_parser("run", help="run the whole pipeline against one target")
    run.add_argument(
        "-d", "--domain-only", metavar="DOMAIN", default="",
        help="scan ONLY this domain: no subdomain enumeration, katana -fs fqdn, "
             "no external API hosts",
    )
    run.add_argument(
        "-s", "--with-subdomains", metavar="DOMAIN", default="",
        help="scan this domain AND enumerate/scan its subdomains",
    )
    run.add_argument(
        "--apex", metavar="DOMAIN", default="",
        help="deprecated alias for -d/--domain-only",
    )
    run.add_argument("--scan-config", default="config.json",
                     help="scan config with wordlists/kiterunner (default: config.json when it exists)")
    run.add_argument("--domain", action="append", default=[], help="additional allowed suffix; repeatable")
    run.add_argument("--out", default="zer0x-run", help="working directory for the run")
    run.add_argument("--config", default="config.yaml", help="api key + model, the only place they live")
    run.add_argument("--no-ai", action="store_true", help="run without a model; the report says so")
    run.add_argument("--offline", action="store_true", dest="no_ai",
                     help="same as --no-ai: the whole pipeline runs deterministically, zero model calls")
    run.add_argument("--no-ai-cache", action="store_true",
                     help="do not reuse cached model decisions; ask the model fresh for every item")
    run.add_argument("--ai-single-shot", action="store_true",
                     help="defer every model decision to one end-of-run conversation "
                          "(chunked only if the merged prompt would not fit); "
                          "no model calls during the stages")
    run.add_argument("--max-hosts", type=int, default=200)
    run.add_argument("--crawl-rate", type=int, default=20,
                     help="katana crawl requests/second per-host ceiling "
                          "(default 20; lower it for a fragile target)")
    run.add_argument("--crawl-total-rate", type=int, default=50,
                     help="aggregate katana requests/second across all "
                          "parallel crawl workers (default 50, divided "
                          "among active workers; 0 = per-host ceiling only)")
    run.add_argument("--crawl-concurrency", type=int, default=10,
                     help="katana parallel requests (default 10)")
    run.add_argument("--yes", action="store_true", help="answer the human checkpoints in advance")
    run.add_argument("--frugal", action="store_true",
                     help="bigger model batches and no prose pass: fewer calls for the same evidence")
    run.add_argument("--explain", action="store_true",
                     help="opt-in only: spend model calls on plain-language explanations "
                          "of findings (off by default; default runs spend zero calls on prose)")
    run.add_argument("--feed", default="",
                     help="path to a fuller advisory export (OSV JSON) used instead of the "
                          "bundled advisory snapshot for CVE matching")
    run.add_argument("--expect-hosts", type=int, default=50,
                     help="how many hosts to expect, for the pre-run call estimate (default 50)")
    run.add_argument("--estimate-only", action="store_true",
                     help="print the expected model calls and stop before touching the target")
    run.add_argument("--verbose", action="store_true",
                     help="full estimate table and extra detail (default: one-line summary)")
    run.add_argument("--no-color", action="store_true",
                     help="disable ANSI colours (also honoured: NO_COLOR env, non-TTY output)")

    inventory = sub.add_parser("inventory", help="show the file/endpoint/parameter inventory of a run")
    inventory.add_argument("db", help="path to run.db")
    inventory.add_argument("--json", action="store_true", help="print the inventory as JSON")

    selftest = sub.add_parser("self-test", help="run the whole pipeline against a local fixture")
    selftest.add_argument("--out", default="zer0x-selftest")
    selftest.add_argument("--quiet", action="store_true")
    selftest.add_argument("--ai-single-shot", action="store_true",
                          help="run the fixture in single-shot AI mode")

    reask = sub.add_parser(
        "reask",
        help="ask the model again for the decisions a finished run had to make by rule",
    )
    reask.add_argument("db", help="the run.db of the finished run")
    reask.add_argument("-c", "--config", help="config.yaml holding the key and model")
    reask.add_argument("-o", "--out", help="directory for the rewritten report")
    reask.add_argument("--no-ai-cache", action="store_true",
                       help="do not reuse cached model decisions for the re-asked items")

    resume = sub.add_parser(
        "resume",
        help="same as reask: resume a run whose AI limit ran out, asking only its pending decisions",
    )
    resume.add_argument("db", help="the run.db of the finished run")
    resume.add_argument("-c", "--config", help="config.yaml holding the key and model")
    resume.add_argument("-o", "--out", help="directory for the rewritten report")
    resume.add_argument("--no-ai-cache", action="store_true",
                        help="do not reuse cached model decisions for the re-asked items")

    report = sub.add_parser("report", help="rebuild the report from a finished run.db")
    report.add_argument("db")
    report.add_argument("-o", "--out", help="directory for the report files")
    report.add_argument(
        "--include-secret-values",
        action="store_true",
        help="print secret values in full (the default; kept for compatibility)",
    )
    report.add_argument(
        "--mask-secrets",
        action="store_true",
        help="mask secret values for a shareable copy (opt-in)",
    )

    journal = sub.add_parser(
        "error-journal",
        help="summarise recorded failures from a saved run.db, without re-running anything",
    )
    journal.add_argument("db", help="path to a saved run.db")
    journal.add_argument("--limit", type=int, default=100, help="newest records to show (1 to 1000)")
    journal.add_argument("--json", action="store_true", help="write a structured report to stdout")

    update = sub.add_parser(
        "update",
        help="update this copy in place from GitHub (config/run files kept)")
    update.add_argument("--check", action="store_true",
                        help="only report whether an update is available")
    update.add_argument("--rollback", action="store_true",
                        help="go back to the commit before the last update")
    update.add_argument("--force", action="store_true",
                        help="back up local changes under .zer0x/ and proceed")
    update.add_argument("--self-test", action="store_true",
                        help="run the full self-test after updating")

    clean_cmd = sub.add_parser(
        "clean",
        help="delete generated outputs (run folders, reports); "
             "config, code and the AI cache are kept")
    clean_cmd.add_argument("--yes", action="store_true",
                           help="delete without asking for confirmation")
    clean_cmd.add_argument("--dry-run", action="store_true",
                           help="only list what would be deleted")
    clean_cmd.add_argument("--all", action="store_true", dest="all_runs",
                           help="every run folder found here, not just zer0x-run")
    clean_cmd.add_argument("--out", action="append", default=[], metavar="DIR",
                           help="a run folder from `run --out DIR` to also delete; repeatable")
    clean_cmd.add_argument("--cache", action="store_true", dest="include_cache",
                           help="also delete ai-cache.json (kept by default: it holds "
                                "already-answered AI decisions and saves model calls)")

    init = sub.add_parser("config-init", help="write a config template to fill in")
    init.add_argument("-o", "--out", default="config.json")
    init.add_argument("--api-out", default="config.yaml", help="path for the api key template")

    args = parser.parse_args(argv)

    if args.command == "clean":
        from .cleaner import clean

        return clean(extra_out=args.out, all_runs=args.all_runs,
                     yes=args.yes, dry_run=args.dry_run,
                     include_cache=args.include_cache)

    if args.command == "update":
        from .updater import UpdateError, update as run_update

        try:
            return run_update(check_only=args.check, rollback=args.rollback,
                              force=args.force, self_test=args.self_test)
        except UpdateError as exc:
            print(f"zer0x update: {exc}", file=sys.stderr)
            return 1

    if args.command == "self-test":
        from .selftest import run_self_test

        from .console import Console

        result = run_self_test(args.out, ai_single_shot=args.ai_single_shot,
                               console=None if args.quiet else Console())
        if not args.quiet:
            for note in result.notes:
                print(note)
        print(f"report: {result.report_path}")
        print(f"payload: {result.payload_path}")
        totals = json.loads(result.payload_path.read_text(encoding="utf-8"))["totals"]
        for key in ("hosts", "answering", "endpoints", "findings", "secrets", "cve_candidates", "pages", "js_assets"):
            print(f"{key}: {totals[key]}")
        return 0

    if args.command == "doctor":
        from .doctor import render, run_doctor

        report = run_doctor(api_config=args.api_config, config=args.config, probe=not args.offline)
        for line in render(report):
            print(line)
        return 0 if report["ok"] else 1

    if args.command == "run":
        from datetime import date

        from .apikey import ApiKeyError, load_api_config
        from .interfaces import ManualCheckpoint
        from .runner import (AutoCheckpoint, GeminiClient, OfflineAiClient, RunConfig,
                           existing_incomplete_run, run_pipeline)
        from .state import Authorization, Budgets, ScanProfile, TargetScope

        # Validate the target first: a usage error must not touch the
        # API config or print the run-start line.
        given = [name for name, value in
                 (("-d", args.domain_only), ("-s", args.with_subdomains), ("--apex", args.apex))
                 if value]
        if not given:
            parser.error("no target: use -d <domain> to scan one domain only, "
                         "or -s <domain> to include its subdomains")
        if len(given) > 1:
            parser.error(f"give exactly one target: {', '.join(given)} were given")
        from . import __version__
        from .console import Console

        console = Console(verbose=args.verbose,
                          color=False if args.no_color else None)
        apex_early = args.domain_only or args.with_subdomains or args.apex
        mode = "-s domain + subdomains" if args.with_subdomains else "-d domain only"
        console.banner(target=apex_early, mode=mode, version=__version__)
        ai = None
        ai_off_reason = ""
        if not args.no_ai:
            try:
                ai = GeminiClient(load_api_config(args.config))
            except ApiKeyError as exc:
                # Loud, at the start, not buried: a run with no model
                # is deterministic-only and its decisions stay pending.
                ai_off_reason = str(exc)
                console.warn(
                    f"AI off: {exc} - deterministic run only, decisions "
                    "will stay pending (zer0x reask). Create config.yaml "
                    "from config.yaml.example to enable the model")
                ai = OfflineAiClient()
        else:
            ai = OfflineAiClient()
        # Exactly one target flag: -d (one domain only), -s (domain +
        # subdomains), or the deprecated --apex alias for -d.
        apex = args.domain_only or args.with_subdomains or args.apex
        scope_only = bool(args.domain_only or args.apex)
        authorization = Authorization(
            scope_text=f"{apex} (operator-confirmed scope)",
            issued_on=date.today(),
        )
        from .estimate import estimate_calls, render as render_estimate, render_short

        # config.json (wordlists + Kiterunner) was never loaded by `run`
        # before: Kiterunner settings could never reach a run. Load it when
        # it exists; without it Kiterunner stays off, as its default says.
        tool_config = None
        budgets = Budgets(crawl_rps_per_host=float(args.crawl_rate),
                          crawl_total_rps=float(args.crawl_total_rate),
                          crawl_concurrency=args.crawl_concurrency)
        scan_config_path = Path(args.scan_config)
        if scan_config_path.is_file():
            from .config import ToolConfig

            try:
                tool_config = ToolConfig.load(scan_config_path)
            except Exception as exc:
                console.error(f"cannot read {scan_config_path}: {exc}")
                return 1
            if tool_config.kiterunner.enabled:
                budgets.max_kiterunner_requests = tool_config.kiterunner.max_requests
                console.info(f"kiterunner enabled, cap {budgets.max_kiterunner_requests} requests")

        # Point 16: config.json nmap settings reach the state profile
        # (and from there the resolver in the portscan stage). Absent
        # section / null fields = safe default, unchanged.
        nmap_cfg = getattr(tool_config, "nmap", None)
        profile = ScanProfile(
            frugal=args.frugal, ai_single_shot=args.ai_single_shot,
            explain_enabled=args.explain,
            nmap_profile=(getattr(nmap_cfg, "profile", None) or "safe"),
            nmap_extra_args=(getattr(nmap_cfg, "extra_args", None) or []))
        if profile.nmap_profile != "safe" or profile.nmap_extra_args:
            console.info(
                f"nmap: profile={profile.nmap_profile} "
                f"extra_args={' '.join(profile.nmap_extra_args) or '(none)'} "
                "(config.json)")
        if scope_only:
            profile.crawl_field_scope = "fqdn"
        config = RunConfig(
            apex=apex,
            authorization=authorization,
            workdir=Path(args.out),
            profile=profile,
            budgets=budgets,
            scope=TargetScope(apex=apex, allowed_domains=[apex, *args.domain], max_hosts=args.max_hosts,
                              scope_only=scope_only),
            ai_cache=not args.no_ai_cache,
            ai_single_shot=args.ai_single_shot,
            tool_config=tool_config,
            advisory_feed=args.feed or "",
        )
        # Before the run touches the target: what it will cost in model calls.
        # With --no-ai there is no model to cost: the estimate would be a lie,
        # so the run says it is offline instead.
        if args.no_ai:
            console.info("AI: off — deterministic run, 0 model calls; pending "
                         "decisions: zer0x reask <out>/run.db")
        elif ai_off_reason and not (args.verbose or args.estimate_only):
            console.warn("AI: off (see above) — no model-call estimate; "
                         "pending decisions: zer0x reask <out>/run.db")
        else:
            estimate = estimate_calls(max(1, args.expect_hosts), js_assets=args.expect_hosts,
                                      frugal=args.frugal, explain=args.explain)
            if args.verbose or args.estimate_only:
                for line in render_estimate(estimate):
                    print(line)
            else:
                console.line(render_short(estimate))
        if args.ai_single_shot:
            console.info("AI: single-shot — decisions deferred to one end-of-run call")
        if args.estimate_only:
            return 0
        checkpoint = AutoCheckpoint() if args.yes else ManualCheckpoint(console=console)
        resume = existing_incomplete_run(config.workdir, apex)
        if resume:
            console.info("resuming the unfinished run in "
                         f"{config.workdir} (finished stages are kept)")
        state, ctx = run_pipeline(config, ai=ai, checkpoint=checkpoint,
                                  console=console, resume=resume)
        skipped = [r.stage.value for r in state.stage_runs
                   if getattr(r.status, "value", r.status) == "skipped"]
        console.ok(f"run {state.run_id} finished in {config.workdir}"
                   + (f" (skipped: {', '.join(dict.fromkeys(skipped))})" if skipped else ""))
        # Manifest headline: completeness per stage + checked counts,
        # so a partial run cannot read as a complete one.
        latest: dict[str, object] = {}
        for row in state.stage_runs:
            latest[row.stage.value] = row
        incomplete = [f"{name}={getattr(row, 'completeness', '')}"
                      for name, row in latest.items()
                      if getattr(row, "completeness", "") in
                      ("partial", "truncated", "failed")]
        answering = len(state.answering_hosts())
        console.line(f"manifest: {answering} of {len(state.hosts)} hosts "
                     "checked and answering"
                     + (f"; incomplete stages: {', '.join(incomplete)}"
                        if incomplete else "; all stages complete"))
        delta = getattr(state, "delta", {}) or {}
        if delta.get("candidates"):
            console.line(f"delta: {delta.get('checked', 0)} of "
                         f"{delta.get('candidates', 0)} mid-run name(s) "
                         f"checked, {delta.get('alive', 0)} alive")
        #: The limit message is the whole point of the resume workflow: no
        #: traceback, no silence — the run finished, these decisions are
        #: pending, and here is the exact command that finishes them.
        limit_pending = [row for row in state.skipped_decisions
                         if row.reason.startswith("ai_limit_exhausted")]
        if limit_pending:
            console.warn(f"AI limit exhausted: {len(limit_pending)} decision(s) pending — "
                         f"zer0x reask {config.workdir}/run.db")
        review_pending = [row for row in state.skipped_decisions
                          if row.reason.startswith("pending_ai_review")]
        if review_pending:
            console.warn(f"{len(review_pending)} decision(s) pending AI review "
                         f"(missing/invalid model answer) — "
                         f"zer0x reask {config.workdir}/run.db")
        elif args.no_ai and state.skipped_decisions:
            console.warn(f"{len(state.skipped_decisions)} decision(s) pending AI — "
                         f"zer0x reask {config.workdir}/run.db")
        return 0

    if args.command in ("reask", "resume"):
        from .apikey import ApiKeyError, load_api_config
        from .reask import reask
        from .runner import GeminiClient

        try:
            ai = GeminiClient(load_api_config(args.config))
        except ApiKeyError as exc:
            print(f"no model: {exc}", file=sys.stderr)
            return 2
        result = reask(args.db, ai=ai, out_dir=args.out, ai_cache=not args.no_ai_cache)
        print(result.summary())
        if result.report_path is not None:
            print(f"report: {result.report_path}")
        return 0 if not result.skipped_reason else 1

    if args.command == "report":
        from .report import write_report

        with StateStore(args.db, read_only=True) as store:
            state = store.load()
        out = args.out or str(Path(args.db).parent)
        md_path, json_path = write_report(state, out, mask_secrets=args.mask_secrets)
        print(md_path)
        print(json_path)
        return 0

    if args.command == "error-journal":
        from .error_journal import read_journal

        try:
            data = read_journal(Path(args.db), limit=args.limit)
        except FileNotFoundError as exc:
            print(f"error journal: {exc}", file=sys.stderr)
            return 2
        except Exception as exc:  # noqa: BLE001 — a bad saved db is a user-facing error, not a crash
            detail = str(exc) if isinstance(exc, ValueError) else "could not read saved event records"
            print(f"error journal: {detail}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(data, indent=2))
        else:
            print(f"Saved events: {data['total_recorded']} · Showing: {data['shown']}")
            for key, count in data["counts"].items():
                print(f"{key}: {count}")
            for row in data["records"]:
                print(f"#{row['event']}  {row['utc'] or 'time unknown'}  {row['label']}"
                      + (f"  ({row['stage']})" if row["stage"] else ""))
            if not data["records"]:
                print("No matching failure or checkpoint events were recorded. "
                      "This is not a clean bill of health.")
        return 0

    if args.command == "config-init":
        from .config import ToolConfig

        Path(args.out).write_text(json.dumps(ToolConfig().template(), indent=2) + "\n", encoding="utf-8")
        from .apikey import api_config_template

        Path(args.api_out).write_text(api_config_template(), encoding="utf-8")
        print(args.out)
        print(args.api_out)
        return 0

    if args.command == "config-check":
        from .config import ToolConfig

        config = ToolConfig.load(args.config) if args.config else ToolConfig()
        lists = config.wordlists
        print(f"seclists root: {lists.seclists_root}")
        candidates = lists.kiterunner_candidates()
        print(f"kiterunner dir: {lists.kiterunner_dir} ({len(candidates)} .txt files)")
        for path in candidates:
            print(f"  {path.name}")
        for name, path in lists.configured().items():
            print(f"set {name}: {path}")
        unset = [n for n in lists.unset() if n != "kiterunner"]
        if unset:
            print("not set: " + ", ".join(unset))
            for name in unset:
                hint = lists.suggested(name)
                if hint:
                    print(f"  {name} usually: {hint}")
        from .apikey import ApiKeyError, load_api_config

        try:
            api = load_api_config(args.api_config)
            print("api: " + ", ".join(f"{k}={v}" for k, v in api.describe().items()))
        except ApiKeyError as exc:
            print(f"MISSING api config: {exc}")
            problems = ["api config"] + config.check(require_kiterunner=args.kiterunner)
            for problem in problems:
                print(f"MISSING {problem}")
            return 1
        problems = config.check(require_kiterunner=args.kiterunner)
        for problem in problems:
            print(f"MISSING {problem}")
        if not problems:
            print("all configured wordlists exist")
        return 1 if problems else 0

    if args.command == "scan-js":

        from .export import mask_secret
        from .secrets import scan_text

        text = Path(args.file).read_text(encoding="utf-8", errors="replace")
        hits = scan_text(text, host=args.host, file=args.file)
        for hit in hits:
            value = mask_secret(hit.value) if args.mask else hit.value
            print(f"{hit.line}\t{hit.pattern}\t{hit.confidence.value}\t{value}")
        print(f"{len(hits)} hits")
        return 0

    if args.command == "inventory":
        from .checks import is_highlight_endpoint
        from .inventory import inventory_summary, split_parameters

        with StateStore(args.db, read_only=True) as store:
            state = store.load()
        summary = inventory_summary(state)
        params = split_parameters(list(state.parameters))
        if args.json:
            print(json.dumps({
                "run_id": state.run_id,
                "apex": state.scope.apex,
                "scope_only": state.scope.scope_only,
                "summary": summary,
                "files": [f.model_dump(mode="json") for f in sorted(state.files.values(), key=lambda f: f.url)],
                "parameters_site": [p.model_dump(mode="json") for p in params["site"]],
                "parameters_api": [p.model_dump(mode="json") for p in params["api"]],
                "endpoints": [e.key for e in sorted(state.endpoints.values(), key=lambda e: (e.host, e.key))],
                "highlighted_endpoints": [
                    {"key": e.key, "highlight": is_highlight_endpoint(e.key)}
                    for e in sorted(state.endpoints.values(), key=lambda e: e.key)
                    if is_highlight_endpoint(e.key)],
                "security_checks": [
                    c.model_dump(mode="json") for c in state.security_checks],
                "js_weaknesses": [w.model_dump(mode="json") for w in state.js_weaknesses],
                "ai_observations": [
                    o.model_dump(mode="json")
                    for o in getattr(state, "ai_observations", []) or []],
                "attack_scenarios": [
                    sc.model_dump(mode="json")
                    for sc in getattr(state, "attack_scenarios", []) or []],
                "js_review_candidates": [
                    c.model_dump(mode="json")
                    for c in getattr(state, "js_review_candidates", []) or []],
            }, ensure_ascii=False, indent=2))
            return 0
        print(f"run {state.run_id} · apex {state.scope.apex}"
              + (" · scope-only" if state.scope.scope_only else ""))
        print(f"files: {summary['files']} {summary['files_by_kind']}")
        print(f"endpoints: {summary['endpoints']}")
        print(f"parameters: {summary['parameters']} "
              f"({summary['parameters_site']} site, {summary['parameters_api']} api)")
        print(f"js weaknesses: {summary['js_weaknesses']} {summary['js_weaknesses_by_kind']}")
        for crawl_file in sorted(state.files.values(), key=lambda f: f.url):
            print(f"  file [{crawl_file.kind}] {crawl_file.url}")
        for param in params["site"]:
            print(f"  param site [{param.source}] {param.name} ({param.url or param.endpoint_key})")
        for param in params["api"]:
            print(f"  param api  [{param.source}] {param.name} ({param.endpoint_key or param.url})")
        for weakness in state.js_weaknesses:
            print(f"  js-weakness [{weakness.severity}] {weakness.kind} {weakness.file}:{weakness.line}")
        for endpoint in sorted(state.endpoints.values(), key=lambda e: e.key):
            mark = is_highlight_endpoint(endpoint.key)
            if mark:
                print(f"  endpoint [{mark}] {endpoint.key}")
        for check in state.security_checks:
            print(f"  check [{check.status}/{check.severity}] "
                  f"{check.kind} {check.target}")
        for param in state.parameters:
            if (param.risk_level or "info") in ("high", "medium"):
                print(f"  param-risk [{param.risk_level}] {param.name} "
                      f"{','.join(param.risk_labels)} "
                      f"({param.endpoint_key or param.url})")
        for observation in getattr(state, "ai_observations", []) or []:
            print(f"  ai-observation [{observation.status}] "
                  f"{observation.kind} {','.join(observation.labels)} "
                  f"{observation.target}")
        for scenario in getattr(state, "attack_scenarios", []) or []:
            print(f"  scenario [{scenario.priority}] {scenario.title} "
                  f"(hypothesis, refs: {', '.join(scenario.evidence_refs)})")
        return 0

    with StateStore(args.db, read_only=True) as store:
        state = store.load()
        if args.command == "crawl-plan":
            from .crawl import plan_run

            for plan in plan_run(list(state.hosts.values()), state.profile, state.budgets):
                print(f"{plan.host:40s} {plan.mode:8s} {plan.phase.value:6s} cap={plan.page_cap:<4d} {plan.reason}")
            return 0
        if args.command == "summary":
            for key, value in state.host_counts().items():
                print(f"{key:20s} {value}")
            return 0
        out = args.out or str(store.path.with_name(f"run-{state.run_id}.json"))
        path = export_run_json(state, out, mask_secrets=args.mask_secrets)
        print(path)
    return 0


def main(argv: list[str] | None = None) -> int:
    """The command line never answers a person with a traceback.

    A stop at a human checkpoint, a missing file and a
    broken run database are all expected conditions of a real run. Each one gets
    a one-line message and a distinct exit code: 3 for a checkpoint, 1 for a
    condition the operator has to fix, 2 for a bad command line (argparse).
    """
    import sqlite3

    from .apikey import ApiKeyError
    from .interfaces import AwaitingReview

    try:
        return _main(argv)
    except AwaitingReview as exc:
        print(f"zer0x: stopped at a checkpoint: {exc}", file=sys.stderr)
        return 3
    except (ApiKeyError, PermissionError, ValueError, LookupError, FileNotFoundError, sqlite3.DatabaseError) as exc:
        print(f"zer0x: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001 - a stage failure is one line, not a traceback
        print(f"zer0x: run stopped: {type(exc).__name__}: {exc}", file=sys.stderr)
        print("zer0x: state was saved in the run folder; fix the cause and "
              "re-run the same command to resume, or check it with "
              "`zer0x doctor`.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
