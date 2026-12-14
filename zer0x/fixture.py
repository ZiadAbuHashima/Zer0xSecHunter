"""The self-test fixture: a site that is wrong on purpose, and a model stub.

Two servers, both on loopback:

  * **the site.** One page, one bundle, one third-party library, a JSON API, a
    spec document, an admin path that answers 401, and a bundle that carries a
    connection string, a key-shaped assignment and a bearer token. Every secret
    in it is invented for the test.
  * **the model stub.** It speaks the same REST shape as the real client
    (`:generateContent`, a JSON array back), so the whole path is exercised:
    request built, budget charged, answer parsed, answer applied inside the
    closed action set. It is not a model and the report never claims it is one;
    the model name in the report is the stub's own configured name.

Nothing here touches a third party. `TargetScope(fixture_mode=True)` refuses any
non-loopback apex, so this path cannot be pointed at a real target by accident.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

#: Invented for the fixture. Shaped like real credentials so the rules fire, and
#: useless anywhere: the host `db.fixture.invalid` does not resolve.
FIXTURE_SECRETS = {
    "connection": "postgres://fixture_user:fixture_pass_9f2@db.fixture.invalid:5432/orders",
    "api_key": "a8f5f167f44f4964e6c998dee827110c",
    "bearer": "ey" + "JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJmaXh0dXJlIn0.c2lnbmF0dXJl",  # fake, split for secret scanning
}

INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Zer0x Fixture App</title>
  <meta name="generator" content="FixtureCMS 2.1">
  <link rel="stylesheet" href="/static/site.css">
  <script src="/static/jquery-3.4.1.min.js"></script>
  <script src="/static/app.js" defer></script>
  <script src="/static/framework.js" defer></script>
</head>
<body>
  <h1>Orders console</h1>
  <form action="/login" method="post">
    <input name="username"><input name="password" type="password">
  </form>
  <a href="/api/v1/users">Users</a>
  <a href="/admin">Admin</a>
  <a href="/docs">Docs</a>
  <a href="/ar/search/results?q=phone">Search</a>
</body>
</html>
"""

APP_JS = """(function () {
  var API_BASE = "https://fixture.invalid/api/v1";
  var DB = "%(connection)s";
  var config = { apiKey: "%(api_key)s", timeout: 30000, retries: 2 };
  var manifest = {"react":"18.2.0","axios":"0.21.1","lodash":"4.17.11","jq-lib":"3.4.0"};
  function load() {
    fetch(API_BASE + "/admin/export", { headers: { Authorization: "Bearer %(bearer)s" } });
  }
  var x = {ty: {body: 1}}, windowItem = x.ty.body;
  var frag = "x.ty.bodyLongFragmentHere";
  var doc = document.currentScript;
  load();
})();
//# sourceMappingURL=app.js.map
""" % FIXTURE_SECRETS

APP_SOURCE_MAP = {
    "version": 3,
    "file": "app.js",
    "sources": ["../src/app.ts", "../src/orders.ts"],
    "names": [],
    "mappings": "AAAA",
}

JQUERY_JS = """/*! jQuery v3.4.1 | (c) JS Foundation and other contributors | jquery.org/license */
!function(a,b){"use strict";var c=[],d=document,e=Object.getPrototypeOf,f=c.slice,g=c.concat;
var jqVersion="3.4.1";b.jQuery=b.$=a}(window,function(a,b){return {}});
"""

ADMIN_JS = """(function () {
  fetch("/api/admin/auth/login", {method: "POST"});
  fetch("/api/auth/login", {method: "POST"});
  fetch("/api/auth/check-username", {method: "POST"});
  fetch("/api/auth/otp/verify", {method: "POST"});
  fetch("/api/wallet/balance");
  fetch("/api/settings/payment/methods");
  fetch("/api/me/kyc");
  fetch("/api/commissions");
  fetch(`/api/ads/${encodeURIComponent(e)}/negotiation`);
  var stripe = "__STRIPE_TEST_KEY__";
  var cfg = { recaptchaSiteKey: "__CAPTCHA_SITE_KEY__" };
  var messages = {
    taken: "Username is already taken",
    wrong: "Incorrect password"
  };
  var otp = {
    length: typeof r.otp_length === "number" && r.otp_length > 0
      ? r.otp_length
      : ("totp" === e ? 6 : 4),
    resend_after: 30,
    errors: ["otp_attempts_exceeded"]
  };
  var adminNav = ["Audit log", "Blacklist", "Disputes", "Appeals",
    "Withdrawals", "KYC", "Payment gateways", "Promo codes",
    "Supervisors", "Verifications"];
  var adminRoutes = ["/admin/users", "/admin/roles", "/admin/reports",
    "/admin/settings"];
  var isAdmin = localStorage.getItem("role") === "admin";
  if (isAdmin) {
    fetch(`/api/admin/users/${encodeURIComponent(userId)}`);
  }
  var otpCode = "";
  if (otpCode.length < 4) { submitButton.disabled = true; }
  var walletAmount = 0;
  if (parseFloat(walletAmount) > balanceLimit) { submitButton.disabled = true; }
})();
"""


# Fake secret-shaped values assembled at runtime (split in source so
# GitHub secret scanning does not flag them); served JS is unchanged.
ADMIN_JS = (ADMIN_JS
            .replace("__STRIPE_TEST_KEY__", "sk_" + "test_51H7exampleStripeKey123456")
            .replace("__CAPTCHA_SITE_KEY__", "6L" + "fixtureSiteKeyAlphaBetaGammaDelta_9876"))

ADMIN_LOGIN_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>Admin panel — Fixture</title>
<script src="/static/admin.js"></script></head>
<body><h1>Admin sign in</h1>
<form action="/api/admin/auth/login" method="post">
<input name="email"><input name="password" type="password">
</form>
<script>self.__next_f.push([1,"admin dictionary: Audit log Blacklist
Disputes Appeals Withdrawals KYC Payment gateways Promo codes
Supervisors Verifications /admin/users /admin/roles /admin/reports
/admin/settings"])</script>
</body></html>
"""

FRAMEWORK_JS = """/* React/Next framework chunk (fixture) */
var current = document.currentScript;
function render(el, html) { el.innerHTML = html; }
throw new Error("Minified React error #418; visit https://react.dev/errors/418");
"""

SEEDED_PAGES = {
    "/admin/login": "admin", "/auth/login": "admin", "/auth": "admin",
    "/settings": "admin", "/wallet": "admin", "/account": "admin",
    "/dashboard": "admin", "/profile": "admin",
}

OPENAPI_JSON = {
    "openapi": "3.0.1",
    "info": {"title": "Fixture API", "version": "1.0.0"},
    "paths": {
        "/api/v1/users": {"get": {"summary": "list users", "parameters": [
            {"name": "page", "in": "query"}, {"name": "q", "in": "query"}]}},
        "/api/v1/orders": {"get": {"summary": "list orders", "parameters": [
            {"name": "status", "in": "query"},
            {"name": "ref", "in": "query"},
            {"name": "user_id", "in": "query"},
            {"name": "redirect_url", "in": "query"},
            {"name": "amount", "in": "query"}]}},
        "/api/v1/admin/export": {"get": {"summary": "export everything"}},
    },
}

ROBOTS_TXT = "User-agent: *\nDisallow: /admin\nSitemap: /sitemap.xml\n"

SITEMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>/</loc></url>
  <url><loc>/api/v1/users</loc></url>
  <url><loc>/api/v1/orders</loc></url>
  <url><loc>/docs</loc></url>
  <url><loc>/ar/services</loc></url>
  <url><loc>/en/services/pay-commission</loc></url>
</urlset>
"""


def _write_fixture_file(path: Path, text: str) -> None:
    """Write without following a symlink planted in the output tree."""
    import os
    if path.is_symlink():
        raise ValueError(f"refusing to write fixture through symlink: {path}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)


def write_site(directory: str | Path) -> Path:
    root = Path(directory)
    if root.is_symlink():
        raise ValueError(f"refusing to write fixture through symlink: {root}")
    for sub in ("static", "api/v1"):
        target = root / sub
        if target.is_symlink() or (root / sub.split("/")[0]).is_symlink():
            raise ValueError(f"refusing to write fixture through symlink: {target}")
        target.mkdir(parents=True, exist_ok=True)
    _write_fixture_file((root / "index.html"), INDEX_HTML)
    _write_fixture_file((root / "static" / "app.js"), APP_JS)
    _write_fixture_file((root / "static" / "jquery-3.4.1.min.js"), JQUERY_JS)
    _write_fixture_file((root / "static" / "admin.js"), ADMIN_JS)
    _write_fixture_file((root / "static" / "app.js.map"), 
        json.dumps(APP_SOURCE_MAP))
    _write_fixture_file((root / "static" / "framework.js"), FRAMEWORK_JS)
    _write_fixture_file((root / "static" / "site.css"), "body{font-family:sans-serif}\n")
    _write_fixture_file((root / "openapi.json"), json.dumps(OPENAPI_JSON, indent=1))
    _write_fixture_file((root / "robots.txt"), ROBOTS_TXT)
    # Large sitemap like a real marketplace target (232 URLs): pre-crawl
    # discovery must ingest it without choking crawl/JS/API stages.
    items = "\n".join(
        f"  <url><loc>/item/{i}?ref=sitemap</loc></url>" for i in range(228))
    _write_fixture_file((root / "sitemap.xml"), 
        SITEMAP_XML.replace("</urlset>", items + "\n</urlset>"))
    _write_fixture_file((root / "api" / "v1" / "users"), 
        json.dumps({"users": [{"id": 1, "name": "fixture"}]})
    )
    _write_fixture_file((root / "api" / "v1" / "orders"), json.dumps({"orders": []}))
    return root


class _SiteHandler(BaseHTTPRequestHandler):
    """A static file server with two paths that answer like a real app."""

    root = "."

    def log_message(self, *_args) -> None:  # keep the self-test output readable
        return

    def do_GET(self) -> None:  # noqa: N802 (http.server naming)
        path = self.path.split("?", 1)[0]
        if path == "/admin/login":
            self._send(200, "text/html; charset=utf-8", ADMIN_LOGIN_HTML)
            return
        if path in SEEDED_PAGES:
            self._send(200, "text/html",
                       "<html><title>App</title><head>"
                       "<script src=\"/static/admin.js\"></script></head>"
                       "<body>seeded app page</body></html>")
            return
        if path.startswith("/admin"):
            self._send(401, "text/html",
                       "<html><title>Sign in</title><head>"
                       "<script src=\"/static/admin.js\"></script></head>"
                       "<body>auth required</body></html>")
            return
        if path == "/login":
            self._send(405, "text/plain", "method not allowed")
            return
        relative = path.lstrip("/") or "index.html"
        candidate = (Path(self.root) / relative).resolve()
        if Path(self.root).resolve() not in candidate.parents and candidate != Path(self.root).resolve():
            self._send(403, "text/plain", "no")
            return
        if candidate.is_dir():
            candidate = candidate / "index.html"
        if not candidate.exists():
            self._send(404, "text/plain", "not found")
            return
        ctype = {
            ".html": "text/html; charset=utf-8",
            ".js": "application/javascript; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".json": "application/json; charset=utf-8",
            ".txt": "text/plain; charset=utf-8",
        }.get(candidate.suffix, "application/octet-stream")
        self._send(200, ctype, candidate.read_text(encoding="utf-8", errors="replace"))

    def _send(self, status: int, content_type: str, body: str) -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Server", "FixtureServer/1.4.2")
        # Deliberately mixed posture: CSP present but unsafe-inline,
        # frame protection + nosniff + referrer present, HSTS and
        # Permissions-Policy absent, cookie missing Secure.
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; "
            "object-src 'none'; base-uri 'self'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header(
            "Set-Cookie",
            "fixture_session=fixture-value; Path=/; HttpOnly; SameSite=Lax")
        if self.path.split("?", 1)[0] == "/api/v1/users":
            self.send_header("X-RateLimit-Limit", "100")
            self.send_header("X-RateLimit-Remaining", "99")
        self.end_headers()
        self.wfile.write(payload)


def _stub_answers(kind: str, count: int, summaries: list[str] | None = None) -> list[dict]:
    _summaries = summaries or [""] * count
    if kind == "explain":
        return [
            {
                "action": "explain",
                "text": (
                    "This item is supported by independent evidence. "
                    "Review it before relying on it."
                ),
            }
            for _ in range(count)
        ]
    if kind == "secret_triage":
        # A stub that kept everything would hide the triage step: the answers are
        # read off each packet's own summary, so a candidate whose hint says
        # nothing about what it is gets dropped, exactly as a model would.
        return [
            {"action": "drop_result" if "candidate unknown" in packet_summary else "keep_result"}
            for packet_summary in _summaries
        ]
    if kind == "result_reality":
        return [{"action": "keep_result"} for _ in range(count)]
    if kind == "host_kind":
        return [{"action": "tag_host", "kind": "login_page"} for _ in range(count)]
    if kind == "deep_crawl":
        return [{"action": "crawl_shallow"} for _ in range(count)]
    if kind == "version_inference":
        return [{} for _ in range(count)]
    if kind == "advisory_lead":
        # One proposal the table will confirm (under the name it uses for the
        # component), one it has never heard of, one it will reject outright.
        answers = []
        summaries = summaries or [""] * count
        for summary in summaries:
            if "jq-lib" in summary:
                answers.append(
                    {
                        "action": "propose_advisory",
                        "advisories": [
                            {"id": "CVE-2020-11022", "component": "jquery"},
                            {"id": "CVE-2019-99999", "component": "jq-lib"},
                            {"id": "CVE-2021-41773", "component": "apache"},
                        ],
                    }
                )
            else:
                answers.append({"action": "propose_advisory", "advisories": []})
        return answers
    if kind == "correlate":
        return [{"action": "group_hosts"} for _ in range(count)]
    if kind == "js_logic_review":
        answers = []
        for packet_summary in _summaries:
            if "signal=auth_logic" in packet_summary:
                labels = ["auth_logic", "client_side_check_bypass_surface"]
            elif "signal=dynamic_request" in packet_summary:
                labels = ["dynamic_request", "sensitive_endpoint_reference"]
            elif "signal=client_validation" in packet_summary:
                labels = ["client_validation"]
            elif "signal=token_handling" in packet_summary:
                labels = ["token_handling"]
            else:
                labels = ["auth_logic"]
            answers.append({
                "action": "record_js_observation", "labels": labels,
                "note": "VERIFY: client-side logic surface; confirm "
                        "server-side enforcement manually.",
            })
        return answers
    if kind == "api_surface_review":
        answers = []
        for packet_summary in _summaries:
            low = packet_summary.lower()
            labels = []
            if "/admin" in low:
                labels.append("admin_surface")
            if "/auth" in low or "login" in low or "otp" in low:
                labels.append("auth_surface")
            if "wallet" in low or "payment" in low:
                labels.append("wallet_payment_surface")
            if "/me" in low or "kyc" in low or "settings" in low:
                labels.append("account_surface")
            if "export" in low:
                labels.append("export_surface")
            labels.append("likely_auth_required")
            answers.append({
                "action": "record_api_observation",
                "labels": list(dict.fromkeys(labels)),
                "auth_expectation": "required",
                "note": "VERIFY: sensitive surface; auth expectation "
                        "is a proposal until probe/spec evidence proves it.",
            })
        return answers
    if kind == "parameter_risk":
        answers = []
        for packet_summary in _summaries:
            low = packet_summary.lower()
            if "parameter code" in low:
                labels, level = ["token_secret"], "high"
            elif "parameter ref" in low:
                labels, level = ["object_id", "idor_candidate"], "medium"
            elif "parameter target" in low or "parameter return" in low:
                labels, level = ["redirect_url"], "medium"
            else:
                labels, level = ["generic_input"], "info"
            answers.append({
                "action": "classify_parameter", "labels": labels,
                "level": level,
                "note": "Classification from name/context only; "
                        "nothing was tested.",
            })
        return answers
    if kind == "scenario_correlation":
        # Refs are filled by the handler from allowed_refs: the stub
        # may only cite state items it was actually sent.
        return [{
            "action": "record_scenario",
            "title": "Admin/auth surface to wallet/account data (hypothesis)",
            "priority": "high",
            "steps": [
                "Verify admin login and dictionary exposure manually.",
                "Check auth/OTP policy on the cited endpoints.",
                "With authorised accounts, verify wallet/account "
                "authorisation and object ownership.",
            ],
            "evidence_refs": [],
            "note": "Hypothesis only; not tested.",
        } for _ in range(count)]
    return [{} for _ in range(count)]


class _ModelHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args) -> None:
        return

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        try:
            payload = json.loads(raw)
        except ValueError:
            self._send(400, {"error": "bad json"})
            return
        prompt = ""
        try:
            prompt = payload["contents"][0]["parts"][0]["text"]
        except (KeyError, IndexError, TypeError):
            pass
        if self.path.endswith(":countTokens"):
            self._send(200, {"totalTokens": max(1, len(prompt) // 4)})
            return
        kind = ""
        for line in prompt.splitlines():
            if line.startswith("Decision: "):
                kind = line.split("Decision: ", 1)[1].strip()
                break
        count = prompt.count('"index":') or 1
        summaries: list[str] = []
        item_kinds: list[str] = []
        try:
            items = json.loads(prompt.split("Items:", 1)[1])
            def _summary(item):
                untrusted = item.get("untrusted_evidence") or {}
                summary = untrusted.get("summary") or {}
                if isinstance(summary, dict):
                    return str(summary.get("text") or "")
                return str((item.get("packet") or {}).get("summary") or "")

            summaries = [_summary(item) for item in items]
            item_kinds = [str(item.get("kind") or kind) for item in items]
            item_ids = [str(item.get("item_id") or "") for item in items]
            evidence_ids = [list(item.get("evidence_ids") or []) for item in items]
            allowed_refs = [
                list((item.get("trusted_metadata") or {}).get(
                    "allowed_refs") or [])
                for item in items]
        except (IndexError, ValueError, AttributeError):
            summaries = [""] * count
            allowed_refs = []
        if item_kinds:
            # A merged call labels every item with its own kind; answer each item
            # against that kind, the way a real model is asked to.
            answers = []
            for i in range(len(item_kinds)):
                answer = {
                    **_stub_answers(item_kinds[i], 1, [summaries[i]])[0],
                    "item_id": item_ids[i],
                    "index": i,
                    "evidence_ids": evidence_ids[i],
                }
                if item_kinds[i] == "scenario_correlation" and allowed_refs:
                    answer["evidence_refs"] = allowed_refs[i][:3]
                answers.append(answer)
        else:
            answers = _stub_answers(kind, count, summaries)
        #: A `text/x.enum` call is answered the way the provider answers
        #: one: a bare verdict token, not a JSON array.
        generation_config = payload.get("generationConfig") or {}
        if generation_config.get("responseMimeType") == "text/x.enum" and answers:
            text = str(answers[0].get("action") or "")
        else:
            text = json.dumps(answers, ensure_ascii=False)
        self._send(200, {"candidates": [{"content": {"parts": [{"text": text}]}}]})

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def serve(handler, *, directory: str | Path | None = None) -> tuple[ThreadingHTTPServer, int]:
    if directory is not None:
        handler = type("BoundSiteHandler", (handler,), {"root": str(directory)})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


def start_site(directory: str | Path) -> tuple[ThreadingHTTPServer, int]:
    return serve(_SiteHandler, directory=directory)


def start_model_stub() -> tuple[ThreadingHTTPServer, int]:
    return serve(_ModelHandler)
