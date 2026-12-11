"""API discovery, documentation and one safe probe per endpoint.

Scope decision this file encodes: an API found on a separate domain is still
worked on, but it is marked `origin="external"` and it is only documented from
what the run already collected plus its own spec document. Nothing here fuzzes,
guesses credentials, or tries to get past an auth wall: an endpoint that answers
401 is recorded as requiring auth, and that is the whole finding.

Evidence classes, so "confirmed" means something:
  * EXTERNAL  the API's own spec document (openapi/swagger)
  * CONTENT   a literal inside a JS bundle or an HTML form
  * HTTP      a response we actually got from that endpoint

An endpoint is confirmed only when two of those classes agree. One class is
inferred, and a path that came out of a template guess stays unknown.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterable
from urllib.parse import urlsplit

from .normalize import endpoint_key
from .urlresolve import repair_url, resolve_url
from .state import Confidence, DiscoveryMethod, Endpoint, Indicator, IndicatorClass

#: Path shapes worth treating as API even when nothing else says so.
API_PATH_RE = re.compile(
    r"/(?:api|apis|rest|graphql|gql|rpc|odata|v\d+(?:\.\d+)?)(?:/|$)",
    re.I,
)

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")

#: Static files that sit under /v1/ or /api/ on plenty of sites. They are not endpoints.
STATIC_SUFFIXES = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".ico", ".webp", ".bmp",
    ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".webm", ".map", ".pdf",
)


def _is_static(path: str) -> bool:
    return path.split("?")[0].lower().endswith(STATIC_SUFFIXES)

#: `fetch("/api/x")`, `axios.post("/api/x")`, `$.ajax({url:"/api/x", method:"post"})`
_JS_CALL_RE = re.compile(
    r"""(?:fetch|axios(?:\.(?P<axios_method>get|post|put|patch|delete|head|options))?|\.open)"""
    r"""\s*\(\s*(?:"(?P<path_d>[^"\s]{1,240})"|'(?P<path_s>[^'\s]{1,240})'"""
    r"""|`(?P<path_t>(?:[^`\\]|\\.|\$\{[^}]*\}){1,300})`)""",
    re.I,
)
#: Any quoted literal that looks like an API path.
_JS_LITERAL_RE = re.compile(
    r"""["'](?P<path>/(?:api|rest|graphql|gql|rpc|v\d+)[^"'\s]{0,180})["']"""
    r"""|`(?P<path_t>/(?:api|rest|graphql|gql|rpc|v\d+)(?:[^`\\]|\\.|\$\{[^}]*\}){0,240})`""",
    re.I)
_JS_METHOD_RE = re.compile(r"""method\s*:\s*["'](?P<method>get|post|put|patch|delete|head|options)["']""", re.I)
_TEMPLATE_PARAM_RE = re.compile(r"\$\{[^}]+\}")

_FORM_RE = re.compile(r"""<form\b[^>]*>""", re.I)
_FORM_BODY_RE = re.compile(r"""<form\b[^>]*>(.*?)</form>""", re.I | re.S)
_INPUT_NAME_RE = re.compile(r"""<(?:input|select|textarea)\b[^>]*?\bname\s*=\s*["'](?P<name>[^"']+)["']""", re.I)
_ATTR_RE = re.compile(r"""(?P<name>action|method)\s*=\s*["'](?P<value>[^"']*)["']""", re.I)

SPEC_PATHS = ("/openapi.json", "/swagger.json", "/api/openapi.json", "/api/swagger.json",
              "/v3/api-docs", "/api-docs", "/api/docs", "/swagger/v1/swagger.json",
              "/.well-known/openapi.json")

#: Response headers that mean "you are not authenticated", in order of certainty.
_AUTH_CHALLENGE_HEADERS = ("www-authenticate", "x-auth-required", "x-amzn-errortype")


def _indicator(klass: IndicatorClass, name: str, value: str, ref: str) -> Indicator:
    return Indicator(klass=klass, name=name, value=value, ref=ref)


def _param_name(inner: str) -> str:
    """A real parameter name, or the honest generic `param`.

    Minified templates carry code, not names: `${encodeURIComponent(e)}`
    and `${e}` became inventory parameters literally named
    `encodeURIComponent(e)` in the live report. Only a plain identifier
    or property chain with a meaningful last segment is a name.
    """
    inner = (inner or "").strip()
    if re.fullmatch(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*", inner):
        last = inner.split(".")[-1]
        if len(last) > 1 or last in {"q", "v"}:
            return last
    return "param"


def _clean_path(path: str) -> tuple[str, list[str]]:
    """Template literals become parameters, not identifiers."""
    params = [_param_name(found[2:-1]) for found in _TEMPLATE_PARAM_RE.findall(path)]
    cleaned = _TEMPLATE_PARAM_RE.sub("{param}", path)
    return cleaned, params


def needs_recheck(endpoint) -> bool:
    """Template extraction could not resolve this path (`{param}{param}`,
    a bare `/api/${...}`): manual-recheck queue, not the main list."""
    key = getattr(endpoint, "key", "") or ""
    return "{param}{param}" in key or key.rstrip().endswith("/api/{param}")


def is_api_endpoint(endpoint) -> bool:
    """API endpoint vs normal site page - the headline distinction.

    A normal page (`/ar/services`, a login form action) is not an API
    endpoint and must not inflate the count. API requires evidence:
    an API-shaped path, a spec/Kiterunner discovery, or a JSON
    response actually observed.
    """
    path = ""
    if getattr(endpoint, "raw_urls", None):
        path = urlsplit(endpoint.raw_urls[0]).path
    if not path and getattr(endpoint, "key", ""):
        path = endpoint.key.split(" ", 1)[-1]
    if needs_recheck(endpoint):
        return False
    if API_PATH_RE.search(path or ""):
        return True
    discovery = getattr(getattr(endpoint, "discovery", None), "value", "")
    if discovery in {"openapi", "kiterunner"}:
        return True
    shape = getattr(endpoint, "response_shape", {}) or {}
    return "json" in str(shape.get("content_type", "")).lower()


def _endpoint(
    *,
    host: str,
    path: str,
    method: str,
    discovery: DiscoveryMethod,
    klass: IndicatorClass,
    ref: str,
    confidence: Confidence = Confidence.INFERRED,
    params: Iterable[str] = (),
    auth: str = "",
    response_shape: dict[str, str] | None = None,
    origin: str = "in_scope",
) -> Endpoint:
    path, template_params = _clean_path(path)
    url = path if "://" in path else f"https://{host}{path if path.startswith('/') else '/' + path}"
    url = repair_url(url)[0]  # never inventory a corrupt nested path
    key = endpoint_key(url, method)
    query_params = sorted({p.split("=", 1)[0] for p in urlsplit(url).query.split("&") if p})
    return Endpoint(
        key=key,
        host=host,
        method=method.upper(),
        raw_urls=[url],
        discovery=discovery,
        confidence=confidence,
        indicators=[_indicator(klass, discovery.value, path, ref)],
        source_refs=[ref],
        params=sorted({*template_params, *query_params, *params}),
        auth=auth,
        response_shape=response_shape or {},
        origin=origin,
    )


# --------------------------------------------------------------------------- #
# Sources
# --------------------------------------------------------------------------- #


def from_js(text: str, *, host: str, file: str, origin: str = "in_scope") -> list[Endpoint]:
    """Calls and literals inside a bundle. The method is only taken when the code
    states it; a bare literal is recorded as GET-unknown rather than invented."""
    found: list[Endpoint] = []
    for match in _JS_CALL_RE.finditer(text):
        method = (match.group("axios_method") or "").lower()
        if not method:
            window = text[match.end(): match.end() + 240].split(";")[0]
            stated = _JS_METHOD_RE.search(window)
            method = stated.group("method").lower() if stated else "get"
        path = (match.group("path_d") or match.group("path_s")
                or match.group("path_t") or "").replace(" ", "")
        target_host = host
        if "://" in path:
            parts = urlsplit(path)
            target_host = (parts.hostname or host).lower()
            if target_host != host:
                origin = "external"
            path = parts.path + (f"?{parts.query}" if parts.query else "")
        if _is_static(path):
            continue
        # A fetch() to a normal page route is navigation, not an API
        # endpoint. Only API-shaped paths count here; page routes are
        # already in the page inventory.
        if not API_PATH_RE.search(path):
            continue
        found.append(
            _endpoint(
                host=target_host, path=path, method=method,
                discovery=DiscoveryMethod.JS_LITERAL,
                klass=IndicatorClass.CONTENT, ref=f"{file}#{_line(text, match.start())}",
                origin=origin,
            )
        )
    for match in _JS_LITERAL_RE.finditer(text):
        path = (match.group("path") or match.group("path_t") or "").replace(" ", "")
        if _is_static(path):
            continue
        cleaned, _ = _clean_path(path)
        if any(cleaned in e.key or path in e.raw_urls[0] for e in found):
            continue
        found.append(
            _endpoint(
                host=host, path=path, method="get",
                discovery=DiscoveryMethod.JS_LITERAL,
                klass=IndicatorClass.CONTENT, ref=f"{file}#{_line(text, match.start())}",
                origin=origin,
            )
        )
    return found


def _line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def extract_form_params(html: str) -> list[dict]:
    """Every form's action, method and input/select/textarea names.

    The names are the parameter inventory for a page: `from_html` turns
    them into endpoint params, `inventory.parameters_from_html` turns them
    into `Parameter` rows. A form with no named inputs still returns its
    action/method, so the caller can tell "a form was here" from "no form".
    """
    forms: list[dict] = []
    for match in _FORM_BODY_RE.finditer(html or ""):
        tag = match.group(0)
        # _FORM_BODY_RE's group(0) starts at <form ...>; attrs live in the tag.
        open_tag = re.match(r"<form\b[^>]*>", tag, re.I)
        attrs = {m.group("name").lower(): m.group("value")
                 for m in _ATTR_RE.finditer(open_tag.group(0) if open_tag else "")}
        body = match.group(1) or ""
        params = [m.group("name") for m in _INPUT_NAME_RE.finditer(body)]
        forms.append({
            "action": attrs.get("action") or "",
            "method": (attrs.get("method") or "get").lower(),
            "params": params,
        })
    if not forms:
        # A form without a closing </form> (common in the wild) still counts.
        for form in _FORM_RE.finditer(html or ""):
            tag = form.group(0)
            attrs = {m.group("name").lower(): m.group("value") for m in _ATTR_RE.finditer(tag)}
            forms.append({
                "action": attrs.get("action") or "",
                "method": (attrs.get("method") or "get").lower(),
                "params": [],
            })
    return forms


def from_html(html: str, *, host: str, page_url: str) -> list[Endpoint]:
    """Forms are an API surface too: they say the method and the action.

    The endpoint's params now include the form's input/select/textarea
    names (not just the action's query string): a login form's `username`
    and `password` are parameters the site actually accepts.
    """
    found: list[Endpoint] = []
    for form in extract_form_params(html):
        action = form.get("action") or ""
        if not action or action.startswith(("javascript:", "#")):
            continue
        method = form.get("method") or "get"
        # Form actions resolve against the page (RFC 3986), so a
        # relative action="api/login" on /ar/ is /ar/api/login.
        path = urlsplit(resolve_url(page_url, action)).path or "/"
        if not API_PATH_RE.search(path):
            # A normal page form (login/search) is a site page; its
            # inputs still enter the site parameter inventory via
            # inventory.parameters_from_html. It is not an API endpoint.
            continue
        found.append(
            _endpoint(
                host=host, path=path, method=method,
                discovery=DiscoveryMethod.HTML_LINK,
                klass=IndicatorClass.CONTENT, ref=f"{page_url}#form",
                params=form.get("params", []),
            )
        )
    return found


def from_openapi(doc: dict[str, Any], *, host: str, spec_url: str) -> list[Endpoint]:
    """The spec is the strongest single source: it states method, params and security."""
    found: list[Endpoint] = []
    paths = doc.get("paths") or {}
    schemes = list((doc.get("components", {}).get("securitySchemes") or {}).keys())
    if not schemes:
        schemes = [s for s in (doc.get("securityDefinitions") or {}).keys()]
    global_security = doc.get("security") or []
    for path, operations in paths.items():
        if not isinstance(operations, dict):
            continue
        shared_params = [
            p.get("name") for p in operations.get("parameters", []) if isinstance(p, dict) and p.get("name")
        ]
        for method, operation in operations.items():
            if method.lower() not in HTTP_METHODS or not isinstance(operation, dict):
                continue
            params = list(shared_params)
            params += [
                p.get("name") for p in operation.get("parameters", []) if isinstance(p, dict) and p.get("name")
            ]
            body = operation.get("requestBody") or {}
            if isinstance(body, dict) and body.get("content"):
                params.append("body")
            security = operation.get("security", global_security)
            auth = "required" if security else "none"
            shape: dict[str, str] = {}
            for status, response in (operation.get("responses") or {}).items():
                if isinstance(response, dict) and response.get("content"):
                    shape[str(status)] = ",".join(sorted(response["content"].keys()))
            found.append(
                _endpoint(
                    host=host, path=path, method=method,
                    discovery=DiscoveryMethod.OPENAPI,
                    klass=IndicatorClass.EXTERNAL, ref=spec_url,
                    confidence=Confidence.INFERRED, params=params, auth=auth,
                    response_shape=shape,
                )
            )
    return found


def from_observation(
    *,
    host: str,
    url: str,
    method: str,
    status_code: int,
    content_type: str,
    body_sample: str = "",
) -> Endpoint | None:
    """An endpoint we actually called. HTTP evidence, so it can confirm a JS hit."""
    path = urlsplit(url).path
    if not API_PATH_RE.search(path) and "json" not in content_type.lower():
        return None
    shape = {"status": str(status_code), "content_type": content_type.split(";")[0].strip()}
    keys = top_keys(body_sample)
    if keys:
        shape["top_keys"] = ",".join(keys)
    return _endpoint(
        host=host, path=url, method=method,
        discovery=DiscoveryMethod.OBSERVED,
        klass=IndicatorClass.HTTP, ref=url,
        response_shape=shape,
    )


def api_bases_from_urls(urls: Iterable[str]) -> list[str]:
    """Distinct API bases: scheme://host + the first API-shaped segment.

    `/api/v1/users` and `/api/v1/orders` share the base `https://host/api/v1`;
    `/graphql` on a host is the base `https://host/graphql`. A base is what
    Kiterunner scans — one scan per base, not one per endpoint — so the
    crawl's many API URLs collapse to a handful of scans.
    """
    bases: list[str] = []
    seen: set[str] = set()
    for raw in urls:
        parts = urlsplit(raw or "")
        if not parts.hostname:
            continue
        match = API_PATH_RE.search(parts.path or "")
        if not match:
            continue
        segments = [s for s in (parts.path or "").split("/") if s]
        if not segments:
            continue
        if segments[0].lower() in {"api", "apis", "rest"} and len(segments) >= 2 \
                and re.match(r"v?\d+(?:\.\d+)?$", segments[1], re.I):
            prefix = "/" + "/".join(segments[:2])
        else:
            prefix = "/" + segments[0]
        base = f"{parts.scheme or 'https'}://{parts.netloc}{prefix}"
        if base not in seen:
            seen.add(base)
            bases.append(base)
    return sorted(bases)


_KR_PRETTY_RE = re.compile(
    r"^(?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+"
    r"(?P<status>\d{3})\s+\[[^\]]*\]\s+(?P<url>https?://\S+)",
    re.I,
)


def parse_kiterunner_output(text: str, *, host: str = "") -> list[Endpoint]:
    """Parse `kr scan -o json` output, tolerantly.

    The exact `-o json` object shape was not pinned down, so this accepts
    every shape Kiterunner is known to emit and ignores the rest instead of
    crashing on it:

    * JSON lines, one object per hit, with `url`/`path`/`endpoint`,
      `method` and `status`/`status_code` (a top-level JSON array works too);
    * pretty-text lines: `GET 200 [1876, 402, 58] https://host/api/v1/users`.

    A hit is one HTTP observation, so it carries the HTTP indicator class
    and `INFERRED` confidence — it becomes `CONFIRMED` only when another
    class (a JS literal, a spec) agrees with it in `merge`. A line that
    parses as neither shape is skipped, never invented into an endpoint.
    """
    found: list[Endpoint] = []
    if not text:
        return found
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    for line in lines:
        endpoint: Endpoint | None = None
        if line.startswith("{") or line.startswith("["):
            try:
                parsed = json.loads(line)
            except ValueError:
                parsed = None
            objects = parsed if isinstance(parsed, list) else ([parsed] if isinstance(parsed, dict) else [])
            for obj in objects:
                endpoint = _kiterunner_object(obj, host=host)
                if endpoint is not None:
                    found.append(endpoint)
            if parsed is not None:
                continue
        match = _KR_PRETTY_RE.match(line)
        if match:
            url = match.group("url")
            target_host = urlsplit(url).hostname or host
            endpoint = _endpoint(
                host=target_host, path=url, method=match.group("method").lower(),
                discovery=DiscoveryMethod.KITERUNNER,
                klass=IndicatorClass.HTTP, ref="kiterunner",
                response_shape={"status": match.group("status")},
            )
            found.append(endpoint)
    return found


def _kiterunner_object(obj: dict, *, host: str) -> Endpoint | None:
    if not isinstance(obj, dict):
        return None
    url = str(obj.get("url") or obj.get("endpoint") or obj.get("path") or "")
    if not url:
        return None
    if "://" not in url:
        url = f"https://{host or 'unknown.invalid'}{url if url.startswith('/') else '/' + url}"
    target_host = urlsplit(url).hostname or host
    if not target_host:
        return None
    status = obj.get("status") or obj.get("status_code") or obj.get("code")
    shape = {"status": str(status)} if status else {}
    method = str(obj.get("method") or "GET").lower()
    if method not in HTTP_METHODS:
        method = "get"
    return _endpoint(
        host=target_host, path=url, method=method,
        discovery=DiscoveryMethod.KITERUNNER,
        klass=IndicatorClass.HTTP, ref="kiterunner",
        response_shape=shape,
    )


def top_keys(body: str, *, limit: int = 12) -> list[str]:
    """Top-level keys only: enough to describe the shape, not to copy the data."""
    text = (body or "").strip()
    if not text or text[0] not in "[{":
        return []
    try:
        parsed = json.loads(text[:200_000])
    except (ValueError, RecursionError):
        return []
    if isinstance(parsed, dict):
        return sorted(parsed.keys())[:limit]
    if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
        return ["[]"] + sorted(parsed[0].keys())[: limit - 1]
    return []


# --------------------------------------------------------------------------- #
# Merge and probing
# --------------------------------------------------------------------------- #


def merge(endpoints: Iterable[Endpoint]) -> list[Endpoint]:
    """One row per endpoint identity, with every class that saw it."""
    merged: dict[str, Endpoint] = {}
    for endpoint in endpoints:
        existing = merged.get(endpoint.key)
        if existing is None:
            merged[endpoint.key] = endpoint.model_copy(deep=True)
            continue
        for url in endpoint.raw_urls:
            if url not in existing.raw_urls:
                existing.raw_urls.append(url)
        for ref in endpoint.source_refs:
            if ref not in existing.source_refs:
                existing.source_refs.append(ref)
        for indicator in endpoint.indicators:
            if indicator.name not in {i.name for i in existing.indicators}:
                existing.indicators.append(indicator)
        existing.params = sorted({*existing.params, *endpoint.params})
        existing.auth = existing.auth or endpoint.auth
        for key, value in endpoint.response_shape.items():
            existing.response_shape.setdefault(key, value)
        if endpoint.origin == "external":
            existing.origin = "external"
    for endpoint in merged.values():
        classes = endpoint.independent_classes()
        if len(classes) >= 2:
            endpoint.confidence = Confidence.CONFIRMED
        elif len(classes) == 1:
            endpoint.confidence = Confidence.INFERRED
        else:
            endpoint.confidence = Confidence.UNKNOWN
    return sorted(merged.values(), key=lambda e: (e.host, e.key))


@dataclass(frozen=True)
class ProbePlan:
    """One request. Read-only by construction: GET or HEAD, no body, no params added."""

    url: str
    method: str
    reason: str


def probe_plan(
    endpoint: Endpoint, *, base_url: str = "", methods: list[str] | None = None
) -> ProbePlan | None:
    """A GET against the concrete URL we already know, never a templated one.

    Write methods are not probed: a POST with no body can still create a row on
    a badly written endpoint, and "does it exist" does not need one. The
    operator's `api_probe_methods` decides which read methods are allowed, and
    anything outside GET/HEAD is refused here rather than filtered later.
    """
    allowed = {m.strip().upper() for m in (methods or ["GET", "HEAD"]) if m.strip()}
    allowed &= {"GET", "HEAD"}
    if endpoint.method.upper() not in allowed:
        return None
    concrete = next((u for u in endpoint.raw_urls if "{" not in u), "")
    if not concrete:
        return None
    return ProbePlan(concrete, endpoint.method.upper(), "read-only existence and auth check")


def classify_probe(
    *,
    status_code: int,
    headers: dict[str, str],
    content_type: str,
    body: str = "",
) -> tuple[str, dict[str, str], list[str]]:
    """(auth requirement, response shape, methods the endpoint advertises)."""
    lowered = {k.lower(): v for k, v in headers.items()}
    shape = {"status": str(status_code), "content_type": content_type.split(";")[0].strip()}
    keys = top_keys(body)
    if keys:
        shape["top_keys"] = ",".join(keys)
    methods = [m.strip().upper() for m in (lowered.get("allow", "") or "").split(",") if m.strip()]
    if status_code in (401, 403) or any(h in lowered for h in _AUTH_CHALLENGE_HEADERS):
        auth = "required"
    elif 200 <= status_code < 300:
        auth = "none"
    elif status_code == 404:
        auth = "unknown"
    else:
        auth = "unknown"
    if "www-authenticate" in lowered:
        shape["challenge"] = lowered["www-authenticate"].split(",")[0][:60]
    return auth, shape, methods


def spec_probe_urls(base_url: str, *, limit: int = 3) -> list[str]:
    """Where an OpenAPI document usually sits. A handful of GETs, then stop."""
    root = base_url.rstrip("/")
    return [root + path for path in SPEC_PATHS[: max(0, limit)]]


_JS_ROUTE_RE = re.compile(
    r"""["'`](/(?:[A-Za-z0-9._~-]+/)*[A-Za-z0-9._~-]+(?:\?[^"'`\s]*)?)["'`]"""
)
_ROUTE_SKIP = ("/api/", "/_next/", "/static/", "/assets/")


def extract_js_routes(text: str) -> list[str]:
    """Page routes that exist ONLY inside JS (router.push, href strings,
    route tables) - what jsluice (-jsl) used to surface for katana.

    Without -jsl, katana -jc parses API endpoints but page routes in
    bundles would be lost unless we extract them ourselves. API paths
    and static assets are excluded (handled elsewhere); exact
    duplicates only are dropped, order preserved."""
    routes: list[str] = []
    seen: set[str] = set()
    for match in _JS_ROUTE_RE.finditer(text or ""):
        path = match.group(1)
        if path in seen or len(path) < 2:
            continue
        if path.startswith(_ROUTE_SKIP) or _is_static(path):
            continue
        if "${" in path or path.endswith((".json", ".xml", ".txt")):
            continue
        seen.add(path)
        routes.append(path)
    return routes
