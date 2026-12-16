"""API discovery, documentation and one safe probe per endpoint.

Scope decision this file encodes (phase-1 audit, point 4): every API base /
endpoint host is classified uniformly as in-scope, external or unknown
(`classify_api_host`).  An external or unknown API is documented from what
the run already collected - it is never actively probed, spec-fetched or
Kiterunner-scanned, in any mode.  Nothing here fuzzes, guesses credentials,
or tries to get past an auth wall: an endpoint that answers 401 is recorded
as requiring auth, and that is the whole finding.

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
_TEMPLATE_PARAM_RE = re.compile(r"\$\{[^}]+\}")

_FORM_RE = re.compile(r"""<form\b[^>]*>""", re.I)
_FORM_BODY_RE = re.compile(r"""<form\b[^>]*>(.*?)</form>""", re.I | re.S)
_INPUT_NAME_RE = re.compile(r"""<(?:input|select|textarea)\b[^>]*?\bname\s*=\s*["'](?P<name>[^"']+)["']""", re.I)
_ATTR_RE = re.compile(r"""(?P<name>action|method)\s*=\s*["'](?P<value>[^"']*)["']""", re.I)

SPEC_PATHS = ("/openapi.json", "/swagger.json", "/api/openapi.json", "/api/swagger.json",
              "/v3/api-docs", "/api-docs", "/api/docs", "/swagger/v1/swagger.json",
              "/.well-known/openapi.json")

#: The three common spec locations tried for every API host first
#: (v1.17). The remaining SPEC_PATHS are tried only when HTML/JS
#: already signals a spec (swagger/openapi/api-docs reference), so
#: spec discovery stays bounded without losing signalled specs.
COMMON_SPEC_PATHS = SPEC_PATHS[:3]
SIGNAL_SPEC_PATHS = SPEC_PATHS[3:]

#: Response headers that mean "you are not authenticated", in order of certainty.
_AUTH_CHALLENGE_HEADERS = ("www-authenticate", "x-auth-required", "x-amzn-errortype")


def _indicator(klass: IndicatorClass, name: str, value: str, ref: str) -> Indicator:
    return Indicator(klass=klass, name=name, value=value, ref=ref)


def classify_api_host(host: str, allowed_domains: Iterable[str],
                      *, scope_only: bool = False, apex_host: str = "") -> str:
    """Uniform API scope class: "in_scope" | "external" | "unknown".

    Unknown is for a host we cannot even name (empty/malformed) - it is
    treated like external for probing (never actively touched) but kept
    distinct in the record, because "we could not tell" is not "third
    party".  `scope_only` (-d) narrows in-scope to the apex alone.
    """
    name = (host or "").strip().lower().rstrip(".")
    if name.startswith("["):  # [::1]:8443
        name = name[1:].split("]", 1)[0]
    elif name.count(":") == 1:
        name = name.split(":", 1)[0]
    if not name or " " in name or "/" in name or name == "unknown.invalid":
        return "unknown"
    if scope_only:
        apex = (apex_host or "").strip().lower().rstrip(".").split(":")[0]
        return "in_scope" if apex and name == apex else "external"
    for domain in allowed_domains or []:
        domain = str(domain).strip().lower().rstrip(".")
        if domain.startswith("["):
            domain = domain[1:].split("]", 1)[0]
        elif domain.count(":") == 1:
            domain = domain.split(":", 1)[0]
        if domain and (name == domain or name.endswith("." + domain)):
            return "in_scope"
    return "external"


def classify_api_base(base: str, allowed_domains: Iterable[str],
                      *, scope_only: bool = False, apex_host: str = "") -> str:
    """Scope class of an API base URL (see `classify_api_host`)."""
    host = urlsplit(base or "").hostname or ""
    return classify_api_host(host, allowed_domains,
                             scope_only=scope_only, apex_host=apex_host)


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
    a bare `/api/${...}`), or the URL was built dynamically in JS
    (point 14): manual-recheck queue, not the main list."""
    if getattr(endpoint, "dynamic_candidate", False):
        return True
    key = getattr(endpoint, "key", "") or ""
    path = urlsplit(key.split(" ", 1)[-1]).path if key else ""
    return "{param}{param}" in path or path.rstrip("/").endswith("/api/{param}")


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
        path = urlsplit(endpoint.key.split(" ", 1)[-1]).path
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
    scheme: str = "https",
    source_class: str = "",
    dynamic_candidate: bool = False,
    notes: Iterable[str] = (),
) -> Endpoint:
    path, template_params = _clean_path(path)
    # Scheme is part of endpoint identity: a relative path found on an
    # http host must not be inventoried as a second https endpoint.
    scheme = scheme if scheme in ("http", "https") else "https"
    url = path if "://" in path else f"{scheme}://{host}{path if path.startswith('/') else '/' + path}"
    url = repair_url(url)[0]  # never inventory a corrupt nested path
    url_host = (urlsplit(url).hostname or "").lower()
    if url_host:
        host = url_host
    key = endpoint_key(url, method)
    query_params = sorted({p.split("=", 1)[0] for p in urlsplit(url).query.split("&") if p})
    return Endpoint(
        key=key,
        host=host,
        method=method.upper(),
        raw_urls=[url],
        discovery=discovery,
        confidence=confidence,
        indicators=[_indicator(
            klass,
            f"js_{source_class}" if source_class else discovery.value,
            path, ref)],
        source_refs=[ref],
        params=sorted({*template_params, *query_params, *params}),
        auth=auth,
        source_class=source_class,
        dynamic_candidate=dynamic_candidate,
        notes=list(notes),
        response_shape=response_shape or {},
        origin=origin,
    )


# --------------------------------------------------------------------------- #
# Sources
# --------------------------------------------------------------------------- #


# -- JS call extraction (point 14) ------------------------------------------ #
#
# No AST dependency: a small balanced scanner over call sites. It knows
# fetch(), XMLHttpRequest.open(method, url), axios (verb helpers, config
# object, .request), jQuery ($.ajax config / $.get / $.post / $.getJSON),
# template literals and string concatenation. Every endpoint records its
# source class - static_string | fetch | xhr | library | dynamic_candidate.
# A URL built from variables whose skeleton is a complete API path with
# whole-segment placeholders is a normal endpoint with parameters; a URL
# whose base or a partial segment is dynamic is recorded as a
# dynamic_candidate skeleton for manual recheck - never invented into a
# concrete endpoint, never probed, never headline-counted.

_CALL_SITE_RE = re.compile(
    r"""(?P<kind>fetch|axios(?:\s*\.\s*(?P<axios_method>get|post|put|patch|delete|head|options|request))?"""
    r"""|(?:\$|jQuery)\s*\.\s*(?P<jq_method>ajax|getJSON|get|post|put|delete)"""
    r"""|\.\s*open)\s*\(""",
    re.I,
)


def _scan_balanced(text: str, start: int) -> tuple[str, int]:
    """(inside, index_after_close) for the '(' at start-1... start is just
    past '('. Strings, templates (with ${} nesting) and comments are
    respected so a ')' inside a literal cannot end the call early."""
    depth = 1
    index = start
    quote = ""
    while index < len(text):
        char = text[index]
        if quote:
            if char == "\\":
                index += 2
                continue
            if quote == "`" and char == "$" and text[index + 1:index + 2] == "{":
                _inner, index = _scan_braces(text, index + 2)
                continue
            if char == quote:
                quote = ""
            index += 1
            continue
        if char in "\"'`":
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth == 0:
                return text[start:index], index + 1
        index += 1
    return text[start:], len(text)


def _scan_braces(text: str, start: int) -> tuple[str, int]:
    """Inside of a ${...} starting just past '${'."""
    depth = 1
    index = start
    quote = ""
    while index < len(text):
        char = text[index]
        if quote:
            if char == "\\":
                index += 2
                continue
            if char == quote:
                quote = ""
            index += 1
            continue
        if char in "\"'`":
            quote = char
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[start:index], index + 1
        index += 1
    return text[start:], len(text)


def _split_top_level(expr: str, separator: str = ",") -> list[str]:
    """Split on a separator that is not inside strings/templates/brackets."""
    parts: list[str] = []
    depth = 0
    quote = ""
    start = 0
    index = 0
    while index < len(expr):
        char = expr[index]
        if quote:
            if char == "\\":
                index += 2
                continue
            if quote == "`" and char == "$" and expr[index + 1:index + 2] == "{":
                _inner, index = _scan_braces(expr, index + 2)
                continue
            if char == quote:
                quote = ""
            index += 1
            continue
        if char in "\"'`":
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == separator and depth == 0:
            parts.append(expr[start:index])
            start = index + 1
        index += 1
    parts.append(expr[start:])
    return [part.strip() for part in parts]


_STRING_RE = re.compile(r"""^"(?P<d>(?:[^"\\]|\\.)*)"$|^'(?P<s>(?:[^'\\]|\\.)*)'$""", re.S)


def _string_value(expr: str) -> str | None:
    match = _STRING_RE.match(expr.strip())
    if not match:
        return None
    value = match.group("d") if match.group("d") is not None else match.group("s")
    return value.replace("\\/", "/").replace('\\"', '"').replace("\\'", "'")


def _template_parts(expr: str) -> list[tuple[str, str]] | None:
    """`a${x}b` -> [('lit','a'), ('dyn','x'), ('lit','b')]; None if the
    expression is not exactly one template literal."""
    expr = expr.strip()
    if len(expr) < 2 or expr[0] != "`":
        return None
    parts: list[tuple[str, str]] = []
    literal: list[str] = []
    index = 1
    while index < len(expr):
        char = expr[index]
        if char == "\\" and index + 1 < len(expr):
            literal.append(expr[index + 1])
            index += 2
            continue
        if char == "`":
            if expr[index + 1:].strip():
                return None  # trailing code: not a plain template
            parts.append(("lit", "".join(literal)))
            return parts
        if char == "$" and expr[index + 1:index + 2] == "{":
            inner, index = _scan_braces(expr, index + 2)
            parts.append(("lit", "".join(literal)))
            literal = []
            parts.append(("dyn", inner.strip()))
            continue
        literal.append(char)
        index += 1
    return None


def _eval_url_expr(expr: str) -> tuple[str, list[str], bool] | None:
    """Evaluate a JS URL expression to (skeleton, param_names, dynamic).

    Literal parts are kept verbatim; each dynamic part becomes {param}
    (named from the expression when it is a plain identifier chain).
    `dynamic` is True when the skeleton cannot be trusted as a complete
    path: a dynamic base/prefix, a partial-segment dynamic part, or
    adjacent dynamic parts. None when there is no literal API-shaped
    part at all - a bare variable is not an endpoint we may invent.
    """
    expr = (expr or "").strip()
    if not expr:
        return None
    if expr.startswith("(") and expr.endswith(")"):
        inner, end = _scan_balanced(expr, 1)
        if end == len(expr):
            return _eval_url_expr(inner)
    pieces: list[tuple[str, str]] = []
    for part in _split_top_level(expr, "+"):
        if not part:
            continue
        literal = _string_value(part)
        if literal is not None:
            pieces.append(("lit", literal))
            continue
        template = _template_parts(part)
        if template is not None:
            pieces.extend(template)
            continue
        # encodeURIComponent(x) / String(x): the dynamic value inside.
        wrapped = re.match(r"^(?:encodeURIComponent|encodeURI|String)\s*\(", part)
        if wrapped:
            inner, _end = _scan_balanced(part, wrapped.end())
            pieces.append(("dyn", inner.strip()))
            continue
        pieces.append(("dyn", part))
    if not any(kind == "lit" and value for kind, value in pieces):
        return None
    skeleton_parts: list[str] = []
    params: list[str] = []
    dynamic = False
    for position, (kind, value) in enumerate(pieces):
        if kind == "lit":
            skeleton_parts.append(value)
            continue
        params.append(_param_name(value))
        before = skeleton_parts[-1] if skeleton_parts else ""
        after = pieces[position + 1][1] if position + 1 < len(pieces) \
            and pieces[position + 1][0] == "lit" else ""
        if position == 0 or not before:
            dynamic = True  # dynamic base: host/prefix unknown
        elif not before.endswith("/") and not before.endswith("=") \
                and not before.endswith("&") and not before.endswith("?"):
            dynamic = True  # partial segment: /api/user-{id}
        if after and not after.startswith(("/", "?", "&", "#")):
            dynamic = True  # dynamic part glued to more literal text
        if position + 1 < len(pieces) and pieces[position + 1][0] == "dyn":
            dynamic = True  # adjacent dynamics: shape unknowable
        skeleton_parts.append("{param}")
    skeleton = "".join(skeleton_parts).replace(" ", "")
    return skeleton, params, dynamic


def _config_value(config: str, *keys: str) -> str:
    """The raw value expression for a key in a JS object literal."""
    for key in keys:
        match = re.search(rf"""(?:^|[,{{])\s*["']?{key}["']?\s*:\s*""", config)
        if match:
            rest = config[match.end():]
            return _split_top_level(rest, ",")[0].strip().rstrip("}").strip()
    return ""


def _method_from(expr: str, default: str = "get") -> str:
    value = _string_value(expr or "")
    if value and value.lower() in HTTP_METHODS:
        return value.lower()
    return default


def from_js(text: str, *, host: str, file: str, origin: str = "in_scope",
            scheme: str = "https") -> list[Endpoint]:
    """Calls and literals inside a bundle, each with its source class.

    The method is only taken when the code states it; a bare literal is
    recorded as GET rather than an invented verb. Dynamic URL skeletons
    are recorded as dynamic_candidate rows for manual recheck.
    """
    found: list[Endpoint] = []
    seen_keys: set[str] = set()

    def add(*, path: str, method: str, source_class: str, offset: int,
            params: Iterable[str] = (), dynamic: bool = False) -> None:
        target_host = host
        endpoint_origin = origin
        if "://" in path:
            parts = urlsplit(path)
            target_host = (parts.hostname or host).lower()
            if target_host != host.lower().split(":")[0]:
                endpoint_origin = "external"
            # Keep the full URL: scheme and port are endpoint identity
            # (stripping to the path reinvented https://host:443 for an
            # http://host:8080 call).
            if _is_static(parts.path) or not API_PATH_RE.search(parts.path):
                return
        if _is_static(path) or not API_PATH_RE.search(path):
            return
        if dynamic:
            source_class = "dynamic_candidate"
            if endpoint_origin == "in_scope" and (
                    not path.startswith("/")
                    or path.lstrip("/").startswith("{param}")):
                # Dynamic base: the host itself is a guess.
                endpoint_origin = "unknown"
        notes = []
        if dynamic:
            notes.append(
                "dynamic URL candidate from JS: skeleton only, needs "
                "manual recheck - not a confirmed endpoint, never probed")
        endpoint = _endpoint(
            host=target_host, path=path, method=method,
            discovery=DiscoveryMethod.JS_LITERAL,
            klass=IndicatorClass.CONTENT,
            ref=f"{file}#{_line(text, offset)}",
            confidence=(Confidence.UNKNOWN if dynamic
                        else Confidence.INFERRED),
            params=params, origin=endpoint_origin, scheme=scheme,
            source_class=source_class, dynamic_candidate=dynamic,
            notes=notes,
        )
        identity = (endpoint.key, endpoint.dynamic_candidate)
        if identity in seen_keys:
            return
        seen_keys.add(identity)
        found.append(endpoint)

    for match in _CALL_SITE_RE.finditer(text):
        kind = match.group("kind").lower().replace(" ", "")
        inside, _end = _scan_balanced(text, match.end())
        args = _split_top_level(inside) if inside.strip() else []
        if not args:
            continue
        method = "get"
        source_class = "fetch"
        url_expr = ""
        if kind == "fetch":
            url_expr = args[0]
            if len(args) > 1:
                method = _method_from(_config_value(args[1], "method"))
        elif kind.startswith("axios"):
            source_class = "library"
            verb = (match.group("axios_method") or "").lower()
            if verb and verb != "request":
                method = verb
                url_expr = args[0]
            elif args[0].lstrip().startswith("{"):
                url_expr = _config_value(args[0], "url")
                method = _method_from(_config_value(args[0], "method", "type"))
            else:
                url_expr = args[0]
                if len(args) > 1:
                    method = _method_from(_config_value(args[1], "method"))
        elif kind.startswith("$") or kind.startswith("jquery"):
            source_class = "library"
            verb = (match.group("jq_method") or "").lower()
            if verb == "ajax":
                if args[0].lstrip().startswith("{"):
                    url_expr = _config_value(args[0], "url")
                    method = _method_from(
                        _config_value(args[0], "method", "type"))
                else:
                    url_expr = args[0]
                    if len(args) > 1:
                        method = _method_from(
                            _config_value(args[1], "method", "type"))
            else:
                method = "post" if verb == "post" else "get"
                url_expr = args[0]
        elif kind.endswith("open"):
            # XMLHttpRequest.open(method, url). window.open(url) and
            # friends have a non-method first argument: not an API call.
            stated = _string_value(args[0])
            if stated is None or stated.lower() not in HTTP_METHODS:
                continue
            if len(args) < 2:
                continue
            method = stated.lower()
            source_class = "xhr"
            url_expr = args[1]
        evaluated = _eval_url_expr(url_expr)
        if evaluated is None:
            continue
        skeleton, params, dynamic = evaluated
        add(path=skeleton, method=method, source_class=source_class,
            offset=match.start(), params=params, dynamic=dynamic)

    for match in _JS_LITERAL_RE.finditer(text):
        path = (match.group("path") or match.group("path_t") or "").replace(" ", "")
        if _is_static(path):
            continue
        cleaned, _params = _clean_path(path)
        if any(cleaned in e.key for e in found):
            continue
        add(path=path, method="get", source_class="static_string",
            offset=match.start())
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
    return from_forms(extract_form_params(html), host=host, page_url=page_url)


def from_forms(forms, *, host: str, page_url: str) -> list[Endpoint]:
    """Same as from_html, from already-extracted forms (HTML cache).

    The shared HTML cache stores extracted forms, not bodies; this
    produces byte-identical endpoints to parsing the body again.
    """
    found: list[Endpoint] = []
    for form in forms or []:
        action = form.get("action") or ""
        if not action or action.startswith(("javascript:", "#")):
            continue
        method = form.get("method") or "get"
        # Form actions resolve against the page (RFC 3986), so a
        # relative action="api/login" on /ar/ is /ar/api/login.
        resolved = resolve_url(page_url, action)
        path = urlsplit(resolved).path or "/"
        if not API_PATH_RE.search(path):
            # A normal page form (login/search) is a site page; its
            # inputs still enter the site parameter inventory via
            # inventory.parameters_from_html. It is not an API endpoint.
            continue
        found.append(
            _endpoint(
                host=host, path=resolved, method=method,
                discovery=DiscoveryMethod.HTML_LINK,
                origin=("external" if (urlsplit(resolved).hostname or host).lower()
                        != host.lower().split(":")[0] else "in_scope"),
                klass=IndicatorClass.CONTENT, ref=f"{page_url}#form",
                params=form.get("params", []),
            )
        )
    return found


def _resolve_ref(doc: dict, node):
    """Local $ref resolution (#/components/...), bounded and cycle-safe."""
    seen = 0
    while isinstance(node, dict) and isinstance(node.get("$ref"), str) \
            and node["$ref"].startswith("#/") and seen < 8:
        target = doc
        for part in node["$ref"][2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if not isinstance(target, dict) or part not in target:
                return node
            target = target[part]
        merged = dict(target) if isinstance(target, dict) else target
        if isinstance(merged, dict):
            for key, value in node.items():
                if key != "$ref":
                    merged.setdefault(key, value)
        node = merged
        seen += 1
    return node


def _openapi_servers(doc: dict, *, spec_url: str, host: str) -> list[dict]:
    """Server bases from OpenAPI 3 `servers` or Swagger 2 host/basePath.

    Each entry: {url, scheme, host, port, base_path, unresolved}.
    Server variables take their declared default (enum first value as a
    fallback); a variable with neither stays {var} and marks the server
    unresolved - its endpoints are documented, never probed. Relative
    server URLs resolve against the spec URL, preserving scheme/host/
    port in endpoint identity (phase-1 point 5)."""
    servers: list[dict] = []

    def add(raw_url: str, variables: dict | None = None) -> None:
        url = str(raw_url or "").strip()
        unresolved = False
        for name, spec in (variables or {}).items():
            if not isinstance(spec, dict):
                continue
            value = spec.get("default")
            if value is None and spec.get("enum"):
                value = spec["enum"][0]
            if value is None:
                unresolved = True
                continue
            url = url.replace("{" + str(name) + "}", str(value))
        if "{" in url:
            unresolved = True
        if not url:
            url = "/"
        if url.startswith("//"):
            scheme = urlsplit(spec_url).scheme or "https"
            url = f"{scheme}:{url}"
        elif "://" not in url:
            # Relative to the spec document's origin (or the host the
            # spec was fetched from when spec_url is not a URL).
            base = spec_url if "://" in (spec_url or "") else f"https://{host}/"
            url = resolve_url(base, url)
        parts = urlsplit(url)
        servers.append({
            "url": url,
            "scheme": parts.scheme or "https",
            "host": (parts.hostname or host).lower(),
            "port": parts.port,
            "base_path": (parts.path or "").rstrip("/"),
            "unresolved": unresolved,
        })

    raw_servers = doc.get("servers")
    if isinstance(raw_servers, list) and raw_servers:
        for server in raw_servers:
            if isinstance(server, dict):
                add(server.get("url", "/"), server.get("variables") or {})
    elif doc.get("host") or doc.get("basePath") or doc.get("schemes"):
        # Swagger 2.0: schemes + host[:port] + basePath.
        swagger_host = str(doc.get("host") or host)
        base_path = str(doc.get("basePath") or "")
        schemes = doc.get("schemes") or [urlsplit(spec_url).scheme or "https"]
        for scheme in schemes:
            add(f"{scheme}://{swagger_host}{base_path}")
    if not servers:
        parts = urlsplit(spec_url) if "://" in (spec_url or "") else None
        servers.append({
            "url": f"{parts.scheme}://{parts.netloc}" if parts else f"https://{host}",
            "scheme": parts.scheme if parts else "https",
            "host": (parts.hostname if parts else host).lower(),
            "port": parts.port if parts else None,
            "base_path": "",
            "unresolved": False,
        })
    # Exact-duplicate servers only are dropped.
    unique: list[dict] = []
    seen: set[str] = set()
    for server in servers:
        if server["url"] not in seen:
            seen.add(server["url"])
            unique.append(server)
    return unique


def _security_schemes(doc: dict) -> dict[str, str]:
    """scheme name -> "type:scheme/in" description, OpenAPI 3 + Swagger 2."""
    raw = (doc.get("components", {}) or {}).get("securitySchemes") or {}
    if not raw:
        raw = doc.get("securityDefinitions") or {}
    schemes: dict[str, str] = {}
    for name, spec in raw.items():
        spec = _resolve_ref(doc, spec) if isinstance(spec, dict) else {}
        if not isinstance(spec, dict):
            schemes[str(name)] = ""
            continue
        kind = str(spec.get("type") or "")
        detail = str(spec.get("scheme") or spec.get("in") or spec.get("flow") or "")
        schemes[str(name)] = f"{kind}:{detail}" if detail else kind
    return schemes


def _operation_params(doc: dict, operation: dict, shared: list) -> tuple[list[str], dict[str, str]]:
    """Parameter names + "name:in" detail, $refs resolved."""
    names: list[str] = []
    detail: dict[str, str] = {}
    for raw in [*shared, *(operation.get("parameters") or [])]:
        param = _resolve_ref(doc, raw)
        if not isinstance(param, dict) or not param.get("name"):
            continue
        name = str(param["name"])
        if name not in names:
            names.append(name)
        detail[name] = str(param.get("in") or "")
    return names, detail


def _request_body_params(doc: dict, operation: dict) -> tuple[list[str], str]:
    """(body parameter names, content types) from requestBody / Swagger
    body+formData parameters. Schema property names are real parameters
    the endpoint accepts; "body" itself is kept as the marker."""
    names: list[str] = []
    content_types: list[str] = []
    body = _resolve_ref(doc, operation.get("requestBody") or {})
    if isinstance(body, dict):
        content = body.get("content") or {}
        if isinstance(content, dict):
            content_types = sorted(content.keys())
            for media in content.values():
                if not isinstance(media, dict):
                    continue
                schema = _resolve_ref(doc, media.get("schema") or {})
                if isinstance(schema, dict):
                    for prop in (schema.get("properties") or {}):
                        if prop not in names:
                            names.append(str(prop))
    if content_types and "body" not in names:
        names.append("body")
    return names, ",".join(content_types)


def from_openapi(doc: dict[str, Any], *, host: str, spec_url: str) -> list[Endpoint]:
    """The spec is the strongest single source: servers (with variables),
    paths/methods, parameters, requestBody and securitySchemes.

    Endpoint identity carries the *server's* scheme/host/port, not the
    spec host's. A server on another host is recorded with origin
    "unknown" here; the API stage's uniform scope classification then
    decides in-scope vs external, and external servers are documented
    only - never probed (phase-1 point 4)."""
    found: list[Endpoint] = []
    paths = doc.get("paths") or {}
    schemes = _security_schemes(doc)
    global_security = doc.get("security")
    spec_host = (urlsplit(spec_url).hostname or host).lower() \
        if "://" in (spec_url or "") else host.lower().split(":")[0]
    doc_servers = _openapi_servers(doc, spec_url=spec_url, host=host)
    for path, raw_operations in paths.items():
        operations = _resolve_ref(doc, raw_operations)
        if not isinstance(operations, dict):
            continue
        shared_params = operations.get("parameters") or []
        path_servers = operations.get("servers")
        for method, raw_operation in operations.items():
            if method.lower() not in HTTP_METHODS:
                continue
            operation = _resolve_ref(doc, raw_operation)
            if not isinstance(operation, dict):
                continue
            params, param_detail = _operation_params(doc, operation, shared_params)
            for template_name in re.findall(r"\{([A-Za-z_][\w.-]*)\}", path):
                if template_name not in params:
                    params.append(template_name)
                    param_detail.setdefault(template_name, "path")
            body_params, body_types = _request_body_params(doc, operation)
            for name in body_params:
                if name not in params:
                    params.append(name)
            # Swagger 2 body/formData parameters ride in `parameters`.
            security = operation.get("security", global_security)
            required_schemes: list[str] = []
            if isinstance(security, list):
                for requirement in security:
                    if isinstance(requirement, dict):
                        required_schemes.extend(str(k) for k in requirement)
            auth = "required" if required_schemes else "none"
            shape: dict[str, str] = {}
            for status, raw_response in (operation.get("responses") or {}).items():
                response = _resolve_ref(doc, raw_response)
                if isinstance(response, dict) and response.get("content"):
                    shape[str(status)] = ",".join(sorted(response["content"].keys()))
                elif isinstance(response, dict) and response.get("schema"):
                    shape.setdefault(str(status), "application/json")
            if param_detail:
                shape["parameters"] = ",".join(
                    f"{name}:{where}" if where else name
                    for name, where in sorted(param_detail.items()))
            if body_types:
                shape["request_body"] = body_types
            if required_schemes:
                shape["security_schemes"] = ",".join(
                    f"{name}={schemes.get(name, '')}" if schemes.get(name) else name
                    for name in sorted(set(required_schemes)))
            elif schemes:
                shape["security_schemes_available"] = ",".join(sorted(schemes))
            servers = doc_servers
            op_servers = operation.get("servers") or path_servers
            if isinstance(op_servers, list) and op_servers:
                servers = _openapi_servers(
                    {"servers": op_servers}, spec_url=spec_url, host=host)
            for server in servers:
                full_path = f"{server['base_path']}{path if path.startswith('/') else '/' + path}"
                netloc = server["host"]
                if server["port"]:
                    netloc = f"{netloc}:{server['port']}"
                url = f"{server['scheme']}://{netloc}{full_path}"
                notes = [f"openapi server: {server['url']}"]
                if server["host"] != spec_host:
                    notes.append(
                        "server host differs from spec host: scope "
                        "classification decides probing; an external "
                        "server is documented only, never probed")
                if server["unresolved"]:
                    notes.append(
                        "server variable unresolved: documented only, "
                        "never probed")
                found.append(
                    _endpoint(
                        host=server["host"], path=url, method=method,
                        discovery=DiscoveryMethod.OPENAPI,
                        klass=IndicatorClass.EXTERNAL, ref=spec_url,
                        confidence=Confidence.INFERRED, params=params,
                        auth=auth, response_shape=dict(shape),
                        origin=("in_scope" if server["host"] == spec_host
                                else "unknown"),
                        scheme=server["scheme"], notes=notes,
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
    """One row per endpoint identity, with every class that saw it.

    Identity is recomputed from the raw URL when one is known, so a
    legacy/hand-built key (`GET /api/users`) merges with the current
    scheme+host+port identity instead of forming a second row, and the
    same path on two hosts stays two rows."""
    merged: dict[str, Endpoint] = {}
    for endpoint in endpoints:
        endpoint = endpoint.model_copy(deep=True)
        if endpoint.raw_urls:
            endpoint.key = endpoint_key(endpoint.raw_urls[0], endpoint.method)
        existing = merged.get(endpoint.key)
        if existing is None:
            merged[endpoint.key] = endpoint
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
        for note in endpoint.notes:
            if note not in existing.notes:
                existing.notes.append(note)
        # Point 8: probe evidence outranks a spec declaration, and the
        # declaration is preserved as spec_auth instead of overwriting
        # what a real response proved. An authenticated success proves
        # nothing about the requirement, so a declared requirement
        # survives it; it never becomes "none".
        for candidate in (existing, endpoint):
            if candidate.auth and not candidate.auth_evidence:
                existing.response_shape.setdefault("spec_auth", candidate.auth)
        probed = next((c for c in (endpoint, existing)
                       if c.probe_status == "probed" and c.auth_evidence), None)
        if probed is not None:
            existing.auth_evidence = probed.auth_evidence
            existing.auth_context = probed.auth_context
            existing.probe_status = "probed"
            if probed.auth_evidence == "unauthenticated_success":
                existing.auth = "none"
            elif probed.auth_evidence == "authentication_required":
                existing.auth = "required"
            elif not existing.auth:
                existing.auth = probed.auth or "unknown"
        else:
            existing.auth = existing.auth or endpoint.auth
            rank_probe = {"probed": 3, "failed": 2}
            if rank_probe.get(endpoint.probe_status, 1) > \
                    rank_probe.get(existing.probe_status, 1):
                existing.probe_status = endpoint.probe_status
                existing.auth_context = endpoint.auth_context or existing.auth_context
                existing.auth_evidence = endpoint.auth_evidence or existing.auth_evidence
        # Point 14: a concrete sighting resolves a dynamic skeleton;
        # a dynamic sighting never downgrades a concrete endpoint.
        if existing.dynamic_candidate and not endpoint.dynamic_candidate:
            existing.dynamic_candidate = False
            existing.source_class = endpoint.source_class or existing.source_class
            existing.notes.append(
                "dynamic JS candidate resolved by a concrete sighting")
        elif not existing.source_class:
            existing.source_class = endpoint.source_class
        for key, value in endpoint.response_shape.items():
            existing.response_shape.setdefault(key, value)
        # The more restrictive class wins a merge: an endpoint seen as
        # external/unknown is never upgraded to in-scope by a second
        # sighting (the stage reclassifies uniformly afterwards anyway).
        rank = {"in_scope": 0, "unknown": 1, "external": 2}
        if rank.get(endpoint.origin, 1) > rank.get(existing.origin, 1):
            existing.origin = endpoint.origin
    for endpoint in merged.values():
        classes = endpoint.independent_classes()
        if endpoint.dynamic_candidate:
            endpoint.confidence = Confidence.UNKNOWN
        elif len(classes) >= 2:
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
    A dynamic JS candidate (point 14) is a skeleton, not a URL: never probed.
    """
    if getattr(endpoint, "dynamic_candidate", False):
        return None
    allowed = {m.strip().upper() for m in (methods or ["GET", "HEAD"]) if m.strip()}
    allowed &= {"GET", "HEAD"}
    if endpoint.method.upper() not in allowed:
        return None
    concrete = next((u for u in endpoint.raw_urls if "{" not in u), "")
    if not concrete:
        return None
    return ProbePlan(concrete, endpoint.method.upper(), "read-only existence and auth check")


#: Redirect targets that mean "log in first", as path segments.
_LOGIN_REDIRECT_RE = re.compile(
    r"/(?:login|log-in|signin|sign-in|auth|oauth2?|sso)(?:/|$|\?)", re.I)


def classify_probe(
    *,
    status_code: int,
    headers: dict[str, str],
    content_type: str,
    body: str = "",
    auth_sent: bool | None = None,
    redirect_chain: Iterable[dict] = (),
) -> tuple[str, dict[str, str], list[str]]:
    """(auth evidence, response shape, methods the endpoint advertises).

    Point 8: a 2xx is not "no auth" - the request may have carried the
    config Cookie/Authorization. The evidence value separates what was
    sent from what the response proved:

      * authentication_required - 401/403, a WWW-Authenticate (or kin)
        challenge header, or a redirect to a login path;
      * unauthenticated_success - 2xx and no auth was sent;
      * authenticated_success - 2xx with auth sent (requirement unknown:
        the endpoint may well require exactly that auth);
      * unknown - anything else, including a 2xx whose auth context the
        caller cannot state (auth_sent=None).
    """
    lowered = {k.lower(): v for k, v in headers.items()}
    shape = {"status": str(status_code), "content_type": content_type.split(";")[0].strip()}
    keys = top_keys(body)
    if keys:
        shape["top_keys"] = ",".join(keys)
    methods = [m.strip().upper() for m in (lowered.get("allow", "") or "").split(",") if m.strip()]
    location = lowered.get("location", "") or ""
    login_redirect = bool(
        300 <= status_code < 400 and location
        and _LOGIN_REDIRECT_RE.search(urlsplit(location).path))
    # A followed redirect into a login page ends as a 200 login form;
    # the chain is the evidence, not the final status.
    for hop in redirect_chain or ():
        target = str((hop or {}).get("to") or "")
        if target and _LOGIN_REDIRECT_RE.search(urlsplit(target).path):
            login_redirect = True
            location = location or target
            break
    if status_code in (401, 403) or login_redirect or \
            any(h in lowered for h in _AUTH_CHALLENGE_HEADERS):
        evidence = "authentication_required"
    elif 200 <= status_code < 300:
        if auth_sent is True:
            evidence = "authenticated_success"
        elif auth_sent is False:
            evidence = "unauthenticated_success"
        else:
            evidence = "unknown"
    else:
        evidence = "unknown"
    shape["auth_evidence"] = evidence
    shape["auth_context"] = (
        "authenticated" if auth_sent is True
        else "unauthenticated" if auth_sent is False else "unknown")
    if login_redirect:
        shape["login_redirect"] = location[:200]
    if "www-authenticate" in lowered:
        shape["challenge"] = lowered["www-authenticate"].split(",")[0][:60]
    return evidence, shape, methods


def auth_requirement(evidence: str, declared: str = "") -> str:
    """Requirement summary from probe evidence (+ any spec declaration).

    Only unauthenticated success earns "none". Authenticated success
    keeps a declared requirement, else "unknown" - never "none"."""
    if evidence == "unauthenticated_success":
        return "none"
    if evidence == "authentication_required":
        return "required"
    if evidence == "authenticated_success":
        return declared if declared in ("required", "none") else "unknown"
    return declared or "unknown"


def spec_probe_urls(base_url: str, *, limit: int = 3,
                    paths=None) -> list[str]:
    """Where an OpenAPI document usually sits. A handful of GETs, then stop.

    `paths` selects an explicit subset (common vs signal-only);
    `limit` still bounds how many of them are returned.
    """
    root = base_url.rstrip("/")
    chosen = tuple(paths) if paths is not None else SPEC_PATHS
    return [root + path for path in chosen[: max(0, limit)]]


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
