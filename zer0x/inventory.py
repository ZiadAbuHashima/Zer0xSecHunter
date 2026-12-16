"""Inventory: separate what the crawl found into files, endpoints, parameters.

The workflow needs three buckets that never mix, because the next step for
each is different:

  * **files** — a crawled URL that is a file (`.json`, `.xml`, `.txt`, `.pdf`,
    an archive, an image, a stylesheet). Counted, classified by extension,
    kept in `state.files`. A file under `/api/` is still a file, not an
    endpoint, unless it is a script the JS stage reads.
  * **endpoints** — an API-shaped path (see `apidetect.API_PATH_RE`) or an
    endpoint already in `state.endpoints`. Kept in `state.endpoints`.
  * **parameters** — every parameter name seen anywhere: a query string, a
    form input/select/textarea, an OpenAPI spec, a `${template}` in JS, a
    Kiterunner hit. Kept in `state.parameters`, split by `origin`:
    `site` (page forms / page query strings) vs `api` (API endpoints, specs,
    Kiterunner). The split is the point: the API parameters are analysed
    separately from the site parameters, and neither list is built by
    guessing — every row carries its source URL/endpoint and how it was
    extracted.

Nothing here makes a request, fuzzes, or sends a value. Extraction is
purely from URLs, HTML and specs the run already collected.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from .apidetect import API_PATH_RE, extract_form_params, from_openapi, is_api_endpoint
from .state import CrawlFile, Endpoint, Parameter

FILE_KINDS: dict[str, str] = {
    ".js": "js", ".mjs": "js", ".cjs": "js", ".map": "js",
    ".css": "css",
    ".json": "json", ".xml": "xml", ".txt": "txt", ".md": "txt",
    ".pdf": "pdf",
    ".png": "image", ".jpg": "image", ".jpeg": "image", ".gif": "image",
    ".svg": "image", ".webp": "image", ".bmp": "image", ".ico": "image",
    ".zip": "archive", ".tar": "archive", ".gz": "archive", ".7z": "archive",
    ".rar": "archive", ".bak": "data", ".sql": "data", ".db": "data",
    ".csv": "data", ".log": "data", ".env": "data",
}

#: A URL whose path ends in one of these is a file, not a page.
_FILE_SUFFIX_RE = re.compile(
    r"\.(?:js|mjs|cjs|map|css|json|xml|txt|md|pdf|png|jpe?g|gif|svg|webp|bmp|ico|"
    r"zip|tar|gz|7z|rar|bak|sql|db|csv|log|env)(?:[?#]|$)",
    re.I,
)


def classify_file(url: str) -> str:
    """The file kind for a URL, or "" when it is not a file URL."""
    path = urlsplit(url).path.lower()
    for suffix, kind in FILE_KINDS.items():
        if path.endswith(suffix):
            return kind
    return ""


def is_file_url(url: str) -> bool:
    return bool(_FILE_SUFFIX_RE.search(urlsplit(url).path.lower()))


def file_record(url: str, *, host: str, content_type: str = "",
                status_code: int = 0, source: str = "katana") -> CrawlFile:
    return CrawlFile(
        url=url, host=host, kind=classify_file(url) or "other",
        content_type=content_type, status_code=status_code, source=source,
    )


def separate_urls(urls: list[str], *, host: str = "") -> dict[str, list[str]]:
    """Split crawl output into files / endpoints / pages (URLs only).

    JS bundles are files too, but the JS stage owns them: they are listed
    under `files` as well as returned under `js` so a caller that needs
    "every file" and a caller that needs "every bundle" both get a list.
    """
    out: dict[str, list[str]] = {"files": [], "endpoints": [], "pages": [], "js": []}
    seen: set[str] = set()
    for raw in urls:
        url = (raw or "").strip()
        if not url or "://" not in url or url in seen:
            continue
        seen.add(url)
        path = urlsplit(url).path.lower()
        if path.endswith((".js", ".mjs", ".cjs", ".map")):
            out["js"].append(url)
            out["files"].append(url)
        elif is_file_url(url):
            out["files"].append(url)
        elif API_PATH_RE.search(urlsplit(url).path):
            out["endpoints"].append(url)
        else:
            out["pages"].append(url)
    return out


# --------------------------------------------------------------------------- #
# Parameters
# --------------------------------------------------------------------------- #


def params_from_url(url: str) -> list[str]:
    """Query parameter names in a URL, values dropped."""
    return sorted({p.split("=", 1)[0] for p in urlsplit(url).query.split("&") if p})


def _is_api_endpoint(endpoint: Endpoint) -> bool:
    return is_api_endpoint(endpoint)


def _param(name: str, *, host: str, origin: str, source: str,
           endpoint_key: str = "", url: str = "", method: str = "") -> Parameter | None:
    name = (name or "").strip()
    # Real names only: `encodeURIComponent(e)`, `adSlug)` and other
    # minified-code fragments are not parameter names.
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.\-]{0,60}", name):
        return None
    parameter = Parameter(name=name, host=host, origin=origin, source=source,
                          endpoint_key=endpoint_key, url=url, method=method)
    return apply_parameter_risk(parameter)


def parameters_from_endpoints(endpoints: list[Endpoint]) -> list[Parameter]:
    """Every parameter an endpoint already carries, split site vs API."""
    out: list[Parameter] = []
    seen: set[tuple[str, str, str]] = set()
    for endpoint in endpoints:
        origin = "api" if _is_api_endpoint(endpoint) else "site"
        source = "spec" if endpoint.discovery.value == "openapi" else (
            "kiterunner" if endpoint.discovery.value == "kiterunner" else "query")
        for name in endpoint.params:
            key = (endpoint.host, origin, name)
            if key in seen:
                continue
            seen.add(key)
            param = _param(name, host=endpoint.host, origin=origin, source=source,
                           endpoint_key=endpoint.key,
                           url=endpoint.raw_urls[0] if endpoint.raw_urls else "",
                           method=endpoint.method)
            if param is not None:
                out.append(param)
    return out


def parameters_from_html(html: str, *, host: str, page_url: str) -> list[Parameter]:
    """Form inputs (name=) plus the form action's own query params, site-side."""
    return parameters_from_forms(
        extract_form_params(html), host=host, page_url=page_url)


def parameters_from_forms(forms, *, host: str, page_url: str) -> list[Parameter]:
    """Same as parameters_from_html, from cached extracted forms."""
    out: list[Parameter] = []
    seen: set[str] = set()
    for form in forms or []:
        for name in form.get("params", []):
            if name in seen:
                continue
            seen.add(name)
            param = _param(name, host=host, origin="site", source="form_input",
                           url=page_url, method=form.get("method", ""))
            if param is not None:
                out.append(param)
        for name in params_from_url(form.get("action", "")):
            if name in seen:
                continue
            seen.add(name)
            param = _param(name, host=host, origin="site", source="form_action",
                           url=page_url, method=form.get("method", ""))
            if param is not None:
                out.append(param)
    for name in params_from_url(page_url):
        if name in seen:
            continue
        seen.add(name)
        param = _param(name, host=host, origin="site", source="query", url=page_url)
        if param is not None:
            out.append(param)
    return out


def parameters_from_spec(doc: dict, *, host: str, spec_url: str) -> list[Parameter]:
    """OpenAPI parameters, API-side by definition."""
    out: list[Parameter] = []
    for endpoint in from_openapi(doc, host=host, spec_url=spec_url):
        out.extend(parameters_from_endpoints([endpoint]))
    return out


def collect_parameters(
    *,
    endpoints: list[Endpoint] | None = None,
    html_docs: list[tuple[str, str, str]] | None = None,
    html_forms: list[tuple[list, str, str]] | None = None,
    specs: list[tuple[dict, str, str]] | None = None,
    urls: list[str] | None = None,
) -> list[Parameter]:
    """Merge every parameter source into one de-duplicated inventory.

    `html_docs` is (html, host, page_url); `specs` is (doc, host, spec_url).
    A parameter seen twice (query + spec) is kept once, with the API-side
    source winning: the API analysis is the one that needs it.
    De-duplication key is (host, origin, name) after the API preference is
    applied — a site parameter and an API parameter with the same name are
    different rows, because they are analysed separately.
    """
    by_key: dict[tuple[str, str, str], Parameter] = {}

    def add(param: Parameter) -> None:
        key = (param.host, param.origin, param.name)
        existing = by_key.get(key)
        if existing is None:
            by_key[key] = param
        elif existing.source == "query" and param.source in {"spec", "kiterunner", "form_input"}:
            by_key[key] = param

    for param in parameters_from_endpoints(list(endpoints or [])):
        add(param)
    for html, host, page_url in html_docs or []:
        for param in parameters_from_html(html, host=host, page_url=page_url):
            add(param)
    for forms, host, page_url in html_forms or []:
        for param in parameters_from_forms(forms, host=host, page_url=page_url):
            add(param)
    for doc, host, spec_url in specs or []:
        for param in parameters_from_spec(doc, host=host, spec_url=spec_url):
            add(param)
    for url in urls or []:
        host = urlsplit(url).hostname or ""
        origin = "api" if API_PATH_RE.search(urlsplit(url).path) else "site"
        for name in params_from_url(url):
            param = _param(name, host=host, origin=origin, source="query", url=url)
            if param is not None:
                add(param)
    return sorted(by_key.values(), key=lambda p: (p.host, p.origin, p.name))


def _counts(values) -> dict[str, int]:
    out: dict[str, int] = {}
    for value in values:
        out[value] = out.get(value, 0) + 1
    return out


def split_parameters(parameters: list[Parameter]) -> dict[str, list[Parameter]]:
    """The site/API split, as two lists the analysis can work on separately."""
    return {
        "site": [p for p in parameters if p.origin == "site"],
        "api": [p for p in parameters if p.origin == "api"],
    }


def inventory_summary(state) -> dict:
    """Counts for the CLI / export / report, from state only."""
    params = split_parameters(list(state.parameters))
    files_by_kind: dict[str, int] = {}
    for crawl_file in state.files.values():
        files_by_kind[crawl_file.kind] = files_by_kind.get(crawl_file.kind, 0) + 1
    weaknesses_by_kind: dict[str, int] = {}
    for weakness in state.js_weaknesses:
        weaknesses_by_kind[weakness.kind] = weaknesses_by_kind.get(weakness.kind, 0) + 1
    return {
        "files": len(state.files),
        "files_by_kind": dict(sorted(files_by_kind.items())),
        "endpoints": len(state.endpoints),
        "api_endpoints": sum(1 for e in state.endpoints.values() if is_api_endpoint(e)),
        "site_endpoints": sum(1 for e in state.endpoints.values() if not is_api_endpoint(e)),
        "parameters": len(state.parameters),
        "parameters_site": len(params["site"]),
        "parameters_api": len(params["api"]),
        "js_assets": len(state.js_assets),
        "js_weaknesses": len(state.js_weaknesses),
        "js_weaknesses_by_kind": dict(sorted(weaknesses_by_kind.items())),
        "parameters_by_risk": dict(sorted(_counts(
            parameter_risk(p)["level"] for p in state.parameters).items())),
        "parameters_risky": sum(
            1 for p in state.parameters
            if parameter_risk(p)["level"] in ("high", "medium")),
        "js_review_candidates": len(
            getattr(state, "js_review_candidates", []) or []),
        "ai_observations": len(getattr(state, "ai_observations", []) or []),
        "attack_scenarios": len(
            getattr(state, "attack_scenarios", []) or []),
    }


# --------------------------------------------------------------------------- #
# Parameter risk + endpoint surface classification (v1.12, deterministic first)
# --------------------------------------------------------------------------- #
#
# Classification only: a label says "this name/context is worth a human
# look", never "this parameter is vulnerable". No value is sent, fuzzed
# or tested. Clear names are settled here and never reach the model;
# only ambiguous names on sensitive surfaces become AI candidates
# (ai.plan, PARAMETER_RISK, one batched call per run at most).

PARAMETER_RISK_LABELS = frozenset({
    "object_id", "idor_candidate", "redirect_url", "file_path",
    "role_privilege", "amount_price", "token_secret",
    "injection_surface", "account_reference", "generic_input",
})

_LABEL_LEVEL = {
    "token_secret": "high",
    "role_privilege": "high",
    "amount_price": "medium",
    "redirect_url": "medium",
    "file_path": "medium",
    "object_id": "medium",
    "idor_candidate": "medium",
    "account_reference": "medium",
    "injection_surface": "low",
    "generic_input": "info",
}
_LEVEL_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}

#: Names a rule cannot honestly settle alone: `ref` is an id on one
#: site and a redirect on another, `code` is an OTP here and a promo
#: code there. On a sensitive surface these are the AI residue; on an
#: ordinary page they stay unclassified rather than costing a call.
_AMBIGUOUS_PARAM_NAMES = frozenset({
    "ref", "reference", "code", "type", "mode", "action", "target",
    "dest", "destination", "state", "scope", "level", "status",
    "category", "key", "value", "data", "input", "owner", "account",
    "user", "customer", "item", "resource", "object", "callback",
    "return", "back", "from", "to", "next_step", "step", "view",
})

_SENSITIVE_CONTEXT_RE = re.compile(
    r"/(?:admin|auth|login|otp|wallet|payments?|pay|checkout|orders?|"
    r"accounts?|profile|kyc|settings|export|users?|internal|private|"
    r"withdraw|topup|top-up|commissions?|negotiation)(?=/|$|[\s?#])", re.I)


def _name_tokens(name: str) -> list[str]:
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", str(name or ""))
    return [t for t in re.split(r"[_\-.\s]+", spaced.lower()) if t]


def classify_parameter(name: str, *, endpoint_key: str = "",
                       url: str = "") -> dict:
    """Deterministic risk classification for one parameter name.

    Returns labels/level/reason plus `ambiguous`: True only when the
    name is genuinely unsettled *and* the surface is sensitive, which
    is the exact residue the model may be asked about.
    """
    raw = str(name or "").strip()
    tokens = _name_tokens(raw)
    joined = "_".join(tokens)
    context = f"{endpoint_key} {url}".lower()
    labels: list[str] = []

    def add(label: str) -> None:
        if label not in labels:
            labels.append(label)

    if (joined in {"id", "uid", "uuid", "guid"} or joined.endswith("_id")
            or joined.endswith("_uuid") or joined.endswith("_guid")):
        add("object_id")
        add("idor_candidate")
    if any(t in tokens for t in ("token", "secret", "password", "passwd",
                                  "otp", "jwt", "credential", "session",
                                  "apikey")) or joined in {
            "api_key", "access_key", "private_key", "auth", "pin"}:
        add("token_secret")
    if any(t in tokens for t in ("role", "admin", "permission",
                                  "privilege", "isadmin")) or joined in {
            "user_type", "account_type", "is_admin"}:
        add("role_privilege")
    if any(t in tokens for t in ("amount", "price", "total", "balance",
                                  "cost", "fee", "discount", "currency",
                                  "qty", "quantity")):
        add("amount_price")
    if (any(t in tokens for t in ("redirect", "callback", "continue",
                                   "goto", "href", "link"))
            or joined in {"next", "return_url", "redirect_url",
                          "callback_url", "target_url", "url", "uri",
                          "return_to", "redirect_to"}):
        add("redirect_url")
    if any(t in tokens for t in ("file", "filename", "filepath", "path",
                                  "download", "upload", "template",
                                  "include", "document", "doc")):
        add("file_path")
    if joined in {"q", "query", "search", "keyword", "filter", "sort",
                  "order_by", "where"} or "search" in tokens:
        add("injection_surface")
    # Context settles a few otherwise-ambiguous names deterministically.
    if joined == "code" and re.search(r"otp|verify|auth|login", context):
        add("token_secret")
    if joined in {"return", "target", "dest", "destination", "callback"} \
            and re.search(r"redirect|callback|return|auth|login", context):
        add("redirect_url")
    if joined in {"name", "path", "file"} \
            and re.search(r"download|file|export|document", context):
        add("file_path")

    sensitive = bool(_SENSITIVE_CONTEXT_RE.search(context))
    ambiguous = (not labels and joined in _AMBIGUOUS_PARAM_NAMES
                 and sensitive)
    if labels:
        level = max((_LABEL_LEVEL[label] for label in labels),
                    key=lambda value: _LEVEL_RANK[value])
        reason = (f"deterministic name rule: {raw} -> "
                  f"{', '.join(labels)}")
        source = "deterministic"
    elif ambiguous:
        level = "medium"
        reason = (f"ambiguous name {raw} on a sensitive surface; "
                  "deterministic rules cannot settle it")
        source = "deterministic"
    else:
        level = "info"
        reason = f"no deterministic risk signal in name {raw}"
        source = "deterministic"
    return {"labels": labels, "level": level, "reason": reason,
            "source": source, "ambiguous": ambiguous,
            "sensitive_context": sensitive}


def parameter_key(parameter: Parameter) -> str:
    """Stable identity for a parameter item (AI item id / reask)."""
    return (f"{parameter.host}|{parameter.origin}|"
            f"{parameter.endpoint_key}|{parameter.name}")


def apply_parameter_risk(parameter: Parameter, *, force: bool = False) -> Parameter:
    """Fill deterministic risk fields unless AI already reviewed it."""
    if parameter.ai_reviewed and not force:
        return parameter
    result = classify_parameter(
        parameter.name, endpoint_key=parameter.endpoint_key,
        url=parameter.url)
    parameter.risk_labels = list(result["labels"])
    parameter.risk_level = result["level"]
    parameter.risk_source = result["source"]
    parameter.risk_reason = result["reason"]
    return parameter


def parameter_risk(parameter: Parameter) -> dict:
    """Stored risk, or the deterministic classification for legacy rows."""
    if parameter.risk_level or parameter.risk_labels or parameter.ai_reviewed:
        return {"labels": list(parameter.risk_labels),
                "level": parameter.risk_level or "info",
                "reason": parameter.risk_reason,
                "source": parameter.risk_source or "deterministic",
                "ambiguous": False}
    return classify_parameter(parameter.name,
                              endpoint_key=parameter.endpoint_key,
                              url=parameter.url)


def deterministic_endpoint_labels(endpoint: Endpoint) -> list[str]:
    """Surface labels a path rule can prove, no model involved."""
    key = endpoint.key or ""
    path = key.split(" ", 1)[-1].lower()
    labels: list[str] = []

    def add(label: str) -> None:
        if label not in labels:
            labels.append(label)

    if re.search(r"/(?:admin|administrator|manage|dashboard|console)(?:/|$)", path):
        add("admin_surface")
    if re.search(r"/(?:auth|login|logout|register|signup|otp|password|"
                 r"check-username|verify)(?:/|$)", path):
        add("auth_surface")
    if re.search(r"/(?:wallet|payment|payments|pay|checkout|withdraw|"
                 r"topup|top-up|commission|commissions|billing|invoice)(?:/|$)", path):
        add("wallet_payment_surface")
    if re.search(r"/(?:me|account|profile|kyc|settings|users?)(?:/|$)", path):
        add("account_surface")
    if re.search(r"/(?:export|download|backup|debug|internal|private)(?:/|$)", path):
        add("export_surface")
    if "{" in path or any(
            "object_id" in classify_parameter(p)["labels"]
            for p in endpoint.params):
        add("idor_candidate")
    for param in endpoint.params:
        param_labels = classify_parameter(param, endpoint_key=key)["labels"]
        if "redirect_url" in param_labels:
            add("redirect_surface")
        if "injection_surface" in param_labels:
            add("injection_surface")
    return labels
