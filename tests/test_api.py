import json

from zer0x.apidetect import (
    classify_probe,
    from_html,
    from_js,
    from_observation,
    from_openapi,
    merge,
    probe_plan,
    spec_probe_urls,
    top_keys,
)
from zer0x.state import Confidence, DiscoveryMethod, IndicatorClass

SPEC = {
    "openapi": "3.0.1",
    "components": {"securitySchemes": {"bearerAuth": {"type": "http"}}},
    "security": [{"bearerAuth": []}],
    "paths": {
        "/api/v1/users": {
            "get": {
                "parameters": [{"name": "page", "in": "query"}],
                "responses": {"200": {"content": {"application/json": {}}}},
            },
            "post": {"responses": {"201": {"content": {"application/json": {}}}}},
        },
        "/health": {"get": {"security": [], "responses": {"200": {}}}},
    },
}


def test_openapi_gives_methods_params_and_auth():
    endpoints = from_openapi(SPEC, host="api.example.com", spec_url="https://api.example.com/openapi.json")
    keys = {e.key: e for e in endpoints}
    assert "GET https://api.example.com:443/api/v1/users" in keys
    assert keys["GET https://api.example.com:443/api/v1/users"].params == ["page"]
    assert keys["GET https://api.example.com:443/api/v1/users"].auth == "required"
    assert keys["POST https://api.example.com:443/api/v1/users"].auth == "required"
    assert keys["GET https://api.example.com:443/health"].auth == "none"
    assert keys["GET https://api.example.com:443/api/v1/users"].response_shape["200"] == "application/json"


def test_openapi_endpoints_are_external_evidence_only():
    endpoints = from_openapi(SPEC, host="api.example.com", spec_url="s")
    assert all(e.independent_classes() == {IndicatorClass.EXTERNAL} for e in endpoints)
    assert all(e.confidence is Confidence.INFERRED for e in endpoints)


def test_js_fetch_and_axios_methods():
    js = 'fetch("/api/v1/users?page=2"); axios.post("/api/v1/login", body);'
    endpoints = {e.key: e for e in from_js(js, host="app.example.com", file="app.js")}
    assert "GET https://app.example.com:443/api/v1/users?page={v}" in endpoints
    assert endpoints["POST https://app.example.com:443/api/v1/login"].method == "POST"


def test_js_template_literal_becomes_a_parameter():
    js = "fetch(`/api/v2/items/${item.id}/detail`);"
    endpoint = from_js(js, host="app.example.com", file="app.js")[0]
    assert endpoint.key == "GET https://app.example.com:443/api/v2/items/{param}/detail"
    assert endpoint.params == ["id"]


def test_js_bare_literal_defaults_to_get():
    js = 'const url = "/api/v3/reports";'
    endpoint = from_js(js, host="app.example.com", file="app.js")[0]
    assert endpoint.method == "GET"


def test_js_full_url_to_another_host_is_marked_external():
    js = 'fetch("https://api.other.test/v1/things");'
    endpoint = from_js(js, host="app.example.com", file="app.js")[0]
    assert endpoint.origin == "external"
    assert endpoint.key == "GET https://api.other.test:443/v1/things"


def test_html_form_method_and_action():
    html = '<form action="/api/v1/login" method="post"><input name="u"></form>'
    endpoint = from_html(html, host="app.example.com", page_url="https://app.example.com/login")[0]
    assert endpoint.key == "POST https://app.example.com:443/api/v1/login"
    assert endpoint.discovery is DiscoveryMethod.HTML_LINK


def test_observation_records_status_and_shape():
    endpoint = from_observation(
        host="api.example.com", url="https://api.example.com/api/v1/users",
        method="GET", status_code=200, content_type="application/json; charset=utf-8",
        body_sample='{"items": [], "total": 3}',
    )
    assert endpoint.response_shape["status"] == "200"
    assert endpoint.response_shape["top_keys"] == "items,total"
    assert endpoint.independent_classes() == {IndicatorClass.HTTP}


def test_merge_promotes_an_endpoint_seen_by_two_sources():
    js = from_js('fetch("/api/v1/users");', host="api.example.com", file="a.js")
    spec = from_openapi(SPEC, host="api.example.com", spec_url="s")
    merged = {e.key: e for e in merge([*js, *spec])}
    assert merged["GET https://api.example.com:443/api/v1/users"].confidence is Confidence.CONFIRMED
    assert len(merged["GET https://api.example.com:443/api/v1/users"].indicators) == 2


def test_merge_keeps_one_row_per_identity():
    a = from_js('fetch("/api/v1/users");', host="api.example.com", file="a.js")
    b = from_js('fetch("/api/v1/users");', host="api.example.com", file="b.js")
    merged = merge([*a, *b])
    assert len(merged) == 1
    assert len(merged[0].source_refs) == 2


def test_auth_classification():
    # Point 8: evidence values separate auth context from requirement.
    assert classify_probe(status_code=401, headers={}, content_type="application/json")[0] == "authentication_required"
    assert classify_probe(status_code=403, headers={}, content_type="text/html")[0] == "authentication_required"
    assert classify_probe(status_code=200, headers={}, content_type="application/json",
                          auth_sent=False)[0] == "unauthenticated_success"
    assert classify_probe(status_code=200, headers={}, content_type="application/json",
                          auth_sent=True)[0] == "authenticated_success"
    assert classify_probe(status_code=200, headers={}, content_type="application/json")[0] == "unknown"
    assert classify_probe(status_code=404, headers={}, content_type="text/html")[0] == "unknown"


def test_allow_header_gives_the_methods():
    _auth, shape, methods = classify_probe(
        status_code=200, headers={"Allow": "GET, POST, OPTIONS"}, content_type="application/json")
    assert methods == ["GET", "POST", "OPTIONS"]


def test_probe_plan_is_read_only():
    endpoint = from_js('axios.post("/api/v1/login");', host="app.example.com", file="a.js")[0]
    assert probe_plan(endpoint) is None
    get_endpoint = from_js('fetch("/api/v1/users");', host="app.example.com", file="a.js")[0]
    plan = probe_plan(get_endpoint)
    assert plan.method == "GET"
    assert plan.url == "https://app.example.com/api/v1/users"


def test_probe_plan_refuses_a_templated_only_url():
    endpoint = from_js("fetch(`/api/v2/items/${id}`);", host="app.example.com", file="a.js")[0]
    endpoint.raw_urls = [u for u in endpoint.raw_urls if "{" in u]
    assert probe_plan(endpoint) is None


def test_spec_urls_are_capped():
    assert spec_probe_urls("https://a.example.com", limit=2) == [
        "https://a.example.com/openapi.json",
        "https://a.example.com/swagger.json",
    ]


def test_top_keys_on_arrays_and_garbage():
    assert top_keys('[{"a": 1, "b": 2}]') == ["[]", "a", "b"]
    assert top_keys("not json") == []
