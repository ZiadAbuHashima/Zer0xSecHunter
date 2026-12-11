"""httpx JSONL has to land on the same key the state uses.

The state keys a host as `host:port`. ProjectDiscovery httpx reports the bare
name in `host` and the target it was given in `input`. Keying only on `host`
made every host on a non-standard port read as `filtered` - a false negative
that says "nothing there" about a host that answered.
"""

from __future__ import annotations

import json

from zer0x.recon import parse_httpx_jsonl


def _write(tmp_path, rows):
    path = tmp_path / "httpx-1.out"
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return path


REAL_LINE = {
    "timestamp": "2026-12-10T17:03:25.73157805+02:00",
    "hash": {"body_sha256": "1ec4aa4a", "header_sha256": "dcf2851e"},
    "port": "42825",
    "url": "http://127.0.0.7:42825",
    "input": "127.0.0.7:42825",
    "title": "Forbidden",
    "scheme": "http",
    "webserver": "BaseHTTP/0.6 Python/3.10.12",
    "content_type": "text/html",
    "host": "127.0.0.7",
    "status_code": 403,
    "tech": ["Python:3.10.12"],
}


def test_a_host_on_a_non_standard_port_is_found_under_its_state_key(tmp_path):
    out = parse_httpx_jsonl(_write(tmp_path, [REAL_LINE]))
    assert "127.0.0.7:42825" in out
    assert out["127.0.0.7:42825"].status_code == 403
    assert out["127.0.0.7:42825"].server.startswith("BaseHTTP")


def test_the_bare_name_still_answers(tmp_path):
    out = parse_httpx_jsonl(_write(tmp_path, [REAL_LINE]))
    assert out["127.0.0.7"].title == "Forbidden"


def test_the_body_hash_comes_from_the_hash_object(tmp_path):
    out = parse_httpx_jsonl(_write(tmp_path, [REAL_LINE]))
    assert out["127.0.0.7:42825"].body_sha256 == "1ec4aa4a"


def test_a_failed_row_does_not_become_a_fingerprint(tmp_path):
    row = dict(REAL_LINE, failed=True, status_code=0, url="http://127.0.0.9:9", input="127.0.0.9:9")
    out = parse_httpx_jsonl(_write(tmp_path, [row]))
    # A failed row is not a fingerprint: the caller rechecks the host
    # builtin instead of counting it as answered-for.
    assert "127.0.0.9:9" not in out
