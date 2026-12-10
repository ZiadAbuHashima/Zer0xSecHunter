import json

import pytest

from zer0x.recon import (
    fingerprint_from_response,
    parse_dnsx_jsonl,
    parse_httpx_jsonl,
    parse_naabu_jsonl,
    parse_nmap_xml,
    parse_subfinder_jsonl,
    product_versions,
    tech_from,
    title_of,
)
from zer0x.simplecrawl import crawl, extract_links

NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <hostnames><hostname name="a.example.com" type="user"/></hostnames>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="nginx" version="1.18.0">
          <cpe>cpe:/a:igor_sysoev:nginx:1.18.0</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="22">
        <state state="closed"/>
        <service name="ssh"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


def write(tmp_path, name, lines):
    path = tmp_path / name
    path.write_text("\n".join(json.dumps(line) for line in lines) + "\n", encoding="utf-8")
    return path


def test_subfinder_jsonl_keeps_the_source(tmp_path):
    path = write(tmp_path, "sub.jsonl", [
        {"host": "A.example.com", "source": "crtsh"},
        {"host": "b.example.com", "source": "virustotal"},
    ])
    assert parse_subfinder_jsonl(path) == [
        ("a.example.com", "crtsh"),
        ("b.example.com", "virustotal"),
    ]


def test_dnsx_jsonl_reads_addresses_and_the_wildcard_flag(tmp_path):
    path = write(tmp_path, "dns.jsonl", [
        {"host": "a.example.com", "a": ["1.2.3.4"], "cname": ["lb.example.net."]},
        {"host": "x.example.com", "a": ["9.9.9.9"], "wildcard": True},
    ])
    rows = parse_dnsx_jsonl(path)
    assert rows["a.example.com"]["a"] == ["1.2.3.4"]
    assert rows["a.example.com"]["cname"] == ["lb.example.net"]
    assert rows["x.example.com"]["wildcard"] is True


def test_httpx_jsonl_builds_a_fingerprint(tmp_path):
    path = write(tmp_path, "httpx.jsonl", [
        {
            "url": "https://a.example.com",
            "status_code": 200,
            "title": "Console",
            "webserver": "nginx/1.18.0",
            "tech": ["React", "Cloudflare"],
            "content_type": "text/html",
            "favicon": "123456",
        }
    ])
    fingerprint = parse_httpx_jsonl(path)["a.example.com"]
    assert fingerprint.status_code == 200
    assert fingerprint.title == "Console"
    assert fingerprint.tech == ["React", "Cloudflare"]
    assert fingerprint.favicon_mmh3 == "123456"


def test_naabu_jsonl_groups_ports_per_host(tmp_path):
    path = write(tmp_path, "naabu.jsonl", [
        {"host": "a.example.com", "port": 443},
        {"host": "a.example.com", "port": 80},
        {"host": "a.example.com", "port": 443},
    ])
    assert parse_naabu_jsonl(path) == {"a.example.com": [80, 443]}


def test_nmap_xml_reads_only_open_ports_and_their_product(tmp_path):
    path = tmp_path / "nmap.xml"
    path.write_text(NMAP_XML, encoding="utf-8")
    ports = parse_nmap_xml(path)["a.example.com"]
    assert [p.port for p in ports] == [443]
    assert ports[0].product == "nginx"
    assert ports[0].version == "1.18.0"
    assert ports[0].cpe == ["cpe:/a:igor_sysoev:nginx:1.18.0"]


def test_a_broken_tool_output_is_empty_not_an_exception(tmp_path):
    path = tmp_path / "junk.jsonl"
    path.write_text("not json\n{broken\n", encoding="utf-8")
    assert parse_subfinder_jsonl(path) == []
    assert parse_nmap_xml(tmp_path / "missing.xml") == {}


def test_the_server_header_is_read_as_a_version_not_a_guess():
    pairs = product_versions("nginx/1.18.0 (Ubuntu)", ["Apache/2.4.49"])
    assert ("nginx", "1.18.0") in pairs
    assert ("apache", "2.4.49") in pairs


def test_a_generator_tag_is_technology_without_a_version():
    assert "FixtureCMS 2.1" in tech_from({}, '<meta name="generator" content="FixtureCMS 2.1">')


def test_the_title_is_flattened():
    assert title_of("<html><title> A\n  B </title></html>") == "A B"


def test_fingerprint_carries_the_cdn_and_the_server():
    fingerprint = fingerprint_from_response(
        "https://a.example.com", 200, {"server": "nginx/1.18.0", "cf-ray": "abc"}, "text/html",
        "<title>x</title>",
    )
    assert fingerprint.server == "nginx/1.18.0"
    assert fingerprint.cdn == "cloudflare"


# -- the built-in crawler --------------------------------------------------- #


def test_links_are_absolute_and_deduplicated():
    html = '<a href="/a">a</a><a href="/a#x">a</a><a href="mailto:x@y">m</a><script src="/s.js"></script>'
    assert extract_links(html, "http://h.example/") == ["http://h.example/a", "http://h.example/s.js"]


def test_the_crawler_stays_on_the_host_and_within_its_cap():
    pages = {
        "http://h.example/": (200, {}, "text/html", '<a href="/p1">1</a><a href="/p2">2</a>'),
        "http://h.example/p1": (200, {}, "text/html", '<a href="/p3">3</a>'),
        "http://h.example/p2": (200, {}, "text/html", ""),
        "http://h.example/p3": (200, {}, "text/html", ""),
        "http://other.example/": (200, {}, "text/html", ""),
    }
    fetched = []

    def fetch(url):
        fetched.append(url)
        return pages.get(url, (404, {}, "text/plain", ""))

    rows = crawl(
        ["http://h.example/"],
        fetch,
        max_pages=3,
        max_depth=3,
        host="h.example",
    )
    assert len(rows) == 3
    assert all("other.example" not in row["url"] for row in rows)
    assert all(url.startswith("http://h.example") for url in fetched)


def test_the_crawler_records_a_failed_fetch_instead_of_dying():
    def fetch(url):
        raise OSError("boom")

    rows = crawl(["http://h.example/"], fetch, max_pages=2, host="h.example")
    assert rows[0]["status"] == 0
    assert rows[0]["error"] == "OSError"


def test_the_crawler_does_not_follow_a_link_past_the_depth_limit():
    pages = {
        "http://h.example/": (200, {}, "text/html", '<a href="/one">1</a>'),
        "http://h.example/one": (200, {}, "text/html", '<a href="/two">2</a>'),
        "http://h.example/two": (200, {}, "text/html", ""),
    }
    rows = crawl(["http://h.example/"], lambda url: pages[url], max_pages=5, max_depth=1, host="h.example")
    assert [row["url"] for row in rows] == ["http://h.example/", "http://h.example/one"]
