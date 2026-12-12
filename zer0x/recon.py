"""Reading tool output, and the built-in path for when a tool is not installed.

Two halves:

  * **parsers.** subfinder, dnsx, httpx and naabu all emit JSONL; nmap emits XML.
    Every parser here reads the machine format, never the pretty text, because
    text output changes between versions and JSON does not.
  * **the built-in path.** On a box with none of the ProjectDiscovery binaries,
    the same questions are answered with the standard library: `getaddrinfo` for
    resolution, five random labels for the wildcard baseline, a socket connect
    for an open port, and one governed GET for liveness. It is less capable than
    the real tools (no service banners, no JS rendering) and the report says so,
    but the pipeline produces a real report instead of an empty one.

The distinction is recorded per stage in `RunState.tool_paths`, so a report
never blurs "httpx said 200" with "the built-in probe said 200".
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import random
import re
import socket
import string
import threading
from pathlib import Path
from xml.etree import ElementTree

from .state import HttpFingerprint, PortFinding, ToolPath

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
META_GENERATOR_RE = re.compile(
    r"""<meta[^>]+name=["']generator["'][^>]+content=["']([^"']{1,80})["']""", re.I
)
#: Header or body strings that identify a product, with the version when present.
PRODUCT_RES = (
    re.compile(r"\b(nginx)/(\d+\.\d+(?:\.\d+)?)", re.I),
    re.compile(r"\b(openresty)/(\d+\.\d+(?:\.\d+)?)", re.I),
    re.compile(r"\b(Apache)/(\d+\.\d+(?:\.\d+)?)", re.I),
    re.compile(r"\b(IIS)/(\d+\.\d+)", re.I),
    re.compile(r"\b(PHP)/(\d+\.\d+(?:\.\d+)?)", re.I),
    re.compile(r"\b(OpenSSL)/(\d+\.\d+\.\d+[a-z]?)", re.I),
)

#: Ports the built-in scanner tries when no tool is installed. The tool path uses
#: naabu's top-100 list instead; this is a short list of what actually matters.
BUILTIN_PORTS = (80, 443, 8080, 8443, 8000, 3000, 5000, 9000, 22, 21, 25, 3306, 5432, 6379, 27017)


# --------------------------------------------------------------------------- #
# Parsers
# --------------------------------------------------------------------------- #


def readable_file(path: str | Path | None) -> Path | None:
    """The path as a Path only if it names a real file, else None.

    Path("") is Path("."), which exists() - so an empty stdout_path from
    a missing tool used to pass an exists() check and then crash the
    whole run in read_text() with IsADirectoryError. Every parser and
    every stdout_path read goes through here.
    """
    if path is None or (isinstance(path, str) and not path.strip()):
        return None
    file = Path(path)
    return file if file.is_file() else None


def read_stdout_text(path: str | Path | None) -> str:
    """Tool stdout as text; "" for an empty/missing/directory path."""
    file = readable_file(path)
    if file is None:
        return ""
    try:
        return file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


#: Parser-side row ceiling for tool JSONL. The runner already caps
#: output bytes (32MB default); this caps parsed rows so a flood of
#: tiny lines cannot grow state without bound either.
MAX_JSONL_ROWS = 100_000


def _jsonl(path: str | Path | None) -> list[dict]:
    """Stream tool JSONL one line at a time; never load the file whole."""
    file = readable_file(path)
    if file is None:
        return []
    out: list[dict] = []
    with open(file, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if len(line) > 1_000_000:
                continue
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                payload = json.loads(line)
            except ValueError:
                continue
            if isinstance(payload, dict):
                out.append(payload)
                if len(out) >= MAX_JSONL_ROWS:
                    break
    return out


def parse_subfinder_jsonl(path: str | Path | None) -> list[tuple[str, str]]:
    """subfinder -json: one object per name, with the source that produced it."""
    names: list[tuple[str, str]] = []
    for row in _jsonl(path):
        host = str(row.get("host") or "").strip().lower().rstrip(".")
        if not host:
            continue
        names.append((host, str(row.get("source") or "subfinder")))
    return names


def valid_ips(values) -> list[str]:
    """Every valid A/AAAA address, deduplicated, IPv4 first then IPv6.

    Invalid strings from tool output are dropped (they are not assets);
    no valid address is dropped - first-IP-only handling lost real
    hosts behind round-robin / dual-stack DNS."""
    found: set[str] = set()
    for value in values or []:
        try:
            found.add(str(ipaddress.ip_address(str(value).strip())))
        except ValueError:
            continue
    return sorted(found, key=lambda ip: (ipaddress.ip_address(ip).version, ip))


def parse_dnsx_jsonl(path: str | Path | None) -> dict[str, dict]:
    """dnsx -json -a -aaaa -cname: name -> {a: [all A+AAAA], cname, wildcard}.

    `a` holds every address (A and AAAA merged) so existing consumers of
    host.ips inventory the full set; `aaaa` is kept separately too."""
    found: dict[str, dict] = {}
    for row in _jsonl(path):
        host = str(row.get("host") or "").strip().lower().rstrip(".")
        if not host:
            continue
        a = valid_ips(row.get("a") or [])
        aaaa = valid_ips(row.get("aaaa") or [])
        cname = [str(x).rstrip(".") for x in (row.get("cname") or []) if x]
        existing = found.get(host)
        if existing is not None:  # duplicate rows merge, never overwrite
            a = valid_ips([*existing["a"], *a, *aaaa])
            aaaa = valid_ips([*existing["aaaa"], *aaaa])
            cname = sorted({*existing["cname"], *cname})
        else:
            a = valid_ips([*a, *aaaa])
        found[host] = {
            "a": a,
            "aaaa": aaaa,
            "cname": cname,
            "wildcard": bool(row.get("wildcard") or row.get("wildcard_certificate")),
        }
    return found


def _title_markers(title: str) -> list[str]:
    from .challenge import body_markers_in

    return body_markers_in(title or "")


def parse_httpx_jsonl(path: str | Path | None) -> dict[str, HttpFingerprint]:
    """httpx -json: the whole fingerprint from one request."""
    out: dict[str, HttpFingerprint] = {}
    for row in _jsonl(path):
        # A failed row is not evidence a host answered. httpx emits
        # failed/error rows (and status_code 0) for names that resolve
        # but never serve HTTP; turning one into a fingerprint made
        # liveness count it, and the builtin recheck never ran because
        # the host looked "answered for". Skip it: the caller rechecks
        # every host httpx did not answer for.
        try:
            status_code = int(row.get("status_code") or 0)
        except (TypeError, ValueError):
            status_code = 0
        if row.get("failed") or row.get("error") or status_code <= 0:
            continue
        url = str(row.get("url") or row.get("input") or "")
        host = str(row.get("host") or "").strip().lower()
        if not host:
            host = (url.split("//")[-1].split("/")[0] if "//" in url else url).split(":")[0]
        port = str(row.get("port") or "").strip()
        tech = row.get("tech") or []
        if isinstance(tech, str):
            tech = [tech]
        hashes = row.get("hash") if isinstance(row.get("hash"), dict) else {}
        body_hash = str(row.get("body_sha256") or hashes.get("body_sha256") or hashes.get("body_md5") or "")
        fingerprint = HttpFingerprint(
            url=url,
            status_code=status_code,
            title=str(row.get("title") or "")[:200],
            server=str(row.get("webserver") or row.get("server") or "")[:120],
            tech=[str(t)[:40] for t in tech][:20],
            content_type=str(row.get("content_type") or "")[:80],
            body_sha256=body_hash[:64],
            favicon_mmh3=str(row.get("favicon") or "")[:32],
            # httpx -cdn emits cdn:true plus cdn_name; a bare boolean
            # must still read as "behind a CDN" for challenge detection.
            cdn=str(row.get("cdn_name") or ("cdn" if row.get("cdn") else ""))[:40],
            # Challenge signals when httpx emits them (header dict /
            # location); absent fields stay empty, never invented.
            header_names=sorted(
                str(k).lower() for k in (row.get("header") or {}))[:40]
            if isinstance(row.get("header"), dict) else [],
            cookie_names=sorted({
                chunk.split("=", 1)[0].strip().lower()
                for chunk in str((row.get("header") or {}).get(
                    "set-cookie", "")).split(",")
                if chunk.split("=", 1)[0].strip()
                and " " not in chunk.split("=", 1)[0].strip()})[:20]
            if isinstance(row.get("header"), dict) else [],
            # Title is often all httpx keeps of a WAF block page
            # ("Access Denied"); its markers are challenge evidence.
            body_markers=_title_markers(str(row.get("title") or "")),
            content_length=int(row.get("content_length") or -1)
            if str(row.get("content_length") or "").lstrip("-").isdigit() else -1,
            location=str(row.get("location") or (
                (row.get("header") or {}).get("location", "")
                if isinstance(row.get("header"), dict) else ""))[:300],
        )
        # The state keys hosts as `host:port`, so the fingerprint has to answer to
        # that key. httpx reports `input` as the target it was given and `host` as
        # the bare name, so keying on `host` alone loses every host that answers on
        # a port other than 80/443 - and those hosts then read as `filtered`, which
        # is a false negative a client would never forgive.
        keys = [str(row.get("input") or "").strip().lower()]
        if port:
            keys.append(f"{host}:{port}")
        keys.append(host)
        for key in keys:
            if key:
                out.setdefault(key, fingerprint)
    return out


def parse_naabu_jsonl(path: str | Path | None) -> dict[str, list[int]]:
    """naabu -json: one object per open port."""
    out: dict[str, list[int]] = {}
    for row in _jsonl(path):
        host = str(row.get("host") or row.get("ip") or "").strip().lower()
        try:
            port = int(row.get("port") or 0)
        except (TypeError, ValueError):
            continue
        if not host or not port:
            continue
        out.setdefault(host, []).append(port)
    return {host: sorted(set(ports)) for host, ports in out.items()}


def parse_nmap_xml(path: str | Path | None) -> dict[str, list[PortFinding]]:
    """nmap -oX: state, service, product and version per open port.

    `--script vuln` output is deliberately not parsed: the vuln profile is a flag
    the operator turns on, and its NSE output is not a finding this tool writes.
    """
    file = readable_file(path)
    if file is None:
        return {}
    try:
        tree = ElementTree.parse(file)
    except (ElementTree.ParseError, OSError):
        return {}
    out: dict[str, list[PortFinding]] = {}
    for host_el in tree.findall("host"):
        addresses = [a.get("addr", "") for a in host_el.findall("address")
                     if a.get("addrtype") in ("ipv4", "ipv6")]
        names = [
            n.get("name", "").lower()
            for n in host_el.findall("./hostnames/hostname")
            if n.get("name")
        ]
        key = names[0] if names else (addresses[0] if addresses else "")
        if not key:
            continue
        ports: list[PortFinding] = []
        for port_el in host_el.findall("./ports/port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue
            service = port_el.find("service")
            try:
                number = int(port_el.get("portid", "0"))
            except ValueError:
                continue
            ports.append(
                PortFinding(
                    port=number,
                    protocol=port_el.get("protocol", "tcp"),
                    service=(service.get("name", "") if service is not None else ""),
                    product=(service.get("product", "") if service is not None else ""),
                    version=(service.get("version", "") if service is not None else ""),
                    cpe=list(service.findall("cpe")) and [
                        c.text for c in service.findall("cpe") if c.text
                    ] or [],
                )
            )
        out[key] = ports
    return out


# --------------------------------------------------------------------------- #
# The built-in path
# --------------------------------------------------------------------------- #


#: getaddrinfo errnos that mean "ask again", not "this name does not
#: exist". Treating a temporary resolver failure as NXDOMAIN is a false
#: negative (host dropped) and, in the takeover check, a false positive
#: (a live CNAME target looks dangling). They must stay distinct.
_EAI_AGAIN = -3
_EAI_FAIL = -4


def resolve_status(host: str) -> tuple[list[str], list[str], str]:
    """(ips, cnames, status): status is resolved | nxdomain | temporary | error.

    One retry on a temporary failure, because parallel resolution makes
    a burst of DNS questions and a busy resolver answers some of them
    with EAI_AGAIN. Thread-safe: never touches `socket.setdefaulttimeout`
    (process global), which parallel threads would race on.
    """
    for attempt in range(2):
        try:
            infos = socket.getaddrinfo(host, None)
        except socket.gaierror as exc:
            if exc.errno in (_EAI_AGAIN, _EAI_FAIL):
                if attempt == 0:
                    continue
                return [], [], "temporary"
            return [], [], "nxdomain"
        except (socket.herror, OSError):
            return [], [], "error"
        ips = valid_ips(info[4][0] for info in infos)
        return ips, [], "resolved" if ips else "nxdomain"
    return [], [], "temporary"  # pragma: no cover - loop always returns


def resolve_name(host: str, *, timeout_s: float = 3.0) -> tuple[list[str], list[str]]:
    """A/AAAA addresses for one name, standard library only.

    `timeout_s` is kept for callers that pass it; the system resolver's
    own timeout governs `getaddrinfo`, which takes no timeout argument.
    Callers that must tell NXDOMAIN from a temporary failure use
    `resolve_status` instead.
    """
    del timeout_s
    ips, cnames, _status = resolve_status(host)
    return ips, cnames


def wildcard_baseline(apex: str, *, probes: int = 5, seed: int = 0) -> set[str]:
    """Five random labels under the apex. Anything that resolves is the wildcard.

    This is the rule his document makes mandatory before any "live" claim: if
    `*.target.com` answers for a name that cannot exist, every guessed subdomain
    would look alive, and the whole host list would be fiction.
    """
    rng = random.Random(seed or None)
    alphabet = string.ascii_lowercase + string.digits
    labels = [
        "".join(rng.choice(alphabet) for _ in range(12))
        for _ in range(max(1, probes))
    ]
    ips: set[str] = set()
    # The probes are independent DNS questions: ask them at once instead
    # of paying a resolver timeout five times in a row.
    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=min(5, len(labels))) as pool:
        results = list(pool.map(
            lambda label: resolve_status(f"{label}.{apex}"), labels))
    for found, _cnames, _status in results:
        ips.update(found)
    # A label whose lookup failed temporarily proves nothing about the
    # wildcard; ask those once more (sequentially, there are at most 5)
    # rather than risk missing the wildcard set and calling every
    # guessed name alive.
    for label, (_found, _cnames, status) in zip(labels, results):
        if status in ("temporary", "error"):
            found, _cnames, _status = resolve_status(f"{label}.{apex}")
            ips.update(found)
    return ips


def tcp_probe(host: str, port: int, *, timeout_s: float = 2.0) -> str:
    """One connect, classified: open | closed | timeout | error.

    The distinction is the accuracy point: `closed` (RST/refused) is a
    definitive answer, `timeout` only means "no answer within the
    budget" - a slow or filtered port. Collapsing both into False is
    how a shorter timeout silently becomes a false negative.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout_s):
            return "open"
    except (TimeoutError, socket.timeout):
        return "timeout"
    except ConnectionRefusedError:
        return "closed"
    except OSError:
        return "error"


def tcp_open(host: str, port: int, *, timeout_s: float = 2.0) -> bool:
    return tcp_probe(host, port, timeout_s=timeout_s) == "open"


#: Hard cap on simultaneous connect() sockets across ALL tcp_scan calls.
#: The portscan stage scans hosts in parallel and tcp_scan probes ports in
#: parallel, so without a shared cap a 200-host run multiplies out to
#: hosts x ports sockets and exhausts file descriptors (a freeze of its
#: own on a small VM). 50 concurrent connects is plenty for a short list.
#: The cap only queues probes - the semaphore wait is outside the
#: connect timeout - so it cannot turn an open port into a timeout.
TCP_SCAN_MAX_SOCKETS = 50
_tcp_scan_slots = threading.BoundedSemaphore(TCP_SCAN_MAX_SOCKETS)


def _tcp_probe_capped(host: str, port: int, *, timeout_s: float) -> str:
    with _tcp_scan_slots:
        return tcp_probe(host, port, timeout_s=timeout_s)


def _tcp_open_capped(host: str, port: int, *, timeout_s: float) -> bool:
    return _tcp_probe_capped(host, port, timeout_s=timeout_s) == "open"


def tcp_scan(host: str, ports: tuple[int, ...] = BUILTIN_PORTS, *,
             timeout_s: float = 2.0,
             recheck_timeout_s: float | None = 5.0) -> list[int]:
    """A connect scan. Slower and louder than naabu, and honest about both.

    Ports are probed in parallel (bounded). Accuracy rule: a port that
    TIMED OUT at `timeout_s` is rechecked once at `recheck_timeout_s`
    (the pre-v1.6 5s), in parallel and under the same socket cap, so
    cutting the first-pass timeout to 2s cannot lose a port that
    answers in 3s. Refused ports are not rechecked - RST is an answer.
    Pass `recheck_timeout_s=None` (or <= timeout_s) to disable.
    Result is sorted, so parallel completion order never leaks out.
    """
    from concurrent.futures import ThreadPoolExecutor

    if not ports:
        return []
    with ThreadPoolExecutor(max_workers=min(20, len(ports))) as pool:
        first = list(pool.map(
            lambda port: _tcp_probe_capped(host, port, timeout_s=timeout_s), ports
        ))
    open_ports = {port for port, status in zip(ports, first) if status == "open"}
    timed_out = [port for port, status in zip(ports, first) if status == "timeout"]
    if timed_out and recheck_timeout_s and recheck_timeout_s > timeout_s:
        with ThreadPoolExecutor(max_workers=min(20, len(timed_out))) as pool:
            second = list(pool.map(
                lambda port: _tcp_probe_capped(
                    host, port, timeout_s=recheck_timeout_s),
                timed_out,
            ))
        open_ports.update(
            port for port, status in zip(timed_out, second) if status == "open")
    return sorted(open_ports)


def title_of(html: str) -> str:
    match = TITLE_RE.search(html or "")
    if not match:
        return ""
    return " ".join(match.group(1).split())[:200]


def tech_from(headers: dict[str, str], body: str = "") -> list[str]:
    """Product names from the server header and the page's own generator tag."""
    found: list[str] = []
    haystack = " ".join(
        [
            str(headers.get("server", "")),
            str(headers.get("x-powered-by", "")),
            str(headers.get("x-generator", "")),
        ]
    )
    for regex in PRODUCT_RES:
        for match in regex.finditer(haystack):
            token = f"{match.group(1)}/{match.group(2)}"
            if token not in found:
                found.append(token)
    for match in META_GENERATOR_RE.finditer(body or ""):
        token = match.group(1).strip()[:60]
        if token and token not in found:
            found.append(token)
    return found


def fingerprint_from_response(
    url: str, status: int, headers: dict[str, str], content_type: str, body: str,
    *, final_url: str = "", redirect_chain=(), redirect_error: str = "",
) -> HttpFingerprint:
    lowered = {str(k).lower(): str(v) for k, v in headers.items()}
    from .challenge import body_markers_in

    cookie_names = []
    for chunk in lowered.get("set-cookie", "").split(","):
        name = chunk.split("=", 1)[0].strip().lower()
        if name and " " not in name:
            cookie_names.append(name)
    return HttpFingerprint(
        url=url,
        status_code=status,
        title=title_of(body),
        server=lowered.get("server", "")[:120],
        tech=tech_from(lowered, body),
        content_type=content_type,
        # Body hash so the builtin path can do the same wildcard /
        # default-vhost comparison httpx fingerprints allow.
        body_sha256=hashlib.sha256((body or "").encode("utf-8", "replace")).hexdigest(),
        cdn=("cloudflare" if lowered.get("cf-ray") else
             "akamai" if ("akamai" in lowered.get("server", "")
                          or any(k.startswith(("akamai-", "x-akamai"))
                                 for k in lowered)) else ""),
        # Challenge signals (point 19): names/markers only, no values.
        header_names=sorted(lowered)[:40],
        cookie_names=sorted(set(cookie_names))[:20],
        body_markers=body_markers_in(body or ""),
        location=lowered.get("location", "")[:300],
        final_url=(final_url or url)[:500],
        final_status_code=status,
        redirect_chain=[
            f"{h.get('status')} {h.get('from')} -> {h.get('to')}"
            + ("" if h.get("followed") else f" (not followed: {h.get('reason')})")
            for h in (redirect_chain or []) if isinstance(h, dict)][:10],
        redirect_error=redirect_error or "",
        content_length=len((body or "").encode("utf-8", "replace")),
    )


def product_versions(server_header: str, tech: list[str]) -> list[tuple[str, str]]:
    """(product, version) pairs a header actually states. The strongest source."""
    pairs: list[tuple[str, str]] = []
    for text in [server_header, *tech]:
        for regex in PRODUCT_RES:
            for match in regex.finditer(text or ""):
                pair = (match.group(1).lower(), match.group(2))
                if pair not in pairs:
                    pairs.append(pair)
    return pairs


def tool_path(used: bool, *, tool: str = "") -> ToolPath:
    return ToolPath.EXTERNAL if used else ToolPath.BUILTIN
