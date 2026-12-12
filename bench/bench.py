"""Measure what the 13 fixes actually cost per operation, on this machine."""
from __future__ import annotations

import json
import os
import statistics
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from zer0x.interfaces import (
    Artifact, ArtifactKind, Budget, HostRateLimiter, ScopeGate, parse_retry_after,
)
from zer0x.normalize import endpoint_key, normalize_path
from zer0x.state import (
    AssetState, Authorization, Budgets, Confidence, Endpoint, DiscoveryMethod,
    Finding, Host, Indicator, IndicatorClass, PipelineStage, RunState, StateStore,
    TargetScope,
)


def timeit(fn, n, warmup=200):
    for _ in range(warmup):
        fn()
    samples = []
    for _ in range(5):
        t0 = time.perf_counter()
        for _ in range(n):
            fn()
        samples.append((time.perf_counter() - t0) / n)
    return min(samples)


def us(seconds):
    return seconds * 1e6


results = {}

gate = ScopeGate(TargetScope(apex="example.com", deny_suffixes=["stripe.com"]))
results["scope_gate.check(url)"] = timeit(lambda: gate.check("https://api.example.com/v1/users/42?page=2"), 20000)

results["normalize_path"] = timeit(lambda: normalize_path("/api/v1/users/8f14e45f-ceea-467a-9a3f-1b2c3d4e5f60/orders/2024-12-10"), 20000)
results["endpoint_key"] = timeit(lambda: endpoint_key("https://api.example.com/v1/users/42?page=2&limit=50"), 20000)

class FakeClock:
    def __init__(self): self.t = 0.0
    def __call__(self): return self.t
    def sleep(self, s): self.t += s

clock = FakeClock()
lim = HostRateLimiter(rps_per_host=2, global_rps=50, clock=clock, sleep=clock.sleep)
lim.acquire("a.example.com")
results["limiter.acquire (no wait)"] = timeit(lambda: (lim.acquire("a.example.com"), setattr(lim._hosts["a.example.com"], "next_at", 0.0)), 20000)
results["limiter.note_response(200)"] = timeit(lambda: lim.note_response("a.example.com", 200), 20000)
results["parse_retry_after(int)"] = timeit(lambda: parse_retry_after("120"), 20000)

budget = Budget(Budgets(shallow_pages_per_host=10**9))
i = [0]
def take():
    i[0] += 1
    budget.take_page("h")
results["budget.take_page"] = timeit(take, 20000)

ind_http = Indicator(klass=IndicatorClass.HTTP, name="405 on PUT")
ind_content = Indicator(klass=IndicatorClass.CONTENT, name="literal in app.js")
results["Finding model_validate (+2 rule)"] = timeit(lambda: Finding(
    host="a.example.com", category="idor_candidate", confidence=Confidence.CONFIRMED,
    indicator_classes=[IndicatorClass.HTTP, IndicatorClass.CONTENT],
), 20000)
results["Endpoint model_validate"] = timeit(lambda: Endpoint(
    key="/api/v1/x", host="a.example.com", discovery=DiscoveryMethod.JS_LITERAL,
    confidence=Confidence.CONFIRMED, indicators=[ind_http, ind_content],
), 20000)

host = Host(host="api.example.com")
results["Host model_dump_json"] = timeit(lambda: host.model_dump_json(), 20000)
results["Artifact.of(200 items)"] = timeit(lambda: Artifact.of(ArtifactKind.HOSTS, PipelineStage.ENUMERATE, [Host(host=f"h{n}.example.com") for n in range(200)]), 300)

# SQLite transition vs rewriting a JSON blob of the whole run
tmp = Path(tempfile.mkdtemp())
state = RunState(
    authorization=Authorization(program="p", scope_text="*.example.com", issued_on=date(2026, 12, 1)),
    scope=TargetScope(apex="example.com"),
)
store = StateStore(tmp / "bench.db")
store.initialise(state)
for n in range(200):
    store.upsert_host(Host(host=f"h{n}.example.com"))
store.transition("h0.example.com", AssetState.RESOLVED, reason="A record")

seq = iter(range(10**6))
def one_transition():
    k = next(seq) % 200
    h = f"h{k}.example.com"
    if store.get_host(h).state is AssetState.DISCOVERED:
        store.transition(h, AssetState.RESOLVED, reason="A record")
    else:
        store.transition(h, AssetState.ALIVE, reason="200")
results["sqlite transition (get+write+event)"] = timeit(one_transition, 2000, warmup=50)

big = {f"h{n}.example.com": Host(host=f"h{n}.example.com") for n in range(200)}
def rewrite_json():
    json.dumps({k: v.model_dump(mode="json") for k, v in big.items()}, ensure_ascii=False)
results["json rewrite of 200-host state"] = timeit(rewrite_json, 500, warmup=50)

# nmap XML parse vs text scraping
ports = "".join(
    f'<port protocol="tcp" portid="{p}"><state state="open"/><service name="http" product="nginx" version="1.24.{p}"/></port>'
    for p in range(1, 1001)
)
xml_doc = f'<nmaprun><host><ports>{ports}</ports></host></nmaprun>'
text_doc = "".join(f"{p}/tcp open http nginx 1.24.{p}\n" for p in range(1, 1001))
results["nmap XML parse (1000 ports)"] = timeit(lambda: ET.fromstring(xml_doc), 200)
results["nmap text scrape (1000 ports)"] = timeit(lambda: [l.split() for l in text_doc.splitlines()], 200)

# secret scan cost over 1 MB of JS
# Fake key split for secret scanning; joined value unchanged.
js = (("var config={apiKey:'" + "AK" + "IAIOSFODNN7EXAMPLE" + "',region:'eu-west-1'};function boot(){return 1;}\n") * 12000)[:1_000_000]
import re
PAT = re.compile(r"(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35})")
results["secret regex over 1 MB JS"] = timeit(lambda: PAT.findall(js), 20)

print(f"{'operation':46s} {'microseconds':>14s}")
for k, v in results.items():
    print(f"{k:46s} {us(v):14.2f}")
print()
print("machine:", os.uname().sysname, os.uname().machine, "python", sys.version.split()[0])
