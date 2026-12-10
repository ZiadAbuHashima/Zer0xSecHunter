"""The timing numbers, measured on this machine rather than modelled.

Two kinds of number live in MODEL.md and in what the operator was told:

  * **per-operation costs** - measured by `bench/bench.py` and re-measured here.
  * **the run-time model** - `requests / global_rps + fixed`, which is arithmetic
    on request counts, not a measurement. It is checked here against a real
    local server: send N requests through the governed client at a known rate
    and time it.

Nothing in this file estimates a rate it could measure.
"""

from __future__ import annotations

import json
import statistics
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from zer0x.interfaces import Budget, ConcurrencyGate, HostRateLimiter, ScopeGate
from zer0x.http import GovernedClient, UrllibTransport
from zer0x.normalize import endpoint_key, normalize_path
from zer0x.selftest import run_self_test
from zer0x.state import Budgets, TargetScope


class Tiny(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def timeit(fn, n, warmup=200):
    for _ in range(warmup):
        fn()
    samples = []
    for _ in range(5):
        start = time.perf_counter()
        for _ in range(n):
            fn()
        samples.append((time.perf_counter() - start) / n)
    return min(samples)


def layer_costs() -> dict:
    gate = ScopeGate(TargetScope(apex="example.com", deny_suffixes=["stripe.com"]))
    return {
        "scope_gate_us": timeit(lambda: gate.check("https://api.example.com/v1/users/42?page=2"), 20000) * 1e6,
        "normalize_path_us": timeit(lambda: normalize_path("/api/v1/users/42/orders/2024-12-10"), 20000) * 1e6,
        "endpoint_key_us": timeit(lambda: endpoint_key("https://api.example.com/v1/users/42"), 20000) * 1e6,
    }


def rate_experiment(rps: float, requests: int) -> dict:
    server = ThreadingHTTPServer(("127.0.0.1", 0), Tiny)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        gate = ScopeGate(TargetScope(apex=f"127.0.0.1:{port}", fixture_mode=True))
        limiter = HostRateLimiter(rps_per_host=rps, global_rps=rps)
        budget = Budget(Budgets(max_api_probes=10**6))
        client = GovernedClient(
            UrllibTransport(), gate=gate, limiter=limiter, budget=budget,
            concurrency=ConcurrencyGate(50),
        )
        started = time.perf_counter()
        for _ in range(requests):
            client.probe(f"http://127.0.0.1:{port}/")
        elapsed = time.perf_counter() - started
    finally:
        server.shutdown()
    return {
        "rps": rps,
        "requests": requests,
        "elapsed_s": round(elapsed, 3),
        "measured_rps": round(requests / elapsed, 1),
        "model_seconds": round(requests / rps, 3),
    }


def concurrency_experiment(limit: int, threads: int, each: int) -> dict:
    server = ThreadingHTTPServer(("127.0.0.1", 0), Tiny)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    gate_obj = ConcurrencyGate(limit)
    try:
        gate = ScopeGate(TargetScope(apex=f"127.0.0.1:{port}", fixture_mode=True))
        limiter = HostRateLimiter(rps_per_host=10000, global_rps=10000)
        client = GovernedClient(
            UrllibTransport(), gate=gate, limiter=limiter,
            budget=Budget(Budgets(max_api_probes=10**6)), concurrency=gate_obj,
        )
        errors: list[str] = []

        def work():
            for _ in range(each):
                try:
                    client.probe(f"http://127.0.0.1:{port}/")
                except Exception as exc:  # noqa: BLE001
                    errors.append(type(exc).__name__)

        started = time.perf_counter()
        workers = [threading.Thread(target=work) for _ in range(threads)]
        for w in workers:
            w.start()
        for w in workers:
            w.join()
        elapsed = time.perf_counter() - started
    finally:
        server.shutdown()
    return {
        "limit": limit,
        "threads": threads,
        "requests": threads * each,
        "peak_in_flight": gate_obj.peak,
        "waited": gate_obj.waited,
        "elapsed_s": round(elapsed, 3),
        "errors": errors[:3],
    }


def main() -> int:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp/qa-perf")
    out.mkdir(parents=True, exist_ok=True)

    costs = layer_costs()
    per_url = costs["scope_gate_us"] + costs["normalize_path_us"] + costs["endpoint_key_us"]

    started = time.perf_counter()
    result = run_self_test(out / "run")
    run_wall_s = time.perf_counter() - started

    rates = [rate_experiment(50, 100), rate_experiment(200, 200)]
    concurrency = [concurrency_experiment(4, 16, 4), concurrency_experiment(16, 16, 4)]

    payload = {
        "machine": {"python": sys.version.split()[0]},
        "layer_costs": {k: round(v, 2) for k, v in costs.items()},
        "per_url_us": round(per_url, 2),
        "arithmetic": {
            "60k_urls_s": round(60_000 * per_url / 1e6, 2),
            "60k_sqlite_s_at_46us": round(60_000 * 46.52 / 1e6, 2),
        },
        "full_run": {
            "wall_clock_s": round(run_wall_s, 2),
            "hosts": result.state.host_counts(),
            "model_calls": result.state.ai_calls,
            "model_tokens": result.state.ai_tokens,
        },
        "rate_experiments": rates,
        "concurrency_experiments": concurrency,
    }
    path = out / "perf.json"
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
