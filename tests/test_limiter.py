import pytest

from zer0x.interfaces import HostBlocked, HostRateLimiter, ResponseVerdict, parse_retry_after


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t

    def sleep(self, seconds):
        self.t += seconds


def make(**kwargs):
    clock = FakeClock()
    limiter = HostRateLimiter(
        rps_per_host=10, global_rps=None, clock=clock, sleep=clock.sleep, **kwargs
    )
    return limiter, clock


def test_pacing_per_host():
    limiter, clock = make()
    limiter.acquire("a.example.com")
    waited = limiter.acquire("a.example.com")
    assert waited == pytest.approx(0.1, abs=1e-6)
    # a second host is not held up by the first
    assert limiter.acquire("b.example.com") == 0.0


def test_retry_after_is_honoured_and_capped():
    limiter, clock = make(retry_after_cap_s=300)
    verdict = limiter.note_response("a.example.com", 429, retry_after="120")
    assert verdict is ResponseVerdict.SLOW_DOWN
    assert limiter.acquire("a.example.com") == pytest.approx(120, abs=1e-3)


def test_retry_after_over_cap_is_clamped():
    limiter, _ = make(retry_after_cap_s=60)
    limiter.note_response("a.example.com", 429, retry_after="86400")
    assert limiter.acquire("a.example.com") == pytest.approx(60, abs=1e-3)


def test_circuit_breaker_after_repeated_blocks():
    limiter, _ = make(block_after_consecutive=3)
    for _ in range(3):
        limiter.note_response("a.example.com", 429, retry_after="1")
    assert limiter.is_blocked("a.example.com")
    with pytest.raises(HostBlocked):
        limiter.acquire("a.example.com")


def test_challenge_blocks_immediately():
    limiter, _ = make()
    verdict = limiter.note_response("a.example.com", 403, challenge=True)
    assert verdict is ResponseVerdict.CHALLENGE
    assert limiter.is_blocked("a.example.com")


def test_plain_403_is_not_a_ban_on_first_sight():
    limiter, _ = make(block_after_consecutive=3)
    assert limiter.note_response("a.example.com", 403) is ResponseVerdict.SLOW_DOWN
    assert not limiter.is_blocked("a.example.com")


def test_success_recovers_the_interval_gradually():
    # Intentional change (adaptive rate, reconFTW-style): one success
    # no longer resets the interval instantly - a host that just
    # rate-limited us earns its rate back x1.2 per success, bounded
    # below by the base interval. Instant reset re-hammered the host
    # on the very next request.
    limiter, _ = make()
    limiter.note_response("a.example.com", 429, retry_after="1")
    limiter.note_response("a.example.com", 200)
    limiter.acquire("a.example.com")
    # base 0.1 -> backoff 0.2 -> one success 0.2/1.2
    assert limiter.acquire("a.example.com") == pytest.approx(0.2 / 1.2, abs=1e-6)
    for _ in range(10):
        limiter.note_response("a.example.com", 200)
    limiter.acquire("a.example.com")
    assert limiter.acquire("a.example.com") == pytest.approx(0.1, abs=1e-6)
    actions = [e["action"] for e in limiter.adaptive_events]
    assert actions[0] == "backoff" and "recover" in actions


def test_shared_edge_cooldown_applies_to_siblings():
    limiter, _ = make(block_after_consecutive=99)
    limiter.note_response("a.example.com", 429, retry_after="30", group="asn-13335")
    assert limiter.acquire("b.example.com", group="asn-13335") == pytest.approx(30, abs=1e-3)
    assert limiter.acquire("c.example.com", group="asn-99999") == 0.0


def test_tool_call_cap():
    limiter, _ = make(max_retries_per_tool=2)
    assert limiter.allow_tool_call("a.example.com", "katana")
    assert limiter.allow_tool_call("a.example.com", "katana")
    assert not limiter.allow_tool_call("a.example.com", "katana")
    assert limiter.allow_tool_call("a.example.com", "nmap")


def test_parse_retry_after_forms():
    assert parse_retry_after("15") == 15
    assert parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT") == 0
    assert parse_retry_after("nonsense") is None
    assert parse_retry_after(None) is None
