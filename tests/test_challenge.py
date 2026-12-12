from zer0x.challenge import ChallengeAction, detect_challenge, next_action
from zer0x.state import ChallengeProvider


def test_cf_mitigated_header_wins():
    rec = detect_challenge(status_code=403, headers={"cf-mitigated": "challenge", "cf-ray": "8f1"})
    assert rec is not None
    assert rec.provider is ChallengeProvider.CLOUDFLARE
    assert rec.marker == "cf-mitigated"


def test_cf_ray_with_403():
    rec = detect_challenge(status_code=403, headers={"cf-ray": "8f1-AMS", "server": "cloudflare"})
    assert rec and rec.provider is ChallengeProvider.CLOUDFLARE


def test_interstitial_body_with_200():
    rec = detect_challenge(status_code=200, headers={"cf-ray": "8f1"}, body="<title>Just a moment...</title>")
    assert rec and rec.page_type == "interstitial"


def test_captcha_page_type():
    rec = detect_challenge(status_code=403, headers={"cf-mitigated": "challenge"}, body="<div class=turnstile>")
    assert rec and rec.page_type == "captcha"


def test_plain_403_is_not_a_challenge():
    assert detect_challenge(status_code=403, headers={"server": "nginx"}, body="Forbidden") is None


def test_other_wafs():
    assert detect_challenge(status_code=403, headers={"akamai-grn": "0.1"}).provider is ChallengeProvider.AKAMAI
    assert detect_challenge(status_code=403, headers={"incap_ses_1": "x"}).provider is ChallengeProvider.IMPERVA


def test_cdn_without_markers_needs_a_challenge_status():
    # Point 19: CDN + challenge status alone is possible, not challenged.
    from zer0x.challenge import classify_challenge
    assert detect_challenge(status_code=200, headers={}, cdn="cloudflare") is None
    assert detect_challenge(status_code=503, headers={}, cdn="cloudflare") is None
    assessment = classify_challenge(status_code=503, headers={}, cdn="cloudflare")
    assert assessment.classification == "possible"
    assert assessment.evidence


def test_next_action_rules():
    rec = detect_challenge(status_code=403, headers={"cf-mitigated": "challenge"})
    assert next_action(rec)[0] is ChallengeAction.TRY_HEADLESS
    assert next_action(rec, has_cookie=True)[0] is ChallengeAction.USE_COOKIE
    assert next_action(rec, attempts_used=1)[0] is ChallengeAction.SKIP
    assert next_action(rec, attempts_total=5, max_attempts_total=5)[0] is ChallengeAction.SKIP
    assert next_action(rec, headless_available=False)[0] is ChallengeAction.CLIENT_FIX


def test_akamai_block_variants():
    from zer0x.challenge import blocked_label, classify_challenge
    # httpx-only evidence: cdn_name + Access Denied title, no headers/body.
    a = classify_challenge(status_code=403, headers={},
                           body="Access Denied", cdn="akamai",
                           content_type="text/html")
    assert a.classification == "confirmed"
    assert a.provider is ChallengeProvider.AKAMAI
    assert a.marker == "akamai-access-denied"
    assert blocked_label(a.provider) == "blocked by Akamai/WAF"
    # Server header + classic block body.
    rec = detect_challenge(
        status_code=403, headers={"server": "AkamaiGHost"},
        body="<title>Access Denied</title>Reference #18.abc "
             "errors.edgesuite.net")
    assert rec and rec.provider is ChallengeProvider.AKAMAI
    assert rec.classification == "confirmed"
    # x-akamai header + html 403: probable, still named Akamai.
    a = classify_challenge(status_code=403,
                           headers={"x-akamai-transformed": "9"},
                           content_type="text/html")
    assert a.classification == "probable"
    assert a.provider is ChallengeProvider.AKAMAI
    # Generic CDN + 403 stays possible (point 19 unchanged).
    a = classify_challenge(status_code=403, headers={}, cdn="cdn",
                           content_type="text/html")
    assert a.classification == "possible"
    # Akamai CDN serving a normal 200 is not a block.
    a = classify_challenge(status_code=200, headers={}, cdn="akamai",
                           body="<title>Real Site</title>")
    assert a.classification in ("none", "possible")
