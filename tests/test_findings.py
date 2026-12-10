import pytest

from zer0x.state import Confidence, Endpoint, DiscoveryMethod, Finding, Indicator, IndicatorClass


def ind(klass, name):
    return Indicator(klass=klass, name=name)


def test_confirmed_needs_two_classes():
    with pytest.raises(ValueError):
        Finding(
            host="api.example.com",
            category="idor_candidate",
            confidence=Confidence.CONFIRMED,
            indicator_classes=[IndicatorClass.HTTP, IndicatorClass.HTTP],
        )


def test_two_classes_promote():
    finding = Finding(
        host="api.example.com",
        category="idor_candidate",
        confidence=Confidence.CONFIRMED,
        indicator_classes=[IndicatorClass.HTTP, IndicatorClass.CONTENT],
    )
    assert finding.promotable


def test_single_indicator_stays_inferred():
    finding = Finding(host="api.example.com", category="debug_endpoint")
    assert finding.confidence is Confidence.INFERRED
    assert not finding.promotable


def test_endpoint_with_two_classes():
    endpoint = Endpoint(
        key="/api/v1/users/{int}",
        host="api.example.com",
        discovery=DiscoveryMethod.JS_LITERAL,
        confidence=Confidence.CONFIRMED,
        indicators=[ind(IndicatorClass.CONTENT, "literal in app.js"), ind(IndicatorClass.HTTP, "405 on PUT")],
    )
    assert endpoint.independent_classes() == {IndicatorClass.CONTENT, IndicatorClass.HTTP}
    with pytest.raises(ValueError):
        Endpoint(
            key="/api/v1/x",
            host="api.example.com",
            discovery=DiscoveryMethod.GUESS,
            confidence=Confidence.CONFIRMED,
            indicators=[ind(IndicatorClass.CONTENT, "a"), ind(IndicatorClass.CONTENT, "b")],
        )
