import pytest

from zer0x.jsintel import (
    MAX_WINDOW_CHARS,
    candidate_secret_kind,
    extract_versions,
    find_candidates,
    version_candidates,
)
from zer0x.state import ComponentVersion, Confidence, SecretKind, VersionSource

# Fake fixture value, split so GitHub secret scanning does not flag it;
# the joined value is unchanged.
FAKE_AWS_KEY = "AK" + "IAQ7Z2XN4PLM8TKV3R"
FAKE_JWT = "ey" + "JhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc123xyz"

BUNDLE = """
var cfg = { db: "postgres://admin:hunter2@db.internal:5432/app" };
const apiKey = "9f2bK7xQ1mZ8pR4tL6vN3wY5";
const aws = "__FAKE_AWS__";
headers["Authorization"] = "Bearer __FAKE_JWT__";
var id = "3f2504e0-4f89-11d3-9a0c-0305e82c3301";
var v = "1.2.3";
var asset = "/static/logo.png";
""".replace("__FAKE_AWS__", FAKE_AWS_KEY).replace("__FAKE_JWT__", FAKE_JWT)


def candidates(text=BUNDLE):
    return find_candidates(text, host="a.example.com", file="app.js")


def test_a_connection_string_is_a_candidate():
    kinds = {c.kind_hint for c in candidates()}
    assert "connection_string" in kinds


def test_a_bearer_token_and_an_assignment_are_candidates():
    kinds = {c.kind_hint for c in candidates()}
    assert "token" in kinds
    assert "key" in kinds


def test_a_uuid_a_version_and_an_asset_path_are_not_candidates():
    values = {c.value for c in candidates()}
    assert "3f2504e0-4f89-11d3-9a0c-0305e82c3301" not in values
    assert "1.2.3" not in values
    assert "/static/logo.png" not in values


def test_no_window_contains_a_confirmed_value():
    """The whole point of the rule: a confirmed key never reaches the model."""
    for candidate in candidates():
        assert FAKE_AWS_KEY not in candidate.window
        assert "9f2bK7xQ1mZ8pR4tL6vN3wY5" not in candidate.window


def test_no_window_contains_another_candidate_in_full():
    for candidate in candidates():
        for other in candidates():
            if other.value == candidate.value:
                continue
            assert other.value not in candidate.window


def test_a_confirmed_candidate_is_marked_and_shaped():
    aws = next(c for c in candidates() if c.value.startswith("AKIA"))
    assert aws.confirmed_pattern == "aws_access_key"
    assert "<confirmed:aws_access_key:20>" in aws.window


def test_an_unconfirmed_candidate_is_truncated_to_twelve_chars():
    connection = next(c for c in candidates() if c.kind_hint == "connection_string")
    assert connection.value[:12] in connection.window
    assert connection.value not in connection.window


def test_windows_are_bounded():
    noisy = "\n".join(f'var k{i} = "token{i}aaaaaaaaaaaaaaaaaaaaaaaa";' for i in range(30))
    for candidate in find_candidates(noisy, host="a.example.com", file="big.js"):
        assert len(candidate.window) <= MAX_WINDOW_CHARS


def test_candidates_are_capped_per_file():
    noisy = "\n".join(f'var k{i} = "9f2bK7xQ1mZ8pR4tL6vN3w{i:02d}";' for i in range(50))
    assert len(find_candidates(noisy, host="a.example.com", file="big.js", limit=20)) == 20


def test_duplicate_values_appear_once():
    text = 'const a = "9f2bK7xQ1mZ8pR4tL6vN3wY5";\nconst b = "9f2bK7xQ1mZ8pR4tL6vN3wY5";'
    assert len(find_candidates(text, host="a.example.com", file="a.js")) == 1


def test_candidate_kind_maps_to_a_secret_kind():
    assert candidate_secret_kind("connection_string") is SecretKind.CONNECTION_STRING
    assert candidate_secret_kind("token") is SecretKind.TOKEN
    assert candidate_secret_kind("password") is SecretKind.PASSWORD
    assert candidate_secret_kind("nonsense") is SecretKind.OTHER


# -- versions --------------------------------------------------------------- #


def test_a_version_from_a_filename_is_inferred_not_confirmed():
    versions = extract_versions("", url="https://a.example.com/lib/jquery-3.6.0.min.js")
    jquery = next(v for v in versions if v.name == "jquery")
    assert jquery.version == "3.6.0"
    assert jquery.source is VersionSource.FILENAME
    assert jquery.confidence is Confidence.INFERRED


def test_a_banner_and_a_manifest_are_read():
    text = "/*! jQuery v3.6.0 */ var m = {\"react\":\"18.2.0\"};"
    versions = {v.name: v for v in extract_versions(text)}
    assert versions["jquery"].source is VersionSource.BANNER
    assert versions["react"].source is VersionSource.MANIFEST


def test_a_version_is_never_twice():
    text = "/*! jQuery v3.6.0 */ jquery-3.6.0.min.js"
    names = [v.name for v in extract_versions(text, url="https://a/jquery-3.6.0.min.js")]
    assert names.count("jquery") == 1


def test_an_ai_version_cannot_be_confirmed():
    with pytest.raises(ValueError):
        ComponentVersion(name="react", version="18.2.0", source=VersionSource.AI_INFERRED,
                         confidence=Confidence.CONFIRMED)


def test_version_candidates_only_cover_components_without_a_version():
    text = 'var a = "/js/jquery.js"; var b = "/js/axios.js";'
    found = version_candidates(text, host="a.example.com", file="app.js", known={"jquery"})
    assert [c.component for c in found] == ["axios"]


def test_a_header_version_must_carry_a_version():
    with pytest.raises(ValueError):
        ComponentVersion(name="nginx", version="", source=VersionSource.HEADER)
