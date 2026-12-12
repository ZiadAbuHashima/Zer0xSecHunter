from zer0x.secrets import RULES, scan_bundle, scan_text, shannon
from zer0x.state import Confidence, SecretKind

# Fake fixture value, split so GitHub secret scanning does not flag it;
# the joined value is unchanged.
AWS = "AK" + "IAQ7Z2XN4PLM8TKV3R"
GOOGLE = "AI" + "zaSyD8fK2mQ7xR1tL9vN4pW6zY3hB5cJ0aS1d"
GITHUB = "gh" + "p_9dK2mQ7xR1tL9vN4pW6zY3hB5cJ0aS1dEf2G"


def test_aws_key_is_confirmed_and_plaintext():
    hits = scan_text(f'var k = "{AWS}";', host="a.example.com", file="app.js")
    assert [h.pattern for h in hits] == ["aws_access_key"]
    assert hits[0].value == AWS
    assert hits[0].confidence is Confidence.CONFIRMED
    assert hits[0].kind is SecretKind.CLOUD_KEY


def test_google_and_github_formats():
    text = f'const g="{GOOGLE}"; const h="{GITHUB}";'
    patterns = {h.pattern for h in scan_text(text, host="a.example.com", file="app.js")}
    assert {"google_api_key", "github_token"} <= patterns


def test_private_key_block():
    text = "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEow...\n-----END RSA " + "PRIVATE KEY-----"
    hits = scan_text(text, host="a.example.com", file="key.txt")
    assert hits[0].kind is SecretKind.PRIVATE_KEY
    assert hits[0].line == 1


def test_generic_assignment_needs_entropy():
    good = 'const apiKey = "9f2bK7xQ1mZ8pR4tL6vN3wY5";'
    weak = 'const apiKey = "aaaaaaaaaaaaaaaaaa";'
    assert [h.pattern for h in scan_text(good, host="a.example.com", file="a.js")] == ["generic_assignment"]
    assert scan_text(weak, host="a.example.com", file="a.js") == []


def test_placeholder_values_are_not_reported():
    for text in (
        'const apiKey = "YOUR_API_KEY_HERE";',
        'const apiKey = "xxxxxxxxxxxxxxxxxxxx";',
        'const apiKey = "process.env.API_KEY";',
    ):
        assert scan_text(text, host="a.example.com", file="a.js") == []


def test_duplicate_values_report_once():
    text = f'"{AWS}"\n"{AWS}"\n'
    assert len(scan_text(text, host="a.example.com", file="a.js")) == 1


def test_line_numbers_point_at_the_hit():
    text = "\n\n\nconst x = 1;\nconst k = \"" + AWS + "\";"
    assert scan_text(text, host="a.example.com", file="a.js")[0].line == 5


def test_ordinary_code_produces_nothing():
    text = "function render(items) { return items.map(i => i.name).join(','); }"
    assert scan_text(text, host="a.example.com", file="a.js") == []


def test_entropy_of_random_string_beats_a_word():
    assert shannon("9f2bK7xQ1mZ8pR4tL6vN3wY5") > shannon("passwordpassword")


def test_every_rule_has_a_name_and_compiles():
    assert len({r.name for r in RULES}) == len(RULES)
    assert all(r.pattern.search("") is None for r in RULES)


def test_scan_bundle_records_the_url_as_the_file():
    hits = scan_bundle(f'"{AWS}"', url="https://a.example.com/app.js", host="a.example.com")
    assert hits[0].file == "https://a.example.com/app.js"
