from pathlib import Path

import pytest

from zer0x.apikey import (
    ENV_KEY,
    ENV_MODEL,
    ApiConfig,
    ApiKeyError,
    load_api_config,
    read_yaml_config,
    validate_key,
    validate_model,
)

GOOD = "sk-live-9f2bK7xQ1mZ8pR4tL6vN3wY5"


def write(tmp_path, text):
    path = tmp_path / "config.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_a_plain_config_loads(tmp_path):
    path = write(tmp_path, f'api_key: "{GOOD}"\nmodel: gpt-4.1-mini\n')
    config = load_api_config(path, environ={})
    assert config.model == "gpt-4.1-mini"
    assert config.source == "file"


def test_an_unquoted_ampersand_key_is_recovered(tmp_path):
    """The trap from his document: `api_key: &abc` is a YAML anchor, value None."""
    key = "&abc123DEF456ghi789JKL012mno345"
    path = write(tmp_path, f"api_key: {key}\nmodel: gpt-4.1-mini\n")
    config = load_api_config(path, environ={})
    assert config.authorization_header()["Authorization"] == f"Bearer {key}"


def test_an_alias_style_key_does_not_raise(tmp_path):
    key = "*abc123DEF456ghi789JKL012mno345"
    path = write(tmp_path, f"api_key: {key}\nmodel: gpt-4.1-mini\n")
    assert load_api_config(path, environ={}).authorization_header()["Authorization"].endswith(key)


def test_a_quoted_key_with_a_hash_is_kept_whole(tmp_path):
    key = "sk-live-abc#def1234567890xyz"
    path = write(tmp_path, f'api_key: "{key}"\nmodel: m\n')
    assert load_api_config(path, environ={}).authorization_header()["Authorization"].endswith(key)


def test_the_environment_wins(tmp_path):
    path = write(tmp_path, f'api_key: "{GOOD}"\nmodel: from-file\n')
    config = load_api_config(path, environ={ENV_KEY: "env-key-0123456789abcdef", ENV_MODEL: "env-model"})
    assert config.source == "env"
    assert config.model == "env-model"


def test_environment_key_can_borrow_the_model_from_the_file(tmp_path):
    path = write(tmp_path, f'api_key: "{GOOD}"\nmodel: from-file\n')
    config = load_api_config(path, environ={ENV_KEY: "env-key-0123456789abcdef"})
    assert config.model == "from-file"


def test_a_missing_file_without_env_is_a_clear_error(tmp_path):
    with pytest.raises(ApiKeyError) as exc:
        load_api_config(tmp_path / "nope.yaml", environ={})
    assert "not found" in str(exc.value)


def test_an_empty_key_fails_loudly(tmp_path):
    path = write(tmp_path, "api_key: ''\nmodel: m\n")
    with pytest.raises(ApiKeyError):
        load_api_config(path, environ={})


def test_a_placeholder_key_is_rejected(tmp_path):
    path = write(tmp_path, 'api_key: "your-api-key-here-000000"\nmodel: m\n')
    with pytest.raises(ApiKeyError) as exc:
        load_api_config(path, environ={})
    assert "placeholder" in str(exc.value)


def test_a_key_with_whitespace_is_rejected():
    with pytest.raises(ApiKeyError):
        validate_key("abc def ghi jkl mno pqr", origin="file")


def test_a_short_key_is_rejected():
    with pytest.raises(ApiKeyError):
        validate_key("short", origin="file")


def test_model_names_are_validated():
    assert validate_model("gpt-4.1-mini", origin="file") == "gpt-4.1-mini"
    assert validate_model("claude-sonnet-4:20260101", origin="file")
    with pytest.raises(ApiKeyError):
        validate_model("bad model name", origin="file")


def test_the_key_never_appears_in_repr_str_or_describe(tmp_path):
    path = write(tmp_path, f'api_key: "{GOOD}"\nmodel: m\n')
    config = load_api_config(path, environ={})
    for rendered in (repr(config), str(config), str(config.describe()), str(config.model_dump())):
        assert GOOD not in rendered
    assert "…" in config.masked()


def test_errors_never_contain_the_value():
    bad = "sk-live-with space in it 123456"
    with pytest.raises(ApiKeyError) as exc:
        validate_key(bad, origin="file")
    assert "sk-live-with" not in str(exc.value)


def test_the_header_is_the_only_way_out(tmp_path):
    path = write(tmp_path, f'api_key: "{GOOD}"\nmodel: m\n')
    config = load_api_config(path, environ={})
    assert config.authorization_header() == {"Authorization": f"Bearer {GOOD}"}


def test_no_other_module_reads_the_key():
    """The operator's rule, enforced as a test rather than a convention."""
    root = Path(__file__).resolve().parents[1] / "zer0x"
    offenders = []
    for path in sorted(root.glob("*.py")):
        if path.name == "apikey.py":
            continue
        text = path.read_text(encoding="utf-8")
        if ".api_key" in text or "._key" in text or "ZER0X_API_KEY" in text:
            offenders.append(path.name)
    assert offenders == []


def test_anchor_and_literal_agree_on_a_normal_file(tmp_path):
    path = write(tmp_path, f'api_key: "{GOOD}"\nmodel: m\n')
    assert read_yaml_config(path)["api_key"] == GOOD
