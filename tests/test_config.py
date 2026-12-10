import json

import pytest

from zer0x.config import (
    SECLISTS_DEFAULT,
    KiterunnerSettings,
    ToolConfig,
    WordlistMissing,
    Wordlists,
)
from zer0x.interfaces import Budget, BudgetExhausted
from zer0x.state import Budgets
from zer0x.toolargs import kiterunner_args


def fake_seclists(tmp_path):
    root = tmp_path / "seclists"
    for rel in (
        "Discovery/DNS/subdomains-top1million-5000.txt",
        "Discovery/DNS/resolvers.txt",
        "Discovery/Web-Content/raft-medium-directories.txt",
        "Discovery/Web-Content/raft-medium-files.txt",
        "Discovery/Web-Content/api/api-endpoints.txt",
        "Discovery/Web-Content/burp-parameter-names.txt",
    ):
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("a\n", encoding="utf-8")
    return root


def test_default_root_is_the_kali_path_and_no_filename_is_assumed():
    lists = Wordlists()
    assert lists.seclists_root == SECLISTS_DEFAULT
    assert lists.path_for("directories") == ""
    assert lists.suggested("directories").startswith(SECLISTS_DEFAULT + "/")


def test_a_relative_name_resolves_under_the_configured_root(tmp_path):
    root = fake_seclists(tmp_path)
    lists = Wordlists(seclists_root=str(root), directories="Discovery/Web-Content/raft-medium-directories.txt")
    assert lists.resolve("directories", stage="content") == root / "Discovery/Web-Content/raft-medium-directories.txt"
    assert lists.problems() == []


def test_an_unset_list_is_not_an_error_only_a_gap(tmp_path):
    lists = Wordlists(seclists_root=str(fake_seclists(tmp_path)))
    assert lists.problems() == []
    assert "directories" in lists.unset()
    assert lists.configured() == {}


def test_kiterunner_candidates_lists_the_txt_files(tmp_path):
    words = tmp_path / "wordlists"
    words.mkdir()
    (words / "routes.kite").write_text("x", encoding="utf-8")
    (words / "api.txt").write_text("x", encoding="utf-8")
    (words / "notes.md").write_text("x", encoding="utf-8")
    lists = Wordlists(kiterunner_dir=str(words))
    assert [p.name for p in lists.kiterunner_candidates()] == ["api.txt"]
    assert Wordlists(kiterunner_dir=str(tmp_path / "nope")).kiterunner_candidates() == []


def test_a_bare_kiterunner_filename_joins_the_dir(tmp_path):
    words = tmp_path / "wordlists"
    words.mkdir()
    target = words / "routes.txt"
    target.write_text("x", encoding="utf-8")
    lists = Wordlists(kiterunner_dir=str(words), kiterunner="routes.txt")
    assert lists.resolve("kiterunner", stage="api-bruteforce") == target


def test_the_template_loads_back_as_config(tmp_path):
    from zer0x.config import ToolConfig

    path = tmp_path / "config.json"
    path.write_text(json.dumps(ToolConfig().template()), encoding="utf-8")
    config = ToolConfig.load(path)
    assert config.wordlists.seclists_root == SECLISTS_DEFAULT


def test_a_missing_path_names_the_path_and_the_stage(tmp_path):
    lists = Wordlists(seclists_root=str(tmp_path / "nope"))
    with pytest.raises(WordlistMissing) as exc:
        lists.resolve("api_endpoints", stage="api-discovery")
    assert "api-discovery" in str(exc.value)
    assert "api-endpoints.txt" in str(exc.value)


def test_kiterunner_has_no_default_and_says_so():
    with pytest.raises(WordlistMissing) as exc:
        Wordlists().resolve("kiterunner", stage="api-bruteforce")
    assert "kiterunner" in str(exc.value)


def test_an_override_wins_over_the_seclists_layout(tmp_path):
    custom = tmp_path / "mine.txt"
    custom.write_text("x\n", encoding="utf-8")
    lists = Wordlists(directories=str(custom))
    assert lists.resolve("directories") == custom


def test_unknown_wordlist_name_is_a_programming_error():
    with pytest.raises(KeyError):
        Wordlists().path_for("nonsense")


def test_kiterunner_off_by_default():
    assert KiterunnerSettings().enabled is False
    assert KiterunnerSettings().check(Wordlists()) == []


def test_kiterunner_enabled_needs_a_cap_and_a_wordlist(tmp_path):
    with pytest.raises(ValueError):
        KiterunnerSettings(enabled=True, max_requests=0)
    settings = KiterunnerSettings(enabled=True, max_requests=100)
    problems = settings.check(Wordlists())
    assert any("wordlist" in p for p in problems)


def test_kiterunner_with_a_real_wordlist_passes(tmp_path):
    wordlist = tmp_path / "routes.kite"
    wordlist.write_text("{}", encoding="utf-8")
    config = ToolConfig(
        wordlists=Wordlists(seclists_root=str(fake_seclists(tmp_path)), kiterunner=str(wordlist)),
        kiterunner=KiterunnerSettings(enabled=True, max_requests=500),
    )
    assert config.check() == []


def test_config_round_trips_through_a_file(tmp_path):
    root = fake_seclists(tmp_path)
    wordlist = tmp_path / "routes.kite"
    wordlist.write_text("{}", encoding="utf-8")
    payload = {
        "wordlists": {"seclists_root": str(root), "kiterunner": str(wordlist)},
        "kiterunner": {"enabled": True, "max_requests": 100},
    }
    path = tmp_path / "config.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    config = ToolConfig.load(path)
    assert config.kiterunner.max_requests == 100
    assert config.check() == []


def test_unknown_config_keys_are_rejected(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"wordlists": {"seclists_rooot": "/x"}}), encoding="utf-8")
    with pytest.raises(Exception):
        ToolConfig.load(path)


def test_the_template_is_valid_and_empty_where_it_should_be():
    template = ToolConfig().template()
    assert template["wordlists"]["seclists_root"] == SECLISTS_DEFAULT
    assert template["wordlists"]["kiterunner"] == ""
    assert template["kiterunner"]["enabled"] is False


def test_kiterunner_budget_is_zero_until_the_stage_is_asked_for():
    budget = Budget(Budgets())
    with pytest.raises(BudgetExhausted):
        budget.take_kiterunner()
    allowed = Budget(Budgets(max_kiterunner_requests=2))
    allowed.take_kiterunner()
    allowed.take_kiterunner()
    with pytest.raises(BudgetExhausted):
        allowed.take_kiterunner()


def test_kiterunner_args_carry_the_wordlist_and_json_output():
    args = kiterunner_args("https://api.example.com", "/w/routes.kite", rate=20)
    assert args[:3] == ["kr", "scan", "https://api.example.com"]
    assert "-w" in args and "/w/routes.kite" in args
    assert "-o" in args and "json" in args
    assert "--delay" in args


def test_kiterunner_args_refuse_an_empty_wordlist():
    with pytest.raises(ValueError):
        kiterunner_args("https://a.example.com", "")
