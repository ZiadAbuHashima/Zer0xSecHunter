"""zer0x clean: outputs only, config/code always kept."""

from pathlib import Path

from zer0x.cleaner import clean, collect


def _tree(tmp_path: Path) -> Path:
    (tmp_path / "config.yaml").write_text("api_key: secret\n")
    (tmp_path / "config.json").write_text("{}\n")
    (tmp_path / "README.md").write_text("# tool\n")
    pkg = tmp_path / "zer0x"
    pkg.mkdir()
    (pkg / "__main__.py").write_text("# code\n")
    cache = pkg / "__pycache__"
    cache.mkdir()
    (cache / "__main__.cpython.pyc").write_bytes(b"x" * 100)
    run = tmp_path / "zer0x-run"
    run.mkdir()
    (run / "run.db").write_bytes(b"d" * 500)
    (run / "report-run_1.md").write_text("# report\n")
    (run / "report-run_1.json").write_text("{}\n")
    (run / "crawl-urls-example.com.txt").write_text("https://example.com/\n")
    (run / "ai-cache.json").write_text("{}\n")
    (run / "katana.out").write_text("rows\n")
    selftest = tmp_path / "zer0x-selftest"
    selftest.mkdir()
    (selftest / "run.db").write_bytes(b"d" * 10)
    (selftest / "report-run_9.md").write_text("# legacy selftest\n")
    (tmp_path / ".pytest_cache").mkdir()
    (tmp_path / ".pytest_cache" / "x").write_text("x")
    (tmp_path / "notes.txt").write_text("mine, keep\n")
    return tmp_path


def test_clean_removes_outputs_only(tmp_path):
    root = _tree(tmp_path)
    lines: list[str] = []
    assert clean(root, yes=True, out=lines.append) == 0
    # Run outputs go, but the AI cache inside survives by default, so
    # the folder remains holding only ai-cache.json.
    assert (root / "zer0x-run" / "ai-cache.json").exists()
    assert not (root / "zer0x-run" / "run.db").exists()
    assert any("ai-cache.json (AI cache kept" in line for line in lines)
    assert not (root / "zer0x-selftest").exists()
    assert not (root / "zer0x" / "__pycache__").exists()
    assert not (root / ".pytest_cache").exists()
    # Config, code, docs and the operator's own files survive.
    assert (root / "config.yaml").read_text() == "api_key: secret\n"
    assert (root / "config.json").exists()
    assert (root / "README.md").exists()
    assert (root / "zer0x" / "__main__.py").exists()
    assert (root / "notes.txt").exists()
    assert any("freed" in line and "config kept" in line for line in lines)


def test_dry_run_and_declined_delete_nothing(tmp_path):
    root = _tree(tmp_path)
    lines: list[str] = []
    assert clean(root, dry_run=True, out=lines.append) == 0
    assert (root / "zer0x-run" / "run.db").exists()
    assert any("dry run" in line for line in lines)
    assert clean(root, ask=lambda prompt: "n", out=lines.append) == 0
    assert (root / "zer0x-run" / "run.db").exists()
    assert clean(root, ask=lambda prompt: "y", out=lines.append) == 0
    assert not (root / "zer0x-run" / "run.db").exists()
    assert (root / "zer0x-run" / "ai-cache.json").exists()


def test_all_and_named_out_folders(tmp_path):
    root = _tree(tmp_path)
    other = root / "my-scan"
    other.mkdir()
    (other / "run.db").write_bytes(b"d")
    (other / "report-run_2.md").write_text("# r\n")
    # Default clean leaves a non-default run folder alone...
    plan = collect(root)
    assert other not in [t.path for t in plan.targets]
    # ...--all finds it (it holds run.db), --out names it explicitly.
    assert other in [t.path for t in collect(root, all_runs=True).targets]
    assert clean(root, extra_out=["my-scan"], yes=True, out=lambda s: None) == 0
    assert not other.exists()
    assert (root / "config.yaml").exists()


def test_never_deletes_tool_folder_or_config_inside(tmp_path):
    root = _tree(tmp_path)
    # Even explicitly naming the tool folder is refused.
    assert clean(root, extra_out=["."], yes=True, out=lambda s: None) == 0
    assert (root / "config.yaml").exists()
    assert (root / "zer0x" / "__main__.py").exists()
    # A config that somehow sits inside a run folder is preserved.
    (root / "zer0x-run").mkdir(exist_ok=True)
    (root / "zer0x-run" / "run.db").write_bytes(b"d")
    (root / "zer0x-run" / ".zer0x-run.json").write_text(
        '{"tool": "zer0x", "kind": "run"}\n')
    (root / "zer0x-run" / "config.yaml").write_text("api_key: secret\n")
    assert clean(root, yes=True, out=lambda s: None) == 0
    assert (root / "zer0x-run" / "config.yaml").exists()
    assert not (root / "zer0x-run" / "run.db").exists()


def test_ai_cache_kept_by_default_deleted_only_with_flag(tmp_path):
    root = _tree(tmp_path)
    (root / "ai-cache.json").write_text("{\"loose\": true}\n")
    # Default, --all and --out modes all preserve the cache.
    assert clean(root, all_runs=True, yes=True, out=lambda s: None) == 0
    assert (root / "ai-cache.json").exists()
    assert (root / "zer0x-run" / "ai-cache.json").exists()
    # Explicit opt-in deletes loose and in-folder caches.
    assert clean(root, yes=True, include_cache=True,
                 out=lambda s: None) == 0
    assert not (root / "ai-cache.json").exists()
    assert not (root / "zer0x-run").exists()


def test_legacy_evidence_via_ai_cache_still_works(tmp_path):
    # run.db + ai-cache.json (no report) is legacy ownership evidence:
    # the folder's outputs are cleaned, the cache itself is kept.
    run = tmp_path / "zer0x-run"
    run.mkdir()
    (run / "run.db").write_bytes(b"d")
    (run / "ai-cache.json").write_text("{}\n")
    assert clean(tmp_path, yes=True, out=lambda s: None) == 0
    assert not (run / "run.db").exists()
    assert (run / "ai-cache.json").exists()
