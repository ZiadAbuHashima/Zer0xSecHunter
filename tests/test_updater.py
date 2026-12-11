"""Self-update: ZIP conversion, preservation, modified detection, rollback.

All against a local git fixture remote - no network.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from zer0x import updater


def _git(cwd: Path, *args: str) -> str:
    result = subprocess.run(["git", "-C", str(cwd), *args],
                            capture_output=True, text=True, check=True)
    return result.stdout.strip()


@pytest.fixture()
def remote(tmp_path: Path) -> Path:
    """Bare remote with two commits: v1.0.0 then v2.0.0."""
    seed = tmp_path / "seed"
    (seed / "zer0x").mkdir(parents=True)
    _git(seed, "init", "-q", "-b", "main")
    _git(seed, "config", "user.email", "t@t")
    _git(seed, "config", "user.name", "t")
    (seed / "zer0x" / "__init__.py").write_text('__version__ = "1.0.0"\n')
    (seed / "README.md").write_text("one\n")
    (seed / ".gitignore").write_text(
        "config.yaml\nconfig.json\n*.db\nai-cache.json\nzer0x-run/\n.zer0x/\n")
    _git(seed, "add", "-A")
    _git(seed, "commit", "-qm", "v1")
    (seed / "zer0x" / "__init__.py").write_text('__version__ = "2.0.0"\n')
    (seed / "newfile.py").write_text("# new\n")
    _git(seed, "add", "-A")
    _git(seed, "commit", "-qm", "v2 feature")
    bare = tmp_path / "remote.git"
    subprocess.run(["git", "clone", "-q", "--bare", str(seed), str(bare)],
                   check=True)
    return bare


def _zip_copy(tmp_path: Path) -> Path:
    """His actual setup: downloaded ZIP folder, no .git, with config."""
    root = tmp_path / "Zer0xSecHunter-main"
    (root / "zer0x").mkdir(parents=True)
    (root / "zer0x" / "__init__.py").write_text('__version__ = "1.0.0"\n')
    (root / "README.md").write_text("one\n")
    (root / "config.yaml").write_text("api_key: SECRET-KEEP-ME\n")
    (root / "config.json").write_text('{"mine": true}\n')
    (root / "ai-cache.json").write_text("{}\n")
    run = root / "zer0x-run"
    run.mkdir()
    (run / "run.db").write_bytes(b"sqlite-bytes")
    (root / "my-notes.txt").write_text("local only\n")
    return root


def test_zip_conversion_preserves_config_and_runs(tmp_path, remote):
    root = _zip_copy(tmp_path)
    lines: list[str] = []
    assert updater.update(root, remote=str(remote), out=lines.append) == 0
    assert updater.read_version(root) == "2.0.0"
    assert (root / "newfile.py").is_file()
    assert (root / "config.yaml").read_text() == "api_key: SECRET-KEEP-ME\n"
    assert (root / "config.json").read_text() == '{"mine": true}\n'
    assert (root / "ai-cache.json").is_file()
    assert (root / "zer0x-run" / "run.db").read_bytes() == b"sqlite-bytes"
    assert (root / "my-notes.txt").read_text() == "local only\n"
    assert any("v1.0.0 -> v2.0.0" in line for line in lines)
    # Second update: already current, still preserved.
    lines.clear()
    assert updater.update(root, remote=str(remote), out=lines.append) == 0
    assert any("already up to date" in line for line in lines)
    assert (root / "config.yaml").read_text() == "api_key: SECRET-KEEP-ME\n"


def test_check_reports_behind_without_touching(tmp_path, remote):
    root = tmp_path / "clone"
    subprocess.run(["git", "clone", "-q", str(remote), str(root)], check=True)
    _git(root, "reset", "-q", "--hard", "HEAD~1")
    lines: list[str] = []
    assert updater.update(root, remote=str(remote), check_only=True,
                          out=lines.append) == 0
    assert updater.read_version(root) == "1.0.0"  # not updated
    assert any("1 commit(s) behind" in line for line in lines)
    assert any("v2 feature" in line for line in lines)


def test_modified_tracked_stops_update_then_force_backs_up(tmp_path, remote):
    root = tmp_path / "clone"
    subprocess.run(["git", "clone", "-q", str(remote), str(root)], check=True)
    _git(root, "reset", "-q", "--hard", "HEAD~1")
    (root / "README.md").write_text("my local edit\n")
    assert updater.modified_tracked(root) == ["README.md"]
    lines: list[str] = []
    assert updater.update(root, remote=str(remote), out=lines.append) == 1
    assert updater.read_version(root) == "1.0.0"  # stopped, untouched
    assert (root / "README.md").read_text() == "my local edit\n"
    assert updater.update(root, remote=str(remote), force=True,
                          out=lines.append) == 0
    assert updater.read_version(root) == "2.0.0"
    backups = list((root / ".zer0x").glob("backup-*/README.md"))
    assert backups and backups[0].read_text() == "my local edit\n"


def test_rollback_returns_to_previous_commit(tmp_path, remote):
    root = tmp_path / "clone"
    subprocess.run(["git", "clone", "-q", str(remote), str(root)], check=True)
    _git(root, "reset", "-q", "--hard", "HEAD~1")
    (root / "config.yaml").write_text("api_key: KEEP\n")
    assert updater.update(root, remote=str(remote), out=lambda *_: None) == 0
    assert updater.read_version(root) == "2.0.0"
    assert updater.update(root, remote=str(remote), rollback=True,
                          out=lambda *_: None) == 0
    assert updater.read_version(root) == "1.0.0"
    assert (root / "config.yaml").read_text() == "api_key: KEEP\n"


def test_version_reporting(tmp_path):
    root = _zip_copy(tmp_path)
    assert updater.read_version(root) == "1.0.0"
    assert updater.read_version(tmp_path / "missing") == "unknown"
