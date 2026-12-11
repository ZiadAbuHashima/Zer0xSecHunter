"""Self-update for Zer0xSecHunter — stdlib only, no token handling.

The tool is distributed from a private GitHub repo.  Downloading a ZIP
for every fix (download / delete / re-download) is replaced by git:

* First run in a ZIP folder (no ``.git``): initialise git in place,
  add the repo as ``origin``, fetch, and reset to ``origin/main``.
  Files git does not track — ``config.yaml``, ``config.json``,
  ``zer0x-run/``, ``run.db``, ``ai-cache.json`` and anything else local
  — are never touched by ``git reset --hard``.  Local files that
  collide with a repo file and differ are copied to
  ``.zer0x/backup-<timestamp>/`` first, so nothing is lost silently.
* Later runs: fetch, show the commits since the current HEAD, and
  fast-forward.  Modified tracked files stop the update (listed);
  ``--force`` backs them up under ``.zer0x/`` and proceeds.
* ``--rollback`` resets to the commit recorded before the last update.
* ``--check`` only fetches and reports how far behind HEAD is.

Authentication is git's job (credential helper / SSH key / ``gh auth
login``).  This module never asks for, reads, or stores a token.
There is deliberately NO update check on normal runs: no phoning
home, no network delay — checking is explicit (``zer0x update``).
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_REMOTE = "https://github.com/ZiadAbuHashima/Zer0xSecHunter.git"
DEFAULT_BRANCH = "main"
# Local files that must survive every update.  Git already preserves
# untracked/ignored files; this list is asserted in tests and used to
# warn if a repo file would ever collide with one of them.
PRESERVED = ("config.yaml", "config.json", "ai-cache.json", "run.db")


class UpdateError(RuntimeError):
    """One-line, user-facing update failure."""


def tool_root() -> Path:
    """Repository root = parent of the zer0x package directory."""
    return Path(__file__).resolve().parent.parent


def read_version(root: Path) -> str:
    init = root / "zer0x" / "__init__.py"
    try:
        match = re.search(r'__version__\s*=\s*"([^"]+)"',
                          init.read_text(encoding="utf-8"))
    except OSError:
        return "unknown"
    return match.group(1) if match else "unknown"


def _git(root: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    if shutil.which("git") is None:
        raise UpdateError(
            "git is not installed - install it (sudo apt install git), "
            "then run: python3 -m zer0x update")
    result = subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True, text=True)
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout).strip().splitlines()
        raise UpdateError(
            f"git {' '.join(args[:2])} failed: "
            + (detail[-1] if detail else f"exit {result.returncode}"))
    return result


def _head(root: Path) -> str:
    result = _git(root, "rev-parse", "HEAD", check=False)
    return result.stdout.strip() if result.returncode == 0 else ""


def modified_tracked(root: Path) -> list[str]:
    """Tracked files with local modifications (untracked are preserved)."""
    if not (root / ".git").exists():
        return []
    out = _git(root, "status", "--porcelain", "--untracked-files=no").stdout
    return [line[3:] for line in out.splitlines() if line.strip()]


def _backup_files(root: Path, rel_paths: list[str]) -> Path | None:
    existing = [p for p in rel_paths if (root / p).is_file()]
    if not existing:
        return None
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    dest = root / ".zer0x" / f"backup-{stamp}"
    for rel in existing:
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(root / rel, target)
    return dest


def _record_state(root: Path, previous_head: str) -> None:
    state_dir = root / ".zer0x"
    state_dir.mkdir(exist_ok=True)
    (state_dir / "last-update.json").write_text(json.dumps({
        "previous_head": previous_head,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }, indent=2) + "\n", encoding="utf-8")


def _fetch(root: Path, remote: str, branch: str) -> None:
    remotes = _git(root, "remote").stdout.split()
    if "origin" not in remotes:
        _git(root, "remote", "add", "origin", remote)
    result = _git(root, "fetch", "origin", branch, check=False)
    if result.returncode != 0:
        raise UpdateError(
            "could not fetch from GitHub (private repo): log in once with "
            "`gh auth login` or set up an SSH key / git credential helper, "
            "then run: python3 -m zer0x update")


def _remote_head(root: Path, branch: str) -> str:
    return _git(root, "rev-parse", f"origin/{branch}").stdout.strip()


def _incoming_commits(root: Path, branch: str) -> list[str]:
    head = _head(root)
    if not head:
        return []
    out = _git(root, "log", "--oneline", f"HEAD..origin/{branch}").stdout
    return [line for line in out.splitlines() if line.strip()]


def _verify(root: Path, self_test: bool) -> str:
    """Import check in a fresh interpreter; optional full self-test."""
    result = subprocess.run(
        [sys.executable, "-c",
         "import zer0x; print(zer0x.__version__)"],
        cwd=root, capture_output=True, text=True)
    if result.returncode != 0:
        raise UpdateError(
            "updated code does not import - roll back with: "
            "python3 -m zer0x update --rollback")
    version = result.stdout.strip()
    if self_test:
        result = subprocess.run(
            [sys.executable, "-m", "zer0x", "self-test",
             "--out", str(root / ".zer0x" / "update-selftest"), "--quiet"],
            cwd=root, capture_output=True, text=True)
        if result.returncode != 0:
            raise UpdateError(
                "self-test failed after update - roll back with: "
                "python3 -m zer0x update --rollback")
    return version


def update(root: Path | None = None, *, remote: str = DEFAULT_REMOTE,
           branch: str = DEFAULT_BRANCH, check_only: bool = False,
           force: bool = False, rollback: bool = False,
           self_test: bool = False, out=print) -> int:
    root = Path(root) if root else tool_root()
    version_before = read_version(root)

    if rollback:
        state_file = root / ".zer0x" / "last-update.json"
        if not (root / ".git").exists() or not state_file.is_file():
            raise UpdateError("no previous update recorded - nothing to roll back to")
        previous = json.loads(state_file.read_text(encoding="utf-8"))["previous_head"]
        if not previous:
            raise UpdateError("the last update was the first conversion - "
                              "no earlier commit to roll back to")
        modified = modified_tracked(root)
        if modified and not force:
            raise UpdateError("local changes would be lost: "
                              + ", ".join(modified)
                              + " (re-run with --force to back them up first)")
        if modified:
            _backup_files(root, modified)
        _git(root, "reset", "--hard", previous)
        out(f"rolled back: v{version_before} -> v{read_version(root)} "
            f"({previous[:8]})")
        _verify(root, self_test)
        return 0

    converting = not (root / ".git").exists()
    if converting:
        out("no .git here (ZIP copy) - converting this folder to an "
            "updatable clone in place; config and run files are kept")
        _git(root, "init", "-q", "-b", branch)
    _fetch(root, remote, branch)
    target = _remote_head(root, branch)
    head = _head(root)

    if check_only:
        incoming = _incoming_commits(root, branch) if head else []
        if converting or not head:
            out(f"v{version_before} (not a clone yet) - "
                f"run: python3 -m zer0x update")
        elif head == target:
            out(f"up to date: v{version_before} ({head[:8]})")
        else:
            out(f"update available: v{version_before} ({head[:8]}) -> "
                f"{target[:8]}, {len(incoming)} commit(s) behind")
            for line in incoming:
                out(f"  {line}")
        if converting:
            # --check must not leave a half-converted folder behind.
            shutil.rmtree(root / ".git", ignore_errors=True)
        return 0

    if head == target and not converting:
        out(f"already up to date: v{version_before} ({head[:8]})")
        return 0

    modified = modified_tracked(root)
    if modified and not force and not converting:
        out("local changes in tracked files - update stopped, nothing touched:")
        for path in modified:
            out(f"  {path}")
        out("commit/stash them, or re-run with --force "
            "(they are backed up under .zer0x/ first)")
        return 1

    incoming = _incoming_commits(root, branch)
    if converting:
        # No baseline to diff against: back up every local file that a
        # repo file will replace with different content.  Preserved
        # local files are not in the repo, so they are never replaced.
        repo_files = _git(root, "ls-tree", "-r", "--name-only",
                          f"origin/{branch}").stdout.splitlines()
        colliding = []
        for rel in repo_files:
            local = root / rel
            if rel in PRESERVED:
                continue
            if local.is_file():
                remote_blob = _git(root, "show", f"origin/{branch}:{rel}",
                                   check=False)
                if remote_blob.returncode == 0 and \
                        remote_blob.stdout.encode() != local.read_bytes():
                    colliding.append(rel)
        backup = _backup_files(root, colliding)
        if backup:
            out(f"backed up {len(colliding)} replaced file(s) to {backup}")
    elif modified and force:
        backup = _backup_files(root, modified)
        if backup:
            out(f"backed up local changes to {backup}")

    _record_state(root, head)
    if converting or not head:
        _git(root, "reset", "--hard", f"origin/{branch}")
        _git(root, "branch", "--set-upstream-to", f"origin/{branch}", branch,
             check=False)
    else:
        result = _git(root, "merge", "--ff-only", f"origin/{branch}",
                      check=False)
        if result.returncode != 0:
            raise UpdateError(
                "local history diverged from GitHub - update stopped, "
                "nothing touched; inspect with `git log --oneline -5`")
    version_after = _verify(root, self_test)
    out(f"updated: v{version_before} -> v{version_after} ({target[:8]})")
    for line in incoming:
        out(f"  {line}")
    out("config.yaml/config.json and run folders were not touched")
    return 0
