"""`zer0x clean` — delete generated outputs, nothing else.

The tool leaves a lot behind: run folders with katana output and URL
lists, reports, run.db, __pycache__.  When the operator is done with
them, one command removes them all.  The AI cache (`ai-cache.json`)
is *kept* by default - it holds already-answered model decisions, so
deleting it would make the next run pay for the same questions again;
only the explicit `--cache` flag deletes it.  It never touches
config.yaml/config.json (the key and auth),
the tool code, README, .git, .zer0x (updater state/backups) or .venv.
When in doubt a path is kept and listed as kept.

Ownership (phase-1 audit, point 10): a folder is only deleted when the
tool can prove it created it - a valid `.zer0x-run.json` marker written
when the run folder was created, or, for folders from before the marker
existed, legacy evidence (run.db together with a report / ai-cache /
crawl-urls file, at the top level or in the self-test `run/` subfolder).
A folder merely *named* like a run folder, or named by `--out`, is not
proof: an arbitrary `--out` folder is refused and listed as kept.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

#: Files that must survive every clean, wherever they are found.
PROTECTED_NAMES = {"config.yaml", "config.json"}

#: The AI decision cache: preserved by default (it saves model calls on
#: the next run), deleted only with the explicit `--cache` opt-in.
AI_CACHE_NAME = "ai-cache.json"

#: Directories that are never outputs.
PROTECTED_DIRS = {".git", ".zer0x", ".venv"}

#: Default run folders (run --out / self-test --out defaults).
DEFAULT_RUN_DIRS = ("zer0x-run", "zer0x-selftest")

#: Ownership marker written into every run folder the tool creates.
MARKER_NAME = ".zer0x-run.json"

#: Loose generated files in the tool folder itself.
LOOSE_PATTERNS = (
    "report-*.md", "report-*.json", "run-*.json",
    "run.db", "run.db-wal", "run.db-shm",
    "crawl-urls-*.txt", "*.out",
    "dnsx-targets.txt", "httpx-targets.txt",
)


@dataclass
class CleanTarget:
    path: Path
    files: int = 0
    size: int = 0


@dataclass
class CleanPlan:
    targets: list[CleanTarget] = field(default_factory=list)
    kept: list[str] = field(default_factory=list)

    @property
    def total_files(self) -> int:
        return sum(t.files for t in self.targets)

    @property
    def total_size(self) -> int:
        return sum(t.size for t in self.targets)


def write_run_marker(directory: Path, *, kind: str = "run", run_id: str = "") -> Path:
    """Stamp a folder the tool just created as tool-owned (for `clean`).

    The folder is made private (0700) at the same time: it will hold
    run.db and reports with full secret values.  An existing valid
    marker is kept as-is (resume into the same folder)."""
    from .perms import secure_dir, secure_file

    directory = secure_dir(directory)
    marker = directory / MARKER_NAME
    if not _valid_marker(marker):
        marker.write_text(json.dumps(
            {"tool": "zer0x", "kind": kind, "run_id": run_id}, indent=1) + "\n",
            encoding="utf-8")
        secure_file(marker)
    return marker


def _valid_marker(marker: Path) -> bool:
    try:
        payload = json.loads(marker.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return (isinstance(payload, dict) and payload.get("tool") == "zer0x"
            and payload.get("kind") in ("run", "selftest"))


def _legacy_evidence(path: Path) -> bool:
    """Pre-marker run folder: run.db *and* another generated artefact.

    run.db alone is not enough (anyone can have a file by that name);
    run.db next to a report/ai-cache/crawl-urls file is the shape only
    this tool leaves.  The self-test layout (`run/run.db` + report) is
    recognised one level down."""
    for base in (path, path / "run"):
        if not (base / "run.db").is_file():
            continue
        if (base / "ai-cache.json").is_file():
            return True
        if any(base.glob("report-*.md")) or any(base.glob("report-*.json")):
            return True
        if any(base.glob("crawl-urls-*.txt")):
            return True
    return False


def is_owned_run_folder(path: Path) -> bool:
    """True only when the tool can prove it created this folder."""
    if not path.is_dir() or path.is_symlink() or path.name in PROTECTED_DIRS:
        return False
    return _valid_marker(path / MARKER_NAME) or _legacy_evidence(path)



def _protected(include_cache: bool) -> set[str]:
    return set(PROTECTED_NAMES) if include_cache else PROTECTED_NAMES | {AI_CACHE_NAME}


def _measure(path: Path, include_cache: bool = False) -> CleanTarget:
    if path.is_file() or path.is_symlink():
        try:
            return CleanTarget(path, 1, path.lstat().st_size)
        except OSError:
            return CleanTarget(path, 1, 0)
    files = size = 0
    for child in path.rglob("*"):
        if child.is_file() and child.name not in _protected(include_cache):
            files += 1
            try:
                size += child.lstat().st_size
            except OSError:
                pass
    return CleanTarget(path, files, size)


def _is_run_folder(path: Path) -> bool:
    """A folder the tool generated - proven by marker/legacy evidence,
    never by name alone."""
    return is_owned_run_folder(path)


def collect(root: Path, extra_out: list[str] | None = None,
            all_runs: bool = False, include_cache: bool = False) -> CleanPlan:
    root = root.resolve()
    plan = CleanPlan()
    seen: set[Path] = set()

    def add(path: Path, *, require_owned: bool = False) -> None:
        path = path if path.is_absolute() else root / path
        if not path.exists() and not path.is_symlink():
            return
        resolved = path.resolve() if not path.is_symlink() else path.absolute()
        if resolved in seen:
            return
        # Never the tool folder itself, never a protected name/dir.
        if resolved == root or path.name in _protected(include_cache) | PROTECTED_DIRS:
            plan.kept.append(str(path))
            return
        # A folder holding the code or the key is not an output folder.
        if path.is_dir() and ((path / "zer0x").is_dir() or (path / ".git").exists()):
            plan.kept.append(f"{path} (holds tool code / .git)")
            return
        # Ownership: run folders (defaults, --all finds, --out names) are
        # deleted only with a valid marker or legacy evidence.  An
        # arbitrary folder the operator points --out at is kept, loudly.
        if require_owned and path.is_dir() and not is_owned_run_folder(path):
            plan.kept.append(
                f"{path} (no {MARKER_NAME} marker or legacy run evidence - "
                "not proven tool-owned, kept)")
            return
        seen.add(resolved)
        plan.targets.append(_measure(path, include_cache))

    # Run folders: defaults, plus every run folder found with --all,
    # plus any --out folder the operator names explicitly.
    for name in DEFAULT_RUN_DIRS:
        add(root / name, require_owned=True)
    if all_runs:
        for child in sorted(root.iterdir()):
            if _is_run_folder(child):
                add(child, require_owned=True)
    for out in extra_out or []:
        add(Path(out), require_owned=True)

    if include_cache:
        # A previous default clean may have left a run folder holding
        # only ai-cache.json (no marker/run.db, so no longer provably
        # owned as a folder); the explicit --cache opt-in still reaches
        # the cache file itself in the usual run-folder locations.
        bases = [root / name for name in DEFAULT_RUN_DIRS]
        bases += [Path(out) if Path(out).is_absolute() else root / out
                  for out in extra_out or []]
        if all_runs:
            bases += [c for c in sorted(root.iterdir()) if c.is_dir()]
        for base in bases:
            for cache in (base / AI_CACHE_NAME, base / "run" / AI_CACHE_NAME):
                if cache.is_file() and not any(
                        str(cache).startswith(str(t.path) + "/")
                        for t in plan.targets if t.path.is_dir()):
                    add(cache)

    # Loose generated files in the tool folder.  The AI cache joins
    # them only on the explicit --cache opt-in.
    patterns = LOOSE_PATTERNS + ((AI_CACHE_NAME,) if include_cache else ())
    for pattern in patterns:
        for path in sorted(root.glob(pattern)):
            if path.is_file():
                add(path)

    # Python caches anywhere under the tool folder (not .venv/.git,
    # not inside a run folder already slated for deletion).
    for cache in sorted(root.rglob("__pycache__")) + [root / ".pytest_cache"]:
        if not cache.is_dir():
            continue
        if any(part in PROTECTED_DIRS for part in cache.relative_to(root).parts):
            continue
        if any(str(cache).startswith(str(t.path) + "/") for t in plan.targets):
            continue
        add(cache)

    for name in sorted(PROTECTED_NAMES):
        if (root / name).exists():
            plan.kept.append(name)
    if not include_cache and (
            (root / AI_CACHE_NAME).exists()
            or any(any(t.path.rglob(AI_CACHE_NAME))
                   for t in plan.targets if t.path.is_dir())):
        plan.kept.append(f"{AI_CACHE_NAME} (AI cache kept; --cache to delete)")
    plan.targets.sort(key=lambda t: str(t.path))
    return plan


def _delete(path: Path, include_cache: bool = False) -> None:
    if path.is_symlink() or path.is_file():
        if path.name not in _protected(include_cache):
            path.unlink(missing_ok=True)
            if path.name == AI_CACHE_NAME:
                # Remove a run folder left empty by deleting its cache.
                parent = path.parent
                while parent.name in DEFAULT_RUN_DIRS + ("run",):
                    try:
                        parent.rmdir()
                    except OSError:
                        break
                    parent = parent.parent
        return
    # Delete contents, preserving any protected file inside, then
    # remove directories that became empty.
    for child in sorted(path.rglob("*"), reverse=True):
        if child.is_symlink() or child.is_file():
            if child.name not in _protected(include_cache):
                child.unlink()
        elif child.is_dir():
            try:
                child.rmdir()
            except OSError:
                pass  # still holds a protected file: keep it
    try:
        path.rmdir()
    except OSError:
        pass


def _fmt(size: int) -> str:
    if size >= 1024 * 1024:
        return f"{size / (1024 * 1024):.1f} MB"
    if size >= 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size} B"


def clean(root: Path | None = None, extra_out: list[str] | None = None,
          all_runs: bool = False, yes: bool = False, dry_run: bool = False,
          include_cache: bool = False, ask=input, out=print) -> int:
    root = (root or Path.cwd()).resolve()
    plan = collect(root, extra_out=extra_out, all_runs=all_runs,
                   include_cache=include_cache)
    if not plan.targets:
        out("clean: nothing to delete (no run outputs or caches found); "
            "config kept")
        for kept in plan.kept:
            if "not proven" in kept or "holds tool" in kept:
                out(f"clean: kept {kept}")
        return 0
    out("clean: will delete:")
    for target in plan.targets:
        try:
            shown = target.path.relative_to(root)
        except ValueError:
            shown = target.path
        out(f"  {shown}  ({target.files} file(s), {_fmt(target.size)})")
    out(f"clean: {plan.total_files} file(s), {_fmt(plan.total_size)} total; "
        f"kept: {', '.join(plan.kept) if plan.kept else 'config/code'}")
    if dry_run:
        out("clean: dry run - nothing deleted")
        return 0
    if not yes:
        try:
            answer = ask("delete these outputs? [y/N] ")
        except EOFError:
            answer = ""
        if answer.strip().lower() not in ("y", "yes"):
            out("clean: cancelled - nothing deleted")
            return 0
    for target in plan.targets:
        _delete(target.path, include_cache)
    out(f"clean: freed {_fmt(plan.total_size)}, deleted "
        f"{len(plan.targets)} item(s) / {plan.total_files} file(s); config kept")
    return 0
