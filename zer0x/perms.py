"""Private permissions for run outputs (phase-1 audit, point 11).

A run folder holds run.db (full secret values), reports/exports with secrets
shown in full at the operator's explicit request, and the AI cache.  The
values stay visible *in* the files; the files themselves are private:
run directory 0700, sensitive files 0600, wherever this tool creates them.
Best-effort on platforms without POSIX modes (chmod is a no-op or raises,
both swallowed) - never a reason to fail a run.
"""

from __future__ import annotations

import os
from pathlib import Path


def secure_dir(path: str | Path) -> Path:
    """Create `path` (and parents) and make the leaf directory 0700.

    Only the leaf is chmodded: parents may be the operator's home or a
    shared folder and are not ours to tighten.
    """
    directory = Path(path)
    directory.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    return directory


def secure_file(path: str | Path) -> None:
    """Make one sensitive file 0600 if it exists.  Never raises."""
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def secure_db_files(db_path: str | Path) -> None:
    """run.db plus its WAL/SHM sidecars, whichever currently exist."""
    base = Path(db_path)
    secure_file(base)
    secure_file(Path(str(base) + "-wal"))
    secure_file(Path(str(base) + "-shm"))
