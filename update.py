#!/usr/bin/env python3
"""Standalone updater: python3 update.py [--check|--rollback|--force]

Works even if the zer0x package itself is broken: it loads
zer0x/updater.py by path (stdlib only) without importing the package.
Updates this folder in place from GitHub, preserving config.yaml,
config.json and run folders.  Same as `python3 -m zer0x update`.
"""

from __future__ import annotations

import argparse
import importlib.util
import sys
from pathlib import Path


def _load_updater():
    path = Path(__file__).resolve().parent / "zer0x" / "updater.py"
    spec = importlib.util.spec_from_file_location("zer0x_updater", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="update.py", description="update Zer0xSecHunter in place")
    parser.add_argument("--check", action="store_true",
                        help="only report whether an update is available")
    parser.add_argument("--rollback", action="store_true",
                        help="go back to the commit before the last update")
    parser.add_argument("--force", action="store_true",
                        help="back up local changes under .zer0x/ and proceed")
    parser.add_argument("--self-test", action="store_true",
                        help="run the full self-test after updating")
    args = parser.parse_args(argv)
    updater = _load_updater()
    try:
        return updater.update(
            Path(__file__).resolve().parent,
            check_only=args.check, rollback=args.rollback,
            force=args.force, self_test=args.self_test)
    except updater.UpdateError as exc:
        print(f"zer0x update: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
