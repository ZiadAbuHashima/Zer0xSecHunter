"""Terminal output: banner, colours, live stage progress. Nothing else prints.

The operator's complaint was simple: a wall of text, no colours, and no way
to tell whether the tool was working or which stage it was on. So every
human-facing line of a run goes through one `Console`:

  * a short SQLMap-style banner once at run start (tool, version, target,
    mode, the one authorised-targets line);
  * a stage header before each stage and a one-line result after it
    (``[liveness] done: 9 items in 4.2s``), so the current stage is always
    on screen;
  * live progress inside a stage (``[liveness] 4/9 hosts checked``),
    rewritten in place on a TTY, short lines otherwise;
  * a heartbeat on a TTY while a long external tool runs, so a silent
    katana still proves the tool is alive;
  * ANSI colours, auto-disabled when stdout is not a TTY, when `NO_COLOR`
    is set, or when `TERM=dumb` — reports, logs and tests stay clean.

No dependency: ANSI codes directly, standard library only.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from contextlib import contextmanager

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
CYAN = "\033[36m"

_ART = (
    r" ______            ___      ",
    r"|__  /___ _ __ / _ \__  __ ",
    r"  / // _ \ '__| | | \ \/ / ",
    r" / /|  __/ |  | |_| |>  <  ",
    r"/____\___|_|   \___//_/\_\ ",
)


def _is_tty(stream) -> bool:
    try:
        return bool(stream.isatty())
    except Exception:
        return False


class Console:
    """One writer for everything the operator sees during a run."""

    def __init__(self, stream=None, *, color: bool | None = None,
                 verbose: bool = False, heartbeat_s: float = 5.0) -> None:
        self.stream = stream if stream is not None else sys.stdout
        if color is None:
            color = (
                _is_tty(self.stream)
                and "NO_COLOR" not in os.environ
                and os.environ.get("TERM", "") != "dumb"
            )
        self.color = bool(color)
        self.verbose = verbose
        self.heartbeat_s = heartbeat_s
        self._lock = threading.Lock()
        self._last_write = time.monotonic()
        self._progress_open = False  # an in-place \r line is on screen
        self._heartbeat_detail = ""

    # -- primitives ------------------------------------------------------ #

    def paint(self, text: str, *codes: str) -> str:
        if not self.color or not codes:
            return text
        return "".join(codes) + text + RESET

    def _write(self, text: str, *, newline: bool = True) -> None:
        with self._lock:
            if self._progress_open and newline:
                # Finish the in-place progress line before printing over it.
                self.stream.write("\r\033[K")
                self._progress_open = False
            self.stream.write(text + ("\n" if newline else ""))
            self.stream.flush()
            self._last_write = time.monotonic()

    def line(self, text: str = "") -> None:
        self._write(text)

    def info(self, text: str) -> None:
        self._write(f"{self.paint('[*]', CYAN)} {text}")

    def ok(self, text: str) -> None:
        self._write(f"{self.paint('[+]', GREEN, BOLD)} {text}")

    def warn(self, text: str) -> None:
        """One simple line. Warnings are not paragraphs."""
        self._write(f"{self.paint('[!]', YELLOW, BOLD)} {text}")

    def error(self, text: str) -> None:
        self._write(f"{self.paint('[-]', RED, BOLD)} {text}")

    # -- banner ---------------------------------------------------------- #

    def banner(self, *, target: str, mode: str, version: str = "") -> None:
        """Printed once at run start. Compact: art, target, one warning."""
        if not version:
            from . import __version__

            version = __version__
        for row in _ART:
            self._write(self.paint(row, CYAN, BOLD))
        self._write(
            f"  {self.paint('Zer0xSecHunter', BOLD)} v{version}"
            " — authorised recon, AI-assisted"
        )
        self._write(f"  target : {self.paint(target, BOLD)}")
        self._write(f"  mode   : {mode}")
        self.warn("Scan only targets you are authorised to test.")
        self._write("")

    # -- stages ---------------------------------------------------------- #

    def stage_start(self, stage: str, *, index: int = 0, total: int = 0,
                    detail: str = "") -> None:
        where = f" {index}/{total}" if total else ""
        suffix = f" — {detail}" if detail else ""
        self._write(f"{self.paint(f'[{stage}]', CYAN, BOLD)}{where} running{suffix} ...")

    def progress(self, stage: str, done: int, total: int, label: str = "") -> None:
        """`[liveness] 4/9 hosts checked`, live.

        On a TTY the line is rewritten in place. Off a TTY it is a short
        line, throttled for large totals so a log file is not flooded:
        every update up to 20 items, then every tenth and the last one.
        """
        if total <= 0:
            return
        text = f"[{stage}] {done}/{total}" + (f" {label}" if label else "")
        if _is_tty(self.stream):
            with self._lock:
                self.stream.write("\r\033[K" + self.paint(text, DIM))
                self.stream.flush()
                self._progress_open = True
                self._last_write = time.monotonic()
            return
        if total <= 20 or done == total or done % 10 == 0:
            self._write(self.paint(text, DIM))

    def stage_done(self, stage: str, *, count: int, seconds: float,
                   note: str = "") -> None:
        suffix = f" — {note}" if note else ""
        self._write(
            f"{self.paint(f'[{stage}]', GREEN, BOLD)} done: "
            f"{count} item{'s' if count != 1 else ''} in {seconds:.1f}s{suffix}"
        )

    def stage_failed(self, stage: str, *, seconds: float, error: str = "") -> None:
        suffix = f" — {error}" if error else ""
        self._write(
            f"{self.paint(f'[{stage}]', RED, BOLD)} failed after {seconds:.1f}s{suffix}"
        )

    def set_heartbeat_detail(self, detail: str) -> None:
        """What the heartbeat shows next to elapsed time (host, rate)."""
        self._heartbeat_detail = detail

    @contextmanager
    def heartbeat(self, stage: str):
        """Prove the tool is alive while a stage runs silently (katana...).

        TTY only, and only when nothing else has been written for a while:
        progress lines already prove life, so the heartbeat stays quiet
        while they are flowing.
        """
        if not _is_tty(self.stream) or self.heartbeat_s <= 0:
            yield
            return
        stop = threading.Event()
        started = time.monotonic()

        def beat() -> None:
            while not stop.wait(self.heartbeat_s):
                if time.monotonic() - self._last_write < self.heartbeat_s:
                    continue
                elapsed = time.monotonic() - started
                with self._lock:
                    self.stream.write(
                        "\r\033[K"
                        + self.paint(
                            f"[{stage}] working ... {elapsed:.0f}s"
                            + (f" - {self._heartbeat_detail}"
                               if self._heartbeat_detail else ""), DIM)
                    )
                    self.stream.flush()
                    self._progress_open = True
                    self._last_write = time.monotonic()

        thread = threading.Thread(target=beat, daemon=True, name="zer0x-heartbeat")
        thread.start()
        try:
            yield
        finally:
            stop.set()
            thread.join(timeout=1.0)


def console_of(ctx) -> Console | None:
    """The run's console, or None in unit tests that build a context by hand."""
    return getattr(ctx, "console", None)
