# SPDX-License-Identifier: LGPL-2.1-or-later

import contextlib
import contextvars
import logging
import os
import re
import sys
import threading
import time
from collections.abc import Generator
from pathlib import Path
from typing import Any, NoReturn, Optional

from mkosi.sandbox import (
    ANSI_BLUE,
    ANSI_BOLD,
    ANSI_GRAY,
    ANSI_RED,
    ANSI_RESET,
    ANSI_YELLOW,
    terminal_is_dumb,
)

# This global should be initialized after parsing arguments
ARG_DEBUG = contextvars.ContextVar("debug", default=False)
ARG_DEBUG_SHELL = contextvars.ContextVar("debug-shell", default=False)
ARG_DEBUG_SANDBOX = contextvars.ContextVar("debug-sandbox", default=False)
ARG_DEBUG_TIMING = contextvars.ContextVar("debug-timing", default=False)
IMAGE = contextvars.ContextVar("image", default="")
LEVEL = 0


@contextlib.contextmanager
def set_image(name: str) -> Generator[None]:
    token = IMAGE.set(name)
    try:
        yield
    finally:
        IMAGE.reset(token)


def die(message: str, *, hint: Optional[str] = None) -> NoReturn:
    logging.error(f"{message}")
    if hint:
        logging.info(f"({hint})")
    sys.exit(1)


class ConsoleCodes:
    OSC = "\033]"
    CSI = "\033["
    ST = "\033\\"
    # \033\\ is one possible ECMA-48 string terminators, BEL would be valid for most terminal emulators as
    # well, but kitty, annoyingly, actually rings the bell in that case. Other string terminators would be
    # valid as well, but this one worked for:
    # - alacritty
    # - ghostty
    # - gnome-terminal
    # - kitty
    # - konsole
    # - ptyxis
    # - xterm
    # References:
    # https://learn.microsoft.com/en-us/windows/console/console-virtual-terminal-sequences#window-title
    # https://en.wikipedia.org/wiki/ANSI_escape_code#Operating_System_Command_sequences
    # https://ghostty.org/docs/vt/concepts/sequences#osc-sequences
    # https://sw.kovidgoyal.net/kitty/shell-integration/#notes-for-shell-developers
    BEL = "\07"

    @classmethod
    def set_window_title(cls, title: str) -> str:
        return f"{cls.OSC}0;mkosi: {title}{cls.ST}"

    @classmethod
    def push_window_title(cls) -> str:
        """Push the window title on the window title stack."""
        # not supported by konsole
        return f"{cls.CSI}22t"

    @classmethod
    def pop_window_title(cls) -> str:
        """Pop latest window title from the window title stack."""
        # not supported by konsole
        return f"{cls.CSI}23t"

    @classmethod
    def ring_bell(cls) -> str:
        return cls.BEL


def ring_terminal_bell() -> None:
    if terminal_is_dumb():
        return None
    print(ConsoleCodes.ring_bell(), file=sys.stderr, end="")


def log_step(text: str) -> None:
    prefix = " " * LEVEL

    if sys.exc_info()[0]:
        # We are falling through exception handling blocks.
        # De-emphasize this step here, so the user can tell more
        # easily which step generated the exception. The exception
        # or error will only be printed after we finish cleanup.
        if not terminal_is_dumb():
            print(ConsoleCodes.set_window_title(text), file=sys.stderr, end="")
        logging.info(f"{prefix}({text})")
    else:
        if not terminal_is_dumb():
            print(ConsoleCodes.set_window_title(text), file=sys.stderr, end="")
        logging.info(f"{prefix}{ANSI_BOLD}{text}{ANSI_RESET}")


def log_notice(text: str) -> None:
    logging.info(f"{ANSI_BOLD}{text}{ANSI_RESET}")


@contextlib.contextmanager
def complete_step(text: str, text2: Optional[str] = None) -> Generator[list[Any]]:
    global LEVEL

    log_step(text)
    start = time.perf_counter()

    LEVEL += 1
    try:
        args: list[Any] = []
        yield args
    finally:
        LEVEL -= 1
        assert LEVEL >= 0

    if text2 is not None:
        log_step(text2.format(*args))

    elapsed = time.perf_counter() - start
    level = logging.INFO if ARG_DEBUG_TIMING.get() else logging.DEBUG
    logging.log(level, f'{" " * (LEVEL)}{elapsed:.1f}s for step "{text}"')


class Formatter(logging.Formatter):
    def __init__(self, fmt: Optional[str] = None, *args: Any, **kwargs: Any) -> None:
        fmt = fmt or "%(message)s"

        self.formatters = {
            logging.DEBUG:    logging.Formatter(f"‣ %(image_prefix)s{ANSI_GRAY}{fmt}{ANSI_RESET}"),
            logging.INFO:     logging.Formatter(f"‣ %(image_prefix)s{fmt}"),
            logging.WARNING:  logging.Formatter(f"‣ %(image_prefix)s{ANSI_YELLOW}{fmt}{ANSI_RESET}"),
            logging.ERROR:    logging.Formatter(f"‣ %(image_prefix)s{ANSI_RED}{fmt}{ANSI_RESET}"),
            logging.CRITICAL: logging.Formatter(f"‣ %(image_prefix)s{ANSI_RED}{ANSI_BOLD}{fmt}{ANSI_RESET}"),
        }  # fmt: skip

        super().__init__(fmt, *args, **kwargs)

    def format(self, record: logging.LogRecord) -> str:
        record.image_prefix = f"{ANSI_BLUE}[{IMAGE.get()}]{ANSI_RESET} " if IMAGE.get() else ""
        return self.formatters[record.levelno].format(record)


def log_setup(default_log_level: str = "info") -> None:
    handler = logging.StreamHandler(stream=sys.stderr)
    handler.setFormatter(Formatter())

    logging.getLogger().addHandler(handler)
    logging.getLogger().setLevel(os.getenv("SYSTEMD_LOG_LEVEL", default_log_level).upper())


@contextlib.contextmanager
def stash_terminal_title() -> Generator[None]:
    try:
        if not terminal_is_dumb():
            print(ConsoleCodes.push_window_title(), file=sys.stderr, end="")

        yield
    finally:
        if not terminal_is_dumb():
            print(ConsoleCodes.pop_window_title(), file=sys.stderr, end="")


ANSI_ESCAPE_RE = re.compile(rb"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")


@contextlib.contextmanager
def tee_output(path: Path) -> Generator[None]:
    """
    Duplicate everything written to stdout and stderr, including the output of child processes, to the
    terminal and to the given file. ANSI escape sequences are stripped from the copy in the file.
    """
    path.parent.mkdir(parents=True, exist_ok=True)

    sys.stdout.flush()
    sys.stderr.flush()

    saved_stdout = os.dup(1)
    saved_stderr = os.dup(2)
    rfd, wfd = os.pipe()

    def forward() -> None:
        pending = b""

        with path.open("ab") as f:
            while chunk := os.read(rfd, 65536):
                # Always show the output on the original stderr, which is where mkosi sends all its output.
                # If that fails, keep draining the pipe regardless so mkosi never blocks on a full pipe.
                try:
                    view = memoryview(chunk)
                    while view:
                        view = view[os.write(saved_stderr, view) :]
                except OSError:
                    pass

                # Don't split escape sequences across chunks when stripping them.
                data = pending + chunk
                pending = b""
                if (i := data.rfind(b"\x1b")) != -1 and not ANSI_ESCAPE_RE.match(data, i):
                    pending = data[i:]
                    data = data[:i]

                try:
                    f.write(ANSI_ESCAPE_RE.sub(b"", data))
                    f.flush()
                except OSError:
                    pass

            f.write(ANSI_ESCAPE_RE.sub(b"", pending))

    thread = threading.Thread(target=forward, daemon=True)

    try:
        os.dup2(wfd, 1)
        os.dup2(wfd, 2)
        os.close(wfd)
        thread.start()
        yield
    finally:
        sys.stdout.flush()
        sys.stderr.flush()
        os.dup2(saved_stdout, 1)
        os.dup2(saved_stderr, 2)
        # The pipe's only write ends were fds 1 and 2 which have just been replaced, so the reader sees EOF
        # once any child processes that inherited them have exited. Don't hang if one of them lingers.
        thread.join(timeout=5)
        if not thread.is_alive():
            os.close(rfd)
        os.close(saved_stdout)
        os.close(saved_stderr)
