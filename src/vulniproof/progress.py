"""Progress on screen and the run log (architecture AD-23).

Everything goes through the standard `logging` logger "vulniproof". The screen gets it on **stderr**, so a report
sent to stdout (JSON, SARIF) stays clean; a run log file gets the same at debug level with timestamps. Levels:
quiet = errors only, normal = steps, places, packages and the summary, verbose = file-level detail too.
No secret value is ever logged: callers log paths, package names, versions, counts and durations only."""

from __future__ import annotations

import contextlib
import logging
import sys
import threading
import time
from collections.abc import Iterator

LOG = logging.getLogger("vulniproof")
HEARTBEAT = 15.0  # seconds between "still working" lines during a long wait
LEVELS = {"quiet": logging.ERROR, "normal": logging.INFO, "verbose": logging.DEBUG}

_handlers: list[logging.Handler] = []


class _Screen(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        text = record.getMessage()
        if record.levelno >= logging.ERROR:
            return f"vulniproof: error: {text}"
        if record.levelno >= logging.WARNING:
            return f"vulniproof: warning: {text}"
        return text


def setup(level: str = "normal") -> None:
    """Fresh handlers for one command: the screen at `level`. Call close() at the end."""
    close()
    LOG.setLevel(logging.DEBUG)
    LOG.propagate = False
    screen = logging.StreamHandler(sys.stderr)  # the stream of this run (tests swap sys.stderr per test)
    screen.setLevel(LEVELS[level])
    screen.setFormatter(_Screen())
    LOG.addHandler(screen)
    _handlers.append(screen)


def log_to(path: str) -> None:
    """Also write everything, at debug level with timestamps, to `path` (UTF-8, created or replaced)."""
    handler = logging.FileHandler(path, mode="w", encoding="utf-8")
    handler.setLevel(logging.DEBUG)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s", "%Y-%m-%dT%H:%M:%S%z"))
    LOG.addHandler(handler)
    _handlers.append(handler)


def close() -> None:
    while _handlers:
        handler = _handlers.pop()
        handler.flush()
        LOG.removeHandler(handler)
        if isinstance(handler, logging.FileHandler):
            handler.close()


@contextlib.contextmanager
def waiting(label: str) -> Iterator[None]:
    """For a step that can take long (network, pip): a "still working" line every HEARTBEAT seconds, and the
    duration in the log."""
    start = time.monotonic()
    stop = threading.Event()
    LOG.debug("start: %s", label)

    def beat() -> None:
        while not stop.wait(HEARTBEAT):
            LOG.info("      still working: %s (%d s)", label, time.monotonic() - start)

    thread = threading.Thread(target=beat, name="vulniproof-heartbeat", daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set()
        thread.join()
        LOG.debug("done: %s in %.1f s", label, time.monotonic() - start)
