"""The one HTTP client (architecture §3, §6): stdlib urllib, https only, timeouts, retries, size limit."""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any

from vulniproof import __version__

MAX_BYTES = 64 * 1024 * 1024  # a response bigger than this is refused (hostile input)
HOST_LIMITS = {"api.osv.dev": 8, "pypi.org": 4, "services.nvd.nist.gov": 1}


class HttpError(Exception):
    """A request failed after its retries; the caller reports the source as failed. `status` is the last HTTP
    status (None: no answer), so a caller can tell 'not found' (404) from 'down'."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


Transport = Callable[..., tuple[int, bytes]]
"""(method, url, body, timeout[, headers=...]) -> (status, body). Swapped for recorded responses in tests.
`headers` is passed only when a request has its own (the NVD key), so a transport without it still works."""


def urllib_transport(
    method: str, url: str, body: bytes | None, timeout: float, headers: dict[str, str] | None = None
) -> tuple[int, bytes]:
    headers = {"User-Agent": f"vulniproof/{__version__}", "Accept": "application/json", **(headers or {})}
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, method=method, headers=headers)  # noqa: S310 (https checked)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            data: bytes = resp.read(MAX_BYTES + 1)
            return int(resp.status), data
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read(64 * 1024)


class HttpClient:
    def __init__(
        self,
        transport: Transport | None = None,
        *,
        timeout: float = 20.0,
        retries: int = 3,
        backoff: float = 1.0,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._transport = transport or urllib_transport
        self._timeout = timeout
        self._retries = retries
        self._backoff = backoff
        self._sleep = sleep
        self._limits: dict[str, threading.BoundedSemaphore] = {}
        self._lock = threading.Lock()

    def get_json(self, url: str, headers: dict[str, str] | None = None) -> Any:
        """`headers`: extra request headers (an API key). They are never part of an error message."""
        return self._json("GET", url, None, headers)

    def pause(self, seconds: float) -> None:
        """Waits between calls to a rate-limited source (the test clock in tests)."""
        self._sleep(seconds)

    def post_json(self, url: str, payload: Any) -> Any:
        return self._json("POST", url, json.dumps(payload, sort_keys=True).encode())

    def _slot(self, host: str) -> threading.BoundedSemaphore:
        with self._lock:
            if host not in self._limits:
                self._limits[host] = threading.BoundedSemaphore(HOST_LIMITS.get(host, 4))
            return self._limits[host]

    def _json(self, method: str, url: str, body: bytes | None, headers: dict[str, str] | None = None) -> Any:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "https":
            raise HttpError(f"refused non-https URL: {url}")
        last, code = "", None
        for attempt in range(self._retries + 1):
            if attempt:
                self._sleep(self._backoff * 2 ** (attempt - 1))
            try:
                with self._slot(parts.hostname or ""):
                    extra = {"headers": headers} if headers else {}
                    status, data = self._transport(method, url, body, self._timeout, **extra)
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last = f"{type(exc).__name__}: {exc}"
                continue
            if status == 200:
                if len(data) > MAX_BYTES:
                    raise HttpError(f"response larger than {MAX_BYTES} bytes: {url}")
                try:
                    return json.loads(data)
                except ValueError as exc:
                    raise HttpError(f"not JSON from {url}: {exc}") from exc
            last, code = f"HTTP {status}", status
            if status not in (429, 500, 502, 503, 504):
                break
        raise HttpError(f"{method} {url} failed: {last}", code)
