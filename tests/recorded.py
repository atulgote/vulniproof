"""Recorded HTTP responses for offline tests (CONTRIBUTING: no test needs the network).

Re-record:  python tests/recorded.py         (needs the network; review the diff before committing)
Add only:   python tests/recorded.py --add   (records what is missing, keeps everything already recorded)
The KEV feed is trimmed to the CVEs the tests use plus its header; everything else is stored as received.
Data: OSV (each record keeps its upstream licence), CISA KEV (public domain), FIRST EPSS (see NOTICE).
"""

from __future__ import annotations

import hashlib
import json
import sys
import urllib.parse
from pathlib import Path
from typing import Any

DATA = Path(__file__).parent / "data" / "http"

# The must-find / must-not-find inputs (SOP §14.3). The set grows; it never shrinks without the owner's yes.
MUST_FIND = [
    "requests==2.19.0",  # known vulnerabilities; A1 old-pin
    "jinja2==2.10",
    "aioohttp==3.9.0",  # OSV MAL-: malicious look-alike of aiohttp
    "langflow==1.2.0",  # CISA KEV
    "flask>=2.0",  # range: lowest allowed version
    "reqeusts==2.31.0",  # A1 look-alike of requests
    "langchain-hallucinated-toolkit==0.3.1",  # A1 invented name (not on PyPI)
]
MUST_NOT_FIND = ["packaging==26.4", "pydantic==2.14.4"]


def key(method: str, url: str, body: bytes | None) -> str:
    h = hashlib.sha256(f"{method} {url}\n".encode() + (body or b"")).hexdigest()
    return h[:24]


_MISSING = object()


def _load(name: str, missing: Any = _MISSING) -> Any:
    path = DATA / f"{name}.json"
    if not path.exists():
        if missing is not _MISSING:
            return missing
        raise AssertionError(f"no recorded response {name}; run tests/recorded.py")
    return json.loads(path.read_text(encoding="utf-8"))


def _save(name: str, data: Any) -> None:
    (DATA / f"{name}.json").write_text(json.dumps(data, sort_keys=True), encoding="utf-8")


class RecordedTransport:
    """Serves recorded responses; an unknown request fails the test (it never reaches the network)."""

    def __init__(self, fail: set[str] | None = None) -> None:
        self.fail = fail or set()  # hosts that answer 503
        self.calls: list[str] = []

    def __call__(self, method: str, url: str, body: bytes | None, timeout: float) -> tuple[int, bytes]:
        self.calls.append(url)
        if any(h in url for h in self.fail):
            return 503, b"down"
        if url.endswith("/v1/querybatch") and body is not None:
            queries = json.loads(body)["queries"]
            results = [_load(f"osvq-{key('Q', json.dumps(q, sort_keys=True), None)}") for q in queries]
            return 200, json.dumps({"results": results}).encode()
        if "api.first.org/data/v1/epss" in url:
            cves = urllib.parse.unquote(url.split("cve=", 1)[1]).split(",")
            rows = [r for c in cves if (r := _load(f"epss-{c}", missing=None)) is not None]
            return 200, json.dumps({"data": rows}).encode()
        data = _load(key(method, url, body))
        if isinstance(data, dict) and "__status__" in data:  # a recorded non-200 answer (PyPI 404)
            return int(data["__status__"]), b"{}"
        return 200, json.dumps(data).encode()


class RecordingTransport:
    def __init__(self) -> None:
        sys.path.insert(0, str(Path(__file__).parents[1] / "src"))
        from vulniproof.http import urllib_transport

        self.real = urllib_transport

    def __call__(self, method: str, url: str, body: bytes | None, timeout: float) -> tuple[int, bytes]:
        status, data = self.real(method, url, body, timeout)
        if status == 200:
            doc = json.loads(data)
            if url.endswith("/v1/querybatch") and body is not None:
                for q, r in zip(json.loads(body)["queries"], doc["results"], strict=True):
                    _save(f"osvq-{key('Q', json.dumps(q, sort_keys=True), None)}", r)
            elif "api.first.org/data/v1/epss" in url:
                for row in doc.get("data", []):
                    _save(f"epss-{row['cve']}", row)
            elif "known_exploited_vulnerabilities" in url:
                keep = {"CVE-2025-3248", "CVE-2018-18074"}
                doc["vulnerabilities"] = [v for v in doc["vulnerabilities"] if v["cveID"] in keep]
                doc["count"] = len(doc["vulnerabilities"])
                _save(key(method, url, body), doc)
            elif url.startswith("https://pypi.org/pypi/") and url.count("/") == 6:  # one version: its requires
                info = doc.get("info") or {}
                kept = {k: info.get(k) for k in ("name", "version", "requires_dist")}
                _save(key(method, url, body), {"info": kept})
            elif url.startswith("https://pypi.org/pypi/"):
                from vulniproof.sources.pypi import trim

                _save(key(method, url, body), trim(doc))
            else:
                _save(key(method, url, body), doc)
        elif status == 404 and url.startswith("https://pypi.org/pypi/"):
            _save(key(method, url, body), {"__status__": 404})
        return status, data


class AddingTransport:
    """--add: answers from the recordings, records only what is missing."""

    def __init__(self) -> None:
        self.recorded, self.recording = RecordedTransport(), RecordingTransport()

    def __call__(self, method: str, url: str, body: bytes | None, timeout: float) -> tuple[int, bytes]:
        try:
            return self.recorded(method, url, body, timeout)
        except AssertionError:
            return self.recording(method, url, body, timeout)


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).parents[1] / "src"))
    sys.path.insert(0, str(Path(__file__).parent))
    from vulniproof.cli import main
    from vulniproof.http import HttpClient

    DATA.mkdir(parents=True, exist_ok=True)
    if "--add" in sys.argv:
        http = HttpClient(AddingTransport())
    else:
        for old in DATA.glob("*.json"):
            old.unlink()
        http = HttpClient(RecordingTransport())
    for specs in (MUST_FIND, MUST_NOT_FIND):
        main(["check", *specs, "--format", "json", "--output", str(DATA.parent / "last.json")], http=http)
    import tempfile

    from projects import make_app

    with tempfile.TemporaryDirectory() as tmp:
        main(
            ["scan", str(make_app(Path(tmp))), "--format", "json", "--output", str(DATA.parent / "last.json")],
            http=http,
        )
        small = Path(tmp) / "small"  # test_store.py's project: its dependency matrix asks PyPI for requests' requires
        small.mkdir()
        (small / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
        main(["scan", str(small), "--format", "json", "--output", str(DATA.parent / "last.json")], http=http)
        branch = Path(tmp) / "branch"  # test_branch_check.py: a branch pins urllib3 below what requests 2.19.0 needs
        branch.mkdir()
        (branch / "requirements.txt").write_text("requests==2.19.0\nurllib3==1.20\n", encoding="utf-8")
        main(["scan", str(branch), "--format", "json", "--output", str(DATA.parent / "last.json")], http=http)
    (DATA.parent / "last.json").unlink()
    print(f"recorded {len(list(DATA.glob('*.json')))} responses")
