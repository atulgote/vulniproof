from __future__ import annotations

import pytest

from vulniproof.http import HttpClient, HttpError


class Script:
    def __init__(self, answers: list[tuple[int, bytes]]) -> None:
        self.answers = answers
        self.calls = 0

    def __call__(self, method: str, url: str, body: bytes | None, timeout: float) -> tuple[int, bytes]:
        self.calls += 1
        return self.answers.pop(0)


def test_retries_server_errors_then_succeeds() -> None:
    t = Script([(503, b""), (429, b""), (200, b'{"ok": 1}')])
    assert HttpClient(t, sleep=lambda s: None).get_json("https://api.osv.dev/x") == {"ok": 1}
    assert t.calls == 3


def test_client_errors_are_not_retried() -> None:
    t = Script([(404, b""), (200, b"{}")])
    with pytest.raises(HttpError, match="HTTP 404"):
        HttpClient(t, sleep=lambda s: None).get_json("https://api.osv.dev/x")
    assert t.calls == 1


def test_gives_up_after_retries() -> None:
    t = Script([(503, b"")] * 4)
    with pytest.raises(HttpError, match="503"):
        HttpClient(t, retries=3, sleep=lambda s: None).get_json("https://api.osv.dev/x")


def test_refuses_plain_http() -> None:
    with pytest.raises(HttpError, match="non-https"):
        HttpClient(Script([]), sleep=lambda s: None).get_json("http://api.osv.dev/x")


def test_not_json_is_an_error() -> None:
    with pytest.raises(HttpError, match="not JSON"):
        HttpClient(Script([(200, b"<html>")]), sleep=lambda s: None).get_json("https://api.osv.dev/x")


def test_too_large_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    import vulniproof.http as h

    monkeypatch.setattr(h, "MAX_BYTES", 4)
    with pytest.raises(HttpError, match="larger"):
        HttpClient(Script([(200, b'{"a": 1}')]), sleep=lambda s: None).get_json("https://api.osv.dev/x")
