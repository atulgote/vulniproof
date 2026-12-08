from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from recorded import RecordedTransport

from vulniproof.http import HttpClient

PROJECT = Path(__file__).parent / "data" / "projects" / "app"


@pytest.fixture
def transport() -> RecordedTransport:
    return RecordedTransport()


@pytest.fixture
def http(transport: RecordedTransport) -> HttpClient:
    return HttpClient(transport, sleep=lambda s: None)


@pytest.fixture
def project() -> Path:
    return PROJECT
