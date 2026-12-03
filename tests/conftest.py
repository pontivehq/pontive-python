from __future__ import annotations

import logging

import pytest

from pontive import _util
from tests.issuer import MockIssuer


@pytest.fixture
def issuer() -> MockIssuer:
    return MockIssuer()


class Clock:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import time

        self.offset = 0.0
        self._time = time.time
        monkeypatch.setattr(_util, "now", self.now)
        for mod in (
            "pontive._http",
            "pontive._jwt",
            "pontive.seal",
            "pontive.server_auth",
            "pontive.resource_server",
            "pontive._management",
        ):
            module = __import__(mod, fromlist=["now"])
            if hasattr(module, "now"):
                monkeypatch.setattr(module, "now", self.now)

    def now(self) -> float:
        return self._time() + self.offset

    def advance(self, seconds: float) -> None:
        self.offset += seconds


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    return Clock(monkeypatch)


@pytest.fixture
def warnings_log(caplog: pytest.LogCaptureFixture) -> pytest.LogCaptureFixture:
    caplog.set_level(logging.WARNING, logger="pontive")
    return caplog
