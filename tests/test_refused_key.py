from __future__ import annotations

import logging

import pytest
import respx
from httpx import Response

from fingerprintiq.sentinel import Sentinel, _core

REASON = "This key is not switched on for Sentinel. Open API Keys in the dashboard."


@pytest.fixture(autouse=True)
def has_not_warned(monkeypatch, caplog):
    monkeypatch.setattr(_core, "_has_warned", False)
    caplog.set_level(logging.WARNING, logger="fingerprintiq")


async def inspect(times: int = 1) -> None:
    sentinel = Sentinel(api_key="fiq_live_s3cret")
    for _ in range(times):
        with pytest.raises(Exception, match="API error"):
            sentinel.inspect_raw(method="GET", url="https://my.api/data", headers={})
        with pytest.raises(Exception, match="API error"):
            await sentinel.ainspect_raw(method="GET", url="https://my.api/data", headers={})
    sentinel.close()
    await sentinel.aclose()


@respx.mock
async def test_sentinel_says_once_what_is_wrong(caplog):
    respx.post("https://fingerprintiq.com/v1/sentinel/inspect").mock(
        return_value=Response(403, json={"error": REASON})
    )
    await inspect(times=2)
    assert caplog.messages == [f"Sentinel records nothing. {REASON}"]


@pytest.mark.parametrize(
    ("answer", "messages"),
    [
        (Response(401, text="<html>"), ["Sentinel records nothing. Our API answered 401."]),
        (Response(401, json=[]), ["Sentinel records nothing. Our API answered 401."]),
        (Response(503), []),
    ],
)
@respx.mock
async def test_other_answers(caplog, answer, messages):
    respx.post("https://fingerprintiq.com/v1/sentinel/inspect").mock(return_value=answer)
    await inspect()
    assert caplog.messages == messages
