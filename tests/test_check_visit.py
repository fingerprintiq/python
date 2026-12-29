from __future__ import annotations

import logging
import time

import httpx
import pytest
import respx
from httpx import Response

from fingerprintiq import FingerprintIQ, VisitCheck

ID = "0b0f9a5e-1111-4222-8333-444455556666"
URL = f"https://fingerprintiq.com/v1/events/{ID}/use"


@pytest.fixture(autouse=True)
def no_pause(monkeypatch):
    monkeypatch.setattr("fingerprintiq.identify.PAUSE", 0)


def visit(*, action=None, bot=False, age=0.0):
    return {
        "requestId": ID,
        "visitorId": "iq_abc123",
        "verdicts": {"bot": {"result": bot}},
        "decision": action and {"action": action},
        "timestamp": (time.time() - age) * 1000,
    }


@pytest.fixture(params=["sync", "async"])
def check(request):
    """Every case runs with both clients."""

    async def run(request_id=ID, **options) -> VisitCheck:
        with FingerprintIQ(api_key="fiq_secret_test") as client:
            if request.param == "sync":
                return client.check_visit(request_id, **options)
            try:
                return await client.acheck_visit(request_id, **options)
            finally:
                await client.aclose()

    return run


def outcome(result: VisitCheck):
    return (result.is_blocked, result.needs_proof, result.problem)


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        (visit(), (False, False, None)),
        (visit(action="flag"), (False, False, None)),
        (visit(action="challenge"), (False, True, None)),
        (visit(action="block"), (True, False, None)),
        (visit(bot=True), (True, False, None)),
        (visit(bot=True, action="challenge"), (True, True, None)),
        (visit(age=301), (False, True, "too_old")),
        (visit(age=301, bot=True), (True, True, "too_old")),
    ],
)
@respx.mock
async def test_decides(check, answer, expected):
    route = respx.post(URL).mock(return_value=Response(200, json=answer))
    result = await check(use="signup")
    assert outcome(result) == expected
    assert (result.visit is None) == (result.problem is not None)
    sent = route.calls.last.request
    assert sent.headers["authorization"] == "Bearer fiq_secret_test"
    assert b'"use":"signup"' in sent.content.replace(b": ", b":")


@respx.mock
async def test_accepts_an_older_visit_when_told_to(check):
    respx.post(URL).mock(return_value=Response(200, json=visit(age=301)))
    assert (await check(max_age=600)).problem is None


@pytest.mark.parametrize("request_id", [None, "", 7, ["x"]])
@respx.mock
async def test_needs_an_id(check, request_id):
    assert outcome(await check(request_id)) == (False, True, "missing")


@respx.mock
async def test_waits_until_the_visit_is_saved(check):
    route = respx.post(URL).mock(
        side_effect=[Response(404), httpx.ConnectTimeout("slow"), Response(200, json=visit())]
    )
    assert (await check()).problem is None
    # The same `by`, so that a try whose answer got lost is not the first use.
    assert len({call.request.content for call in route.calls}) == 1


@pytest.mark.parametrize(
    ("answers", "problem", "calls"),
    [
        ([Response(404)] * 3, "unknown", 3),
        ([Response(409)], "used", 1),
        ([Response(503)] * 3, "unavailable", 3),
        ([Response(429)] * 3, "unavailable", 3),
        ([httpx.ReadTimeout("slow")] * 3, "unavailable", 3),
        ([Response(401)], "unavailable", 1),
        ([Response(200, text="<html>")], "unavailable", 1),
    ],
)
@respx.mock
async def test_asks_for_proof_without_an_answer(check, answers, problem, calls):
    route = respx.post(URL).mock(side_effect=answers)
    errors: list[Exception] = []
    assert outcome(await check(on_error=errors.append)) == (False, True, problem)
    assert route.call_count == calls
    assert len(errors) == (1 if problem == "unavailable" else 0)


@pytest.mark.parametrize("request_id", [".", "..", "a/b", "a\0b", "\ud800", "one\n", "x" * 101])
@respx.mock
async def test_knows_an_id_that_cant_be_ours_without_asking(check, request_id):
    """So that nobody can fake an outage of ours."""
    errors: list[Exception] = []
    result = await check(request_id=request_id, on_error=errors.append)
    assert outcome(result) == (False, True, "unknown")
    assert (len(respx.calls), errors) == (0, [])


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ({"problem": "used", "isBlocked": False}, (False, True, "used")),
        ({"problem": "used", "isBlocked": True}, (True, True, "used")),
        ({"problem": "too_old", "isBlocked": True}, (True, True, "too_old")),
        ({"error": "This visit was used before"}, (False, True, "used")),
        ([], (False, True, "used")),
        (None, (False, True, "used")),
    ],
)
@respx.mock
async def test_a_refused_visit_stays_refused(check, body, expected):
    respx.post(URL).mock(return_value=Response(409, json=body))
    assert outcome(await check()) == expected


@respx.mock
async def test_a_wrong_key_is_logged_without_the_key(check, caplog):
    respx.post(URL).mock(return_value=Response(401, json={"error": "Invalid secret API key"}))
    with caplog.at_level(logging.ERROR, logger="fingerprintiq"):
        await check()
    assert "Invalid secret API key" in caplog.text
    assert "fiq_secret_test" not in caplog.text
