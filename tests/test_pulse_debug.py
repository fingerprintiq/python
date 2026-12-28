from __future__ import annotations

import httpx
import pytest
import respx
from httpx import Response

from fingerprintiq.pulse import Pulse

REASON = "This key is not switched on for Pulse. Open API Keys in the dashboard."
FAILURES = [
    (Response(403, json={"error": REASON}), f"Pulse API error: 403. {REASON}"),
    (Response(502, text="<html>"), "Pulse API error: 502. Our API answered 502."),
    (httpx.ReadTimeout("timed out"), "Pulse got no answer in time."),
    (
        httpx.ConnectError("Connection refused"),
        "Pulse could not reach https://fingerprintiq.com. Connection refused",
    ),
]


def run(answer: Response | Exception) -> None:
    """A CLI that sends 3 events."""
    for path in ("identify", "event"):
        route = respx.post(f"https://fingerprintiq.com/v1/pulse/{path}")
        if isinstance(answer, Response):
            route.mock(return_value=answer)
        else:
            route.mock(side_effect=answer)
    pulse = Pulse(api_key="fiq_live_s3cret", tool="acme", version="2.4.0", respect_opt_out=False)
    for command in ("init", "build", "deploy"):
        pulse.track(command)
    pulse.shutdown()


@pytest.mark.parametrize("answer", [Response(200, json={}), *(answer for answer, _ in FAILURES)])
@respx.mock
def test_prints_nothing_without_the_variable(answer, monkeypatch, capfd, caplog):
    monkeypatch.delenv("FINGERPRINTIQ_DEBUG", raising=False)
    run(answer)
    assert capfd.readouterr() == ("", "")
    assert not [record for record in caplog.records if record.name == "fingerprintiq"]


@respx.mock
def test_says_that_the_events_have_left(monkeypatch, capsys):
    monkeypatch.setenv("FINGERPRINTIQ_DEBUG", "1")
    run(Response(200, json={"machineId": "m1"}))
    assert capsys.readouterr() == ("", "[fingerprintiq] Pulse sent 3 events for acme 2.4.0.\n")


@pytest.mark.parametrize(("answer", "message"), FAILURES)
@respx.mock
def test_says_what_went_wrong_without_the_key(answer, message, monkeypatch, capsys):
    monkeypatch.setenv("FINGERPRINTIQ_DEBUG", "1")
    run(answer)
    out, err = capsys.readouterr()
    # One line for each time we asked for the machine. Its events are not sent, so they say nothing.
    assert (out, set(err.splitlines())) == ("", {f"[fingerprintiq] {message}"})
