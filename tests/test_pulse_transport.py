from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import respx
from httpx import Response

from fingerprintiq.pulse import Pulse, _transport, collect_machine_fingerprint

SITE = "https://fingerprintiq.com/v1/pulse"
# Quick on a slow machine, and far below the time of one request.
AT_ONCE = 0.5


def start(**options) -> Pulse:
    options = {"tool": "my-cli", "version": "1.0.0", "respect_opt_out": False, **options}
    return Pulse(api_key="fiq_live_test", **options)


def wait_until(is_true) -> None:
    end = time.monotonic() + 5
    while not is_true():
        assert time.monotonic() < end, "it never happened"
        time.sleep(0.005)


def commands(route: respx.Route) -> list[str]:
    bodies = [json.loads(call.request.content) for call in route.calls]
    assert all(body["machineId"] == "m_1" for body in bodies)
    return [event["command"] for body in bodies for event in body["events"]]


@pytest.fixture
def api() -> Iterator[respx.MockRouter]:
    with respx.mock(base_url=SITE, assert_all_called=False) as router:
        router.post("/identify", name="identify").respond(json={"machineId": "m_1"})
        router.post("/event", name="event").respond(json={})
        yield router


def test_shutdown_right_after_track_sends_the_command(api):
    pulse = start()
    pulse.track("deploy")
    pulse.shutdown()
    assert commands(api["event"]) == ["deploy"]
    assert api["identify"].call_count == 1


def test_a_full_batch_leaves_before_shutdown(api):
    pulse = start(max_batch_size=2, flush_interval=3600)
    for command in "abc":
        pulse.track(command)
    wait_until(lambda: api["event"].called)
    pulse.shutdown()
    assert commands(api["event"]) == ["a", "b", "c"]


def test_flush_sends_in_the_background(api):
    pulse = start(flush_interval=3600)
    pulse.track("deploy")
    pulse.flush()
    wait_until(lambda: api["event"].called)
    pulse.shutdown()
    assert api["event"].call_count == 1


def test_commands_wait_until_the_machine_is_known(api):
    api["identify"].side_effect = [
        Response(502),
        Response(200, text="<html>Please sign in to this Wi-Fi</html>"),
        Response(200, json={"machineId": "m_1"}),
    ]
    pulse = start(max_batch_size=2, flush_interval=0.05)
    for command in "abc":
        pulse.track(command)
    wait_until(lambda: api["event"].called)
    pulse.shutdown()
    assert commands(api["event"]) == ["a", "b", "c"]
    assert api["identify"].call_count == 3


def test_a_full_queue_does_not_ask_for_the_machine_again(api):
    api["identify"].respond(502)
    pulse = start(max_batch_size=100, flush_interval=3600)
    pulse.track("first")
    wait_until(lambda: api["identify"].called)
    for number in range(600):
        pulse.track(str(number))
    time.sleep(0.05)
    assert api["identify"].call_count == 1

    # The newest are kept.
    api["identify"].respond(json={"machineId": "m_1"})
    pulse.shutdown()
    assert commands(api["event"]) == [str(number) for number in range(100, 600)]


def test_many_threads_share_one_queue(api):
    pulse = start(max_batch_size=10)

    def work(name: int) -> None:
        for number in range(50):
            pulse.track(f"{name}-{number}")

    threads = [threading.Thread(target=work, args=(name,)) for name in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    pulse.shutdown()
    assert sorted(commands(api["event"])) == sorted(f"{a}-{b}" for a in range(8) for b in range(50))
    assert api["identify"].call_count == 1


def test_shutdown_can_run_twice_and_nothing_follows_it(api):
    pulse = start()
    pulse.track("deploy")
    pulse.shutdown()
    pulse.shutdown()
    pulse.track("late")
    pulse.flush()
    pulse.shutdown()
    assert commands(api["event"]) == ["deploy"]


def test_a_machine_we_cannot_read_does_not_break_the_tool(api, monkeypatch, capfd):
    def fail() -> None:
        raise OSError("no")

    monkeypatch.setattr(_transport, "collect_machine_fingerprint", fail)
    pulse = start()
    pulse.track("deploy")
    pulse.shutdown()
    assert capfd.readouterr() == ("", "")


def says_nothing(connection: socket.socket) -> None:
    connection.recv(1)
    time.sleep(10)


def drips(connection: socket.socket) -> None:
    """Every read is in time, and the answer never ends."""
    connection.sendall(b"HTTP/1.1 200 OK\r\nX-Slow: ")
    for _ in range(50):
        connection.sendall(b"a")
        time.sleep(0.2)


@pytest.mark.parametrize("answer", [says_nothing, drips])
def test_the_tool_never_waits_long(answer):
    def accept() -> None:
        while True:
            connection, _ = server.accept()
            threading.Thread(target=answer, args=(connection,), daemon=True).start()

    with socket.create_server(("127.0.0.1", 0)) as server:
        threading.Thread(target=accept, daemon=True).start()
        pulse = start(endpoint=f"http://127.0.0.1:{server.getsockname()[1]}")

        began = time.monotonic()
        pulse.track("deploy")
        tracked = time.monotonic()
        pulse.shutdown()
        ended = time.monotonic()
        pulse.shutdown()

        assert tracked - began < AT_ONCE
        assert 0.9 < ended - tracked < 2 + AT_ONCE
        assert time.monotonic() - ended < AT_ONCE


def run_tool(code: str) -> list[dict]:
    """Runs a tool in a Python of its own. Gives what our API received."""
    received: list[dict] = []

    class Api(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            received.append(json.loads(self.rfile.read(int(self.headers["content-length"]))))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"machineId": "m_1"}')

        def log_message(self, *_: object) -> None:
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Api) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        endpoint = f"http://127.0.0.1:{server.server_port}"
        start = (
            "import atexit, os\n"
            "from fingerprintiq.pulse import Pulse\n"
            f"pulse = Pulse(api_key='k', tool='t', version='1', endpoint='{endpoint}',"
            " respect_opt_out=False)\n"
        )
        subprocess.run([sys.executable, "-c", start + code], check=True, timeout=30)
        server.shutdown()
    return received


@pytest.mark.parametrize(
    "code", ["pulse.track('deploy')", "atexit.register(pulse.track, 'deploy')"]
)
def test_a_tool_that_ends_without_shutdown_still_sends(code):
    machine, batch = run_tool(code)
    # Read while Python was ending, and still the same machine.
    assert machine["fingerprintHash"] == collect_machine_fingerprint().fingerprint_hash
    assert [event["command"] for event in batch["events"]] == ["deploy"]


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork()")
def test_a_forked_child_leaves_the_sending_to_its_parent():
    _, batch = run_tool(
        "pulse.track('parent')\n"
        "child = os.fork()\n"
        "pulse.track('both')\n"
        "pulse.shutdown()\n"
        "assert not child or os.waitpid(child, 0)[1] == 0\n"
    )
    assert [event["command"] for event in batch["events"]] == ["parent", "both"]


def test_a_proxy_we_cannot_use_does_not_break_the_tool(monkeypatch, capfd):
    monkeypatch.setenv("ALL_PROXY", "nonsense://127.0.0.1:1")
    monkeypatch.setenv("FINGERPRINTIQ_DEBUG", "1")
    pulse = start()
    pulse.track("deploy")
    pulse.shutdown()
    assert capfd.readouterr().err.startswith("[fingerprintiq] Pulse could not start. ")
