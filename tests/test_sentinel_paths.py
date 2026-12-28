from __future__ import annotations

import asyncio
import json
import random
import re

import pytest
import respx
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx import Response

from fingerprintiq.sentinel.asgi import SentinelASGIMiddleware


@pytest.fixture
def api():
    with respx.mock(assert_all_called=False) as router:
        router.post("https://fingerprintiq.com/v1/sentinel/inspect", name="inspect").mock(
            return_value=Response(200, json={"callerType": "CLI_TOOL"})
        )
        yield router["inspect"]


def visit(api: respx.Route, paths: list[str], **options) -> dict[str, bool]:
    """The paths that reach our API, and whether they only count in the totals."""
    app = SentinelASGIMiddleware(FastAPI(), api_key="fiq_live_test", mode="blocking", **options)
    client = TestClient(app)
    for path in paths:
        client.get(path)
    bodies = [json.loads(call.request.content) for call in api.calls]
    return {body["path"]: body["aggregateOnly"] for body in bodies}


def test_your_paths_are_added_to_ours(api):
    def is_beta(path: str, scope) -> bool:
        return (b"x-beta", b"1") in scope["headers"] or path == "/beta"

    paths = ["/data", "/logo.png", "/internal", "/internal/x", "/internals", "/beta", "/v2/a"]
    counted = ["/health/db", "/status", "/live-7"]
    assert visit(
        api,
        paths + counted,
        ignore_paths=["/internal", re.compile(r"^/v\d/"), is_beta],
        aggregate_only_paths=["/status", re.compile(r"^/live-\d$")],
    ) == {
        "/data": False,
        "/internals": False,
        "/health/db": True,
        "/status": True,
        "/live-7": True,
    }


def test_an_error_in_your_function_does_not_break_the_request(api):
    assert visit(api, ["/data"], ignore_paths=[lambda path, scope: 1 / 0]) == {"/data": False}


@pytest.mark.parametrize(("rate", "asked"), [(1, 4), (0.5, 2), (0, 0), (7, 4), (-1, 0)])
def test_sample_rate(api, monkeypatch, rate, asked):
    monkeypatch.setattr(random, "random", iter([0.0, 0.49, 0.5, 0.99]).__next__)
    visit(api, ["/a", "/b", "/c", "/d"], sample_rate=rate)
    assert api.call_count == asked


@pytest.mark.parametrize(("options", "sent"), [({}, 1), ({"raw_sample_rate": 0.25}, 0.25)])
def test_raw_sample_rate(api, options, sent):
    visit(api, ["/data"], **options)
    assert json.loads(api.calls.last.request.content)["rawSampleRate"] == sent


async def test_background_mode_reports_the_request_as_it_came(api):
    async def app(scope, receive, send) -> None:
        # What a router with mounted apps does.
        scope.update(path="/changed", raw_path=b"/changed", headers=[])

    middleware = SentinelASGIMiddleware(app, api_key="fiq_live_test")
    scope = {"type": "http", "path": "/orders", "headers": [(b"user-agent", b"curl/8")]}
    await middleware(scope, None, None)
    assert scope["state"] == {"sentinel": None}
    await asyncio.gather(*middleware._background_tasks)
    body = json.loads(api.calls.last.request.content)
    assert (body["path"], body["userAgent"]) == ("/orders", "curl/8")


def test_the_timeout_covers_the_whole_answer():
    """httpx starts its clock again with every byte."""

    async def one_byte_at_a_time(reader, writer):
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
        for _ in range(100):
            writer.write(b" ")
            await asyncio.sleep(0.05)

    async def seconds() -> float:
        server = await asyncio.start_server(one_byte_at_a_time, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        async def app(scope, receive, send):
            assert scope["state"]["sentinel"] is None

        middleware = SentinelASGIMiddleware(
            app,
            api_key="fiq_live_test",
            mode="blocking",
            timeout=0.2,
            endpoint=f"http://127.0.0.1:{port}",
        )
        started = asyncio.get_running_loop().time()
        await middleware({"type": "http", "path": "/data", "headers": []}, None, None)
        taken = asyncio.get_running_loop().time() - started
        server.close()
        return taken

    assert asyncio.run(seconds()) < 1
