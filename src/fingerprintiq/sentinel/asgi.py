"""ASGI middleware for Sentinel. It works with any ASGI framework.

FastAPI and Starlette apps can import the same class as
`fingerprintiq.sentinel.fastapi.SentinelMiddleware`. This module exists for
Litestar and custom ASGI apps.
"""

from __future__ import annotations

import asyncio
import random
import re
from collections.abc import Coroutine, Iterable, MutableMapping
from typing import Any, Callable, Optional, Union

from starlette.types import ASGIApp, Receive, Scope, Send

from fingerprintiq._http import DEFAULT_ENDPOINT
from fingerprintiq.sentinel._core import (
    DEFAULT_SENTINEL_TIMEOUT,
    Sentinel,
    SentinelMode,
    SentinelResult,
    clamp_rate,
    merge_headers,
)

# Returns the caller's address from a source callers cannot forge, or None.
ClientIp = Callable[[MutableMapping[str, Any]], Optional[str]]

# "/health" also covers "/health/db". A pattern is searched for in the path. A
# function gets the path and the ASGI scope.
PathMatcher = Union[str, "re.Pattern[str]", Callable[[str, MutableMapping[str, Any]], bool]]

# The same as in packages/server/src/sentinel.ts.
AGGREGATE_ONLY_PATHS: tuple[PathMatcher, ...] = (
    "/health",
    "/api/health",
    "/v1/health",
    "/api/auth/ok",
    "/api/auth/get-session",
    "/api/openapi.json",
    "/v1/openapi.json",
)
IGNORE_PATHS: tuple[PathMatcher, ...] = (
    "/favicon.ico",
    "/robots.txt",
    re.compile(r"^/(?:assets|static)/"),
    re.compile(r"\.(?:css|js|map|png|jpe?g|gif|svg|webp|ico|woff2?)$", re.IGNORECASE),
)


def _matches(matchers: Iterable[PathMatcher], path: str, scope: Scope) -> bool:
    for matcher in matchers:
        try:
            if isinstance(matcher, str):
                found = path == matcher or path.startswith(f"{matcher}/")
            elif isinstance(matcher, re.Pattern):
                found = matcher.search(path) is not None
            else:
                found = matcher(path, scope)
        except Exception:
            continue  # An error in your function must not break the request.
        if found:
            return True
    return False


def read_client_ip(client_ip: ClientIp | None, scope: Scope) -> str | None:
    if client_ip is None:
        return None
    try:
        return client_ip(scope)
    except Exception:
        return None


def request_path(scope: Scope) -> str:
    """The path as sent. `scope["path"]` is percent-decoded, which breaks signatures."""
    raw_path: bytes = scope.get("raw_path") or b""
    return raw_path.split(b"?")[0].decode("latin-1") or str(scope.get("path", "/"))


def request_url(scope: Scope, headers: dict[str, str]) -> str:
    query: bytes = scope.get("query_string") or b""
    host = headers.get("host", "localhost")
    url = f"{scope.get('scheme', 'http')}://{host}{request_path(scope)}"
    return f"{url}?{query.decode('latin-1')}" if query else url


class SentinelASGIMiddleware:
    """Attach a `SentinelResult` to `request.state.sentinel` for each request.

    It is `None` in background mode, for a request we do not look at, and when our
    API fails. This middleware never raises.

    `client_ip` receives the ASGI scope and returns the caller's address from a
    source callers cannot forge. IP-range verification of agents needs it.

    These options say what we look at. Your paths are added to our own lists:

    - `ignore_paths`: never sent to us. Our list: images, scripts, styles, fonts,
      `/assets/`, `/static/`, `/favicon.ico` and `/robots.txt`.
    - `aggregate_only_paths`: counted in the totals, not listed one by one. Our
      list: health checks, session checks and OpenAPI files.
    - `sample_rate`: the share of the other requests we get, from 0 to 1.
    - `raw_sample_rate`: the share of those we list one by one, from 0 to 1.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        api_key: str,
        endpoint: str = DEFAULT_ENDPOINT,
        timeout: float = DEFAULT_SENTINEL_TIMEOUT,
        mode: SentinelMode = "background",
        authority: str | None = None,
        client_ip: ClientIp | None = None,
        ignore_paths: Iterable[PathMatcher] = (),
        aggregate_only_paths: Iterable[PathMatcher] = (),
        sample_rate: float = 1.0,
        raw_sample_rate: float = 1.0,
    ) -> None:
        if mode not in ("blocking", "background"):
            raise ValueError("mode must be 'blocking' or 'background'")
        self.app = app
        self._client = Sentinel(
            api_key=api_key,
            endpoint=endpoint,
            timeout=timeout,
            authority=authority,
            raw_sample_rate=raw_sample_rate,
        )
        self._mode = mode
        self._timeout = timeout
        self._client_ip = client_ip
        self._ignore_paths = (*IGNORE_PATHS, *ignore_paths)
        self._aggregate_only_paths = (*AGGREGATE_ONLY_PATHS, *aggregate_only_paths)
        self._sample_rate = clamp_rate(sample_rate)
        self._background_tasks: set[asyncio.Task[SentinelResult | None]] = set()

    def _inspect(self, scope: Scope, path: str) -> Coroutine[Any, Any, SentinelResult | None]:
        """Reads the scope now, because the app may change it while we ask."""
        raw_headers: list[tuple[bytes, bytes]] = scope.get("headers") or []
        headers = merge_headers((k.decode("latin-1"), v.decode("latin-1")) for k, v in raw_headers)
        return self._ask(
            method=scope.get("method", "GET"),
            url=request_url(scope, headers),
            headers=headers,
            ip=read_client_ip(self._client_ip, scope),
            aggregate_only=_matches(self._aggregate_only_paths, path, scope),
        )

    async def _ask(self, **request: Any) -> SentinelResult | None:
        try:
            # httpx limits each phase of a request, but not their sum.
            return await asyncio.wait_for(self._client.ainspect_raw(**request), self._timeout)
        except Exception:
            return None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        state = scope.setdefault("state", {})
        state["sentinel"] = None
        path = request_path(scope)
        is_sampled = random.random() < self._sample_rate
        if is_sampled and not _matches(self._ignore_paths, path, scope):
            inspection = self._inspect(scope, path)
            if self._mode == "background":
                task = asyncio.create_task(inspection)
                self._background_tasks.add(task)
                task.add_done_callback(self._background_tasks.discard)
            else:
                state["sentinel"] = await inspection

        await self.app(scope, receive, send)
