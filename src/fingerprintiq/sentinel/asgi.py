"""Bare ASGI middleware for Sentinel — works with any ASGI framework.

Use the FastAPI-specific middleware from `fingerprintiq.sentinel.fastapi` when
possible; this variant exists for Litestar, raw Starlette, and custom ASGI apps.
"""

from __future__ import annotations

import asyncio
from collections.abc import MutableMapping
from typing import Any, Callable, Optional

from starlette.types import ASGIApp, Receive, Scope, Send

from fingerprintiq._http import DEFAULT_ENDPOINT
from fingerprintiq.sentinel._core import (
    DEFAULT_SENTINEL_TIMEOUT,
    Sentinel,
    SentinelMode,
    SentinelResult,
    merge_headers,
)

# Returns the caller's address from a source callers cannot forge, or None.
ClientIp = Callable[[MutableMapping[str, Any]], Optional[str]]


def read_client_ip(client_ip: ClientIp | None, scope: Scope) -> str | None:
    if client_ip is None:
        return None
    try:
        return client_ip(scope)
    except Exception:
        return None


def request_url(scope: Scope, headers: dict[str, str]) -> str:
    """The URL as sent. `scope["path"]` is percent-decoded, which breaks signatures."""
    raw_path: bytes = scope.get("raw_path") or b""
    path = raw_path.split(b"?")[0].decode("latin-1") or scope.get("path", "/")
    query: bytes = scope.get("query_string") or b""
    url = f"{scope.get('scheme', 'http')}://{headers.get('host', 'localhost')}{path}"
    return f"{url}?{query.decode('latin-1')}" if query else url


class SentinelASGIMiddleware:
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
    ) -> None:
        if mode not in ("blocking", "background"):
            raise ValueError("mode must be 'blocking' or 'background'")
        self.app = app
        self._client = Sentinel(
            api_key=api_key, endpoint=endpoint, timeout=timeout, authority=authority
        )
        self._mode = mode
        self._client_ip = client_ip
        self._background_tasks: set[asyncio.Task[SentinelResult | None]] = set()

    async def _inspect(
        self,
        *,
        method: str,
        url: str,
        headers: dict[str, str],
        ip: str | None,
    ) -> SentinelResult | None:
        try:
            return await self._client.ainspect_raw(method=method, url=url, headers=headers, ip=ip)
        except Exception:
            return None

    def _inspect_in_background(
        self,
        *,
        method: str,
        url: str,
        headers: dict[str, str],
        ip: str | None,
    ) -> None:
        task = asyncio.create_task(self._inspect(method=method, url=url, headers=headers, ip=ip))
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers_raw: list[tuple[bytes, bytes]] = scope.get("headers") or []
        headers = merge_headers((k.decode("latin-1"), v.decode("latin-1")) for k, v in headers_raw)

        method = scope.get("method", "GET")
        url = request_url(scope, headers)
        ip = read_client_ip(self._client_ip, scope)

        if self._mode == "background":
            result = None
            self._inspect_in_background(method=method, url=url, headers=headers, ip=ip)
        else:
            result = await self._inspect(method=method, url=url, headers=headers, ip=ip)

        state = scope.setdefault("state", {})
        state["sentinel"] = result

        await self.app(scope, receive, send)
