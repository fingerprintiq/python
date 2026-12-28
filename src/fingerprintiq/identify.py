"""Server-side visitor lookup client for the FingerprintIQ Identify product."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import TracebackType
from typing import Any
from urllib.parse import quote

import httpx

from fingerprintiq._http import (
    DEFAULT_ENDPOINT,
    DEFAULT_TIMEOUT,
    build_async_client,
    build_sync_client,
    raise_for_status,
    wrap_httpx_error,
)
from fingerprintiq._visits import (
    DEFAULT_MAX_AGE,
    DEFAULT_VISIT_TIMEOUT,
    PAUSE,
    TRIES,
    OnError,
    VisitCheck,
    decide,
    unavailable,
    use_request,
    without,
)


@dataclass
class IdentifyResult:
    """Result of a server-side visitor lookup.

    `confidence` and `bot_probability` come from the latest visit, and are 0
    when it has none on record. `ip_location` is not returned by the API and is
    always None. The full response, visit history included, is in `raw`.
    """

    visitor_id: str
    confidence: float
    bot_probability: float
    ip_location: Mapping[str, Any] | None = None
    first_seen: int | None = None
    last_seen: int | None = None
    visits_count: int | None = None
    raw: Mapping[str, Any] = field(default_factory=dict)

    @classmethod
    def from_api(cls, data: Mapping[str, Any]) -> IdentifyResult:
        """Build from `GET /v1/visitors/{id}`. Scores are those of the latest visit."""
        visits = data.get("visits") or []
        latest: Mapping[str, Any] = visits[0] if visits else {}
        return cls(
            visitor_id=str(data["visitorId"]),
            confidence=float(latest.get("confidence") or 0.0),
            bot_probability=float(latest.get("botProbability") or 0.0),
            first_seen=data.get("firstSeenAt"),
            last_seen=data.get("lastSeenAt"),
            visits_count=data.get("visitCount"),
            raw=dict(data),
        )


class FingerprintIQ:
    """Synchronous Identify client.

    Use this from Python backends to check a visit the browser SDK sent you, or to
    look up a visitor. It needs a secret key: public keys cannot read data. For
    async use, call `acheck_visit()` / `alookup()` / `aclose()` instead.

    Example:
        >>> client = FingerprintIQ(api_key="fiq_secret_...")
        >>> visitor = client.lookup(visitor_id="iq_abc123")
        >>> print(visitor.visitor_id, visitor.bot_probability)
        >>> client.close()

        # Or as a context manager:
        >>> with FingerprintIQ(api_key="fiq_secret_...") as client:
        ...     visitor = client.lookup(visitor_id="iq_abc123")
    """

    def __init__(
        self,
        *,
        api_key: str,
        endpoint: str = DEFAULT_ENDPOINT,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        if not api_key:
            raise ValueError("api_key is required")
        self._api_key = api_key
        self._endpoint = endpoint
        self._timeout = timeout
        self._sync_client: httpx.Client | None = None
        self._async_client: httpx.AsyncClient | None = None

    def _get_sync(self) -> httpx.Client:
        if self._sync_client is None:
            self._sync_client = build_sync_client(
                self._api_key,
                endpoint=self._endpoint,
                timeout=self._timeout,
            )
        return self._sync_client

    def _get_async(self) -> httpx.AsyncClient:
        if self._async_client is None:
            self._async_client = build_async_client(
                self._api_key,
                endpoint=self._endpoint,
                timeout=self._timeout,
            )
        return self._async_client

    def lookup(self, *, visitor_id: str) -> IdentifyResult:
        """Look up a visitor by ID synchronously."""
        client = self._get_sync()
        try:
            response = client.get(
                f"/v1/visitors/{quote(visitor_id, safe='')}",
                headers={"Authorization": f"Bearer {self._api_key}"},
            )
        except httpx.HTTPError as exc:
            raise wrap_httpx_error(exc) from exc
        raise_for_status(response)
        return IdentifyResult.from_api(response.json())

    async def alookup(self, *, visitor_id: str) -> IdentifyResult:
        """Look up a visitor by ID asynchronously."""
        client = self._get_async()
        try:
            response = await client.get(
                f"/v1/visitors/{quote(visitor_id, safe='')}",
                headers={"Authorization": f"Bearer {self._api_key}"},
            )
        except httpx.HTTPError as exc:
            raise wrap_httpx_error(exc) from exc
        raise_for_status(response)
        return IdentifyResult.from_api(response.json())

    def check_visit(
        self,
        request_id: object,
        *,
        use: str = "",
        max_age: float = DEFAULT_MAX_AGE,
        timeout: float = DEFAULT_VISIT_TIMEOUT,
        on_error: OnError | None = None,
    ) -> VisitCheck:
        """Check the `requestId` your page sent, before you act on it.

        Never raises, and never blocks anybody because of us: without an answer
        it asks for proof. `use` says what the visit is used for: one visit is
        good for one signup, and for one login. `max_age` is the oldest visit to
        accept and `timeout` the wait for each of 3 tries, both in seconds.
        `on_error` is told when we could not be asked, such as with a wrong key.
        Without it, the "fingerprintiq" logger is.

        Example:
            >>> check = client.check_visit(body["requestId"], use="signup")
            >>> if check.is_blocked:
            ...     abort(403)
        """
        if not isinstance(request_id, str) or not request_id:
            return without("missing")
        try:
            path, body = use_request(request_id, use)
            headers = {"Authorization": f"Bearer {self._api_key}"}
            tries = 0
            while True:
                tries += 1
                try:
                    response = self._get_sync().post(
                        path, json=body, headers=headers, timeout=timeout
                    )
                except httpx.TransportError as exc:
                    if tries == TRIES:
                        raise wrap_httpx_error(exc) from exc
                else:
                    check = decide(response, max_age=max_age, is_last_try=tries == TRIES)
                    if check is not None:
                        return check
                time.sleep(PAUSE)
        except Exception as exc:
            return unavailable(exc, on_error)

    async def acheck_visit(
        self,
        request_id: object,
        *,
        use: str = "",
        max_age: float = DEFAULT_MAX_AGE,
        timeout: float = DEFAULT_VISIT_TIMEOUT,
        on_error: OnError | None = None,
    ) -> VisitCheck:
        """`check_visit()` for async code."""
        if not isinstance(request_id, str) or not request_id:
            return without("missing")
        try:
            path, body = use_request(request_id, use)
            headers = {"Authorization": f"Bearer {self._api_key}"}
            tries = 0
            while True:
                tries += 1
                try:
                    response = await self._get_async().post(
                        path, json=body, headers=headers, timeout=timeout
                    )
                except httpx.TransportError as exc:
                    if tries == TRIES:
                        raise wrap_httpx_error(exc) from exc
                else:
                    check = decide(response, max_age=max_age, is_last_try=tries == TRIES)
                    if check is not None:
                        return check
                await asyncio.sleep(PAUSE)
        except Exception as exc:
            return unavailable(exc, on_error)

    def close(self) -> None:
        if self._sync_client is not None:
            self._sync_client.close()
            self._sync_client = None

    async def aclose(self) -> None:
        if self._async_client is not None:
            await self._async_client.aclose()
            self._async_client = None

    def __enter__(self) -> FingerprintIQ:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    async def __aenter__(self) -> FingerprintIQ:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()
