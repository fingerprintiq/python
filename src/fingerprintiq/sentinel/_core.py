"""Framework-agnostic Sentinel client."""

from __future__ import annotations

import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from types import TracebackType
from typing import Literal, TypedDict, Union
from urllib.parse import urlparse

import httpx

from fingerprintiq._http import (
    DEFAULT_ENDPOINT,
    build_async_client,
    build_sync_client,
    error_text,
    raise_for_status,
    wrap_httpx_error,
)
from fingerprintiq.sentinel._paths import REDACTED, mask_path, signs_path

SENTINEL_PATH = "/v1/sentinel/inspect"
DEFAULT_SENTINEL_TIMEOUT = 1.0
SentinelMode = Literal["blocking", "background"]
JsonValue = Union[
    str,
    int,
    float,
    bool,
    None,
    list["JsonValue"],
    Mapping[str, "JsonValue"],
]
JsonObject = Mapping[str, JsonValue]

# The only header values that leave your server. Sentinel fingerprints which
# header names are present, so the rest are sent by name with "[redacted]".
SENT_VALUES = frozenset(
    {
        "user-agent",
        "host",
        # Caller network
        "cf-connecting-ip",
        "x-real-ip",
        "x-forwarded-for",
        "cf-ipcountry",
        "cf-ja4",
        # Web Bot Auth
        "signature",
        "signature-input",
        "signature-agent",
        "content-digest",
    }
)


class SentinelInspectBody(TypedDict, total=False):
    userAgent: str
    headers: dict[str, str]
    method: str
    path: str
    ip: str
    authority: str
    scheme: str
    hasQuery: bool
    aggregateOnly: bool
    rawSampleRate: float


_has_warned = False


def _warn_if_refused(response: httpx.Response) -> None:
    """Log once why our API refuses the key.

    Your requests go on without us, so it would only show as an empty dashboard.
    """
    global _has_warned
    if response.status_code not in (401, 403) or _has_warned:
        return
    _has_warned = True
    logging.getLogger("fingerprintiq").warning("Sentinel records nothing. %s", error_text(response))


def clamp_rate(value: float) -> float:
    return max(0.0, min(1.0, value))


def merge_headers(pairs: Iterable[tuple[str, str]]) -> dict[str, str]:
    """Join repeated headers with a comma instead of keeping only the last one."""
    merged: dict[str, str] = {}
    for name, value in pairs:
        key = name.lower()
        merged[key] = f"{merged[key]}, {value}" if key in merged else value
    return merged


def redact_headers(headers: Mapping[str, str]) -> dict[str, str]:
    return {
        name: value if name in SENT_VALUES else REDACTED
        for name, value in merge_headers(headers.items()).items()
    }


def _as_json_object(value: JsonValue | None) -> JsonObject:
    return value if isinstance(value, Mapping) else {}


def _as_float(value: JsonValue | None, default: float = 0.0) -> float:
    if isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            return default
    return default


@dataclass
class SentinelAgent:
    """The agent, crawler or client a request says it is."""

    name: str
    operator: str
    # training | search | user_action | preview | seo | ads | framework | sdk | cli.
    # None for a signed agent we have no record of.
    purpose: str | None
    # True only with proof. A user agent alone is never proof.
    verified: bool
    verification: str | None  # "signature" | "ip_range"
    # A signature or the operator's own address list disproves the claim.
    contradicted: bool
    # Why the agent is not verified. None when it is.
    reason: str | None
    # signed | ip_verified | declared | contradicted
    identity: str | None = None
    # `identity` and `reason` in one plain sentence.
    summary: str | None = None
    # What was checked: keys "userAgent", "signature" and "ip".
    evidence: Mapping[str, JsonValue] | None = None

    @classmethod
    def from_api(cls, data: JsonValue | None) -> SentinelAgent | None:
        if not isinstance(data, Mapping):
            return None

        def text(key: str) -> str | None:
            value = data.get(key)
            return value if isinstance(value, str) else None

        evidence = data.get("evidence")
        return cls(
            name=text("name") or "",
            operator=text("operator") or "",
            purpose=text("purpose"),
            verified=data.get("verified") is True,
            verification=text("verification"),
            contradicted=data.get("contradicted") is True,
            reason=text("reason"),
            identity=text("identity"),
            summary=text("summary"),
            evidence=evidence if isinstance(evidence, Mapping) else None,
        )


@dataclass
class SentinelResult:
    """Classification result for an API caller.

    Mirrors the JS `SentinelResult` type at `packages/server/src/types.ts`.
    """

    caller_type: str
    confidence: float
    reasons: list[str] = field(default_factory=list)
    metadata: JsonObject = field(default_factory=dict)
    raw: JsonObject = field(default_factory=dict)
    agent: SentinelAgent | None = None

    @classmethod
    def from_api(cls, data: JsonObject) -> SentinelResult:
        reasons_raw = data.get("reasons") or []
        reasons = [str(r) for r in reasons_raw] if isinstance(reasons_raw, list) else []
        return cls(
            caller_type=str(data.get("callerType", "unknown")),
            confidence=_as_float(data.get("callerConfidence", data.get("confidence"))),
            reasons=reasons,
            metadata=dict(_as_json_object(data.get("metadata"))),
            raw=dict(data),
            agent=SentinelAgent.from_api(data.get("agent")),
        )


class Sentinel:
    """Synchronous + asynchronous Sentinel client.

    Most users will install the FastAPI middleware instead of instantiating this
    directly. See `fingerprintiq.sentinel.fastapi.SentinelMiddleware`.

    `authority` is the public host callers use, such as "api.example.com". Set it
    when a proxy rewrites Host, or when your server accepts any Host: signed
    agents are checked against this value.

    `raw_sample_rate` is the share of requests we list one by one, from 0 to 1.
    The totals count all of them.
    """

    def __init__(
        self,
        *,
        api_key: str,
        endpoint: str = DEFAULT_ENDPOINT,
        timeout: float = DEFAULT_SENTINEL_TIMEOUT,
        authority: str | None = None,
        raw_sample_rate: float = 1.0,
    ) -> None:
        if not api_key:
            raise ValueError("api_key is required")
        self._api_key = api_key
        self._endpoint = endpoint
        self._timeout = timeout
        self._authority = authority
        self._raw_sample_rate = clamp_rate(raw_sample_rate)
        self._sync_client: httpx.Client | None = None
        self._async_client: httpx.AsyncClient | None = None

    def _get_sync(self) -> httpx.Client:
        if self._sync_client is None:
            self._sync_client = build_sync_client(
                self._api_key, endpoint=self._endpoint, timeout=self._timeout
            )
        return self._sync_client

    def _get_async(self) -> httpx.AsyncClient:
        if self._async_client is None:
            self._async_client = build_async_client(
                self._api_key, endpoint=self._endpoint, timeout=self._timeout
            )
        return self._async_client

    def _build_body(
        self,
        *,
        method: str,
        url: str,
        headers: Mapping[str, str],
        ip: str | None = None,
        aggregate_only: bool = False,
    ) -> SentinelInspectBody:
        parsed = urlparse(url)
        sent_headers = redact_headers(headers)
        path = parsed.path or "/"
        body: SentinelInspectBody = {
            "userAgent": sent_headers.get("user-agent", ""),
            "headers": sent_headers,
            "method": method.upper(),
            "path": path
            if signs_path(sent_headers.get("signature-input", ""))
            else mask_path(path),
            "aggregateOnly": aggregate_only,
            "rawSampleRate": self._raw_sample_rate,
        }
        if ip:
            body["ip"] = ip
        if "signature-input" in sent_headers:
            # What a signature can cover besides headers. The query string stays here.
            body["authority"] = self._authority or parsed.netloc
            body["scheme"] = parsed.scheme
            body["hasQuery"] = bool(parsed.query)
        return body

    def inspect_raw(
        self,
        *,
        method: str,
        url: str,
        headers: Mapping[str, str],
        ip: str | None = None,
        aggregate_only: bool = False,
    ) -> SentinelResult:
        """Classify one request, whatever its path is.

        `ip` is the caller's address, if you have it from a source callers cannot
        forge. IP-range verification of agents only runs when it is set.
        `aggregate_only` counts the request in the totals and does not list it.
        """
        client = self._get_sync()
        body = self._build_body(
            method=method, url=url, headers=headers, ip=ip, aggregate_only=aggregate_only
        )
        try:
            response = client.post(SENTINEL_PATH, json=body)
        except httpx.HTTPError as exc:
            raise wrap_httpx_error(exc) from exc
        _warn_if_refused(response)
        raise_for_status(response)
        return SentinelResult.from_api(response.json())

    async def ainspect_raw(
        self,
        *,
        method: str,
        url: str,
        headers: Mapping[str, str],
        ip: str | None = None,
        aggregate_only: bool = False,
    ) -> SentinelResult:
        client = self._get_async()
        body = self._build_body(
            method=method, url=url, headers=headers, ip=ip, aggregate_only=aggregate_only
        )
        try:
            response = await client.post(SENTINEL_PATH, json=body)
        except httpx.HTTPError as exc:
            raise wrap_httpx_error(exc) from exc
        _warn_if_refused(response)
        raise_for_status(response)
        return SentinelResult.from_api(response.json())

    def close(self) -> None:
        if self._sync_client is not None:
            self._sync_client.close()
            self._sync_client = None

    async def aclose(self) -> None:
        if self._async_client is not None:
            await self._async_client.aclose()
            self._async_client = None

    def __enter__(self) -> Sentinel:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()
