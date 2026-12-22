from __future__ import annotations

import pytest
import respx
from httpx import Response

from fingerprintiq import FingerprintIQ
from fingerprintiq.identify import IdentifyResult
from fingerprintiq._errors import APIError, RateLimitError

# Shape returned by src/api/visitors.ts
VISITOR_RESPONSE = {
    "visitorId": "iq_abc123",
    "visitCount": 4,
    "firstSeenAt": 1_710_000_000_000,
    "lastSeenAt": 1_713_000_000_000,
    "visits": [
        {"requestId": "req_2", "confidence": 0.97, "botProbability": 0.02},
        {"requestId": "req_1", "confidence": 0.5, "botProbability": 0.9},
    ],
    "paginationKey": None,
}


@respx.mock
def test_lookup_returns_parsed_result():
    route = respx.get("https://fingerprintiq.com/v1/visitors/iq_abc123").mock(
        return_value=Response(200, json=VISITOR_RESPONSE),
    )

    client = FingerprintIQ(api_key="fiq_secret_test")
    try:
        result = client.lookup(visitor_id="iq_abc123")
    finally:
        client.close()

    assert route.called
    assert result.visitor_id == "iq_abc123"
    assert result.confidence == 0.97
    assert result.bot_probability == 0.02
    assert result.visits_count == 4
    assert result.first_seen == 1_710_000_000_000
    assert route.calls.last.request.headers["authorization"] == "Bearer fiq_secret_test"


def test_visitor_without_visits_on_record():
    result = IdentifyResult.from_api({**VISITOR_RESPONSE, "visits": []})
    assert (result.confidence, result.bot_probability, result.visits_count) == (0.0, 0.0, 4)


@respx.mock
def test_lookup_raises_api_error_on_404():
    respx.get("https://fingerprintiq.com/v1/visitors/missing").mock(
        return_value=Response(404, text="not found"),
    )

    client = FingerprintIQ(api_key="fiq_secret_test")
    try:
        with pytest.raises(APIError) as exc_info:
            client.lookup(visitor_id="missing")
    finally:
        client.close()

    assert exc_info.value.status_code == 404


@respx.mock
def test_lookup_raises_rate_limit_with_retry_after():
    respx.get("https://fingerprintiq.com/v1/visitors/x").mock(
        return_value=Response(429, headers={"retry-after": "45"}, text="slow down"),
    )

    client = FingerprintIQ(api_key="fiq_secret_test")
    try:
        with pytest.raises(RateLimitError) as exc_info:
            client.lookup(visitor_id="x")
    finally:
        client.close()

    assert exc_info.value.retry_after == 45


@respx.mock
def test_client_works_as_context_manager():
    respx.get("https://fingerprintiq.com/v1/visitors/iq_abc123").mock(
        return_value=Response(200, json=VISITOR_RESPONSE),
    )

    with FingerprintIQ(api_key="fiq_secret_test") as client:
        result = client.lookup(visitor_id="iq_abc123")

    assert result.visitor_id == "iq_abc123"


@pytest.mark.asyncio
@respx.mock
async def test_async_lookup():
    respx.get("https://fingerprintiq.com/v1/visitors/iq_abc123").mock(
        return_value=Response(200, json=VISITOR_RESPONSE),
    )

    client = FingerprintIQ(api_key="fiq_secret_test")
    try:
        result = await client.alookup(visitor_id="iq_abc123")
    finally:
        await client.aclose()

    assert result.visitor_id == "iq_abc123"


def test_api_key_required():
    with pytest.raises(ValueError, match="api_key is required"):
        FingerprintIQ(api_key="")
