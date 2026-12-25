from __future__ import annotations

import json

import respx
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx import Response

from fingerprintiq.sentinel import Sentinel, SentinelAgent
from fingerprintiq.sentinel.asgi import SentinelASGIMiddleware
from fingerprintiq.sentinel.fastapi import SentinelMiddleware

ENDPOINT = "https://fingerprintiq.com/v1/sentinel/inspect"
API_RESPONSE = {
    "callerType": "AI_AGENT",
    "callerConfidence": 0.85,
    "agent": {
        "name": "Google-Agent",
        "operator": "Google",
        "purpose": "user_action",
        "verified": True,
        "verification": "signature",
        "contradicted": False,
        "reason": None,
    },
}


def _inspect(url: str = "https://my.api/data", ip: str | None = None, **headers: str) -> dict:
    route = respx.post(ENDPOINT).mock(return_value=Response(200, json=API_RESPONSE))
    with Sentinel(api_key="fiq_live_test") as sentinel:
        sentinel.inspect_raw(
            method="GET",
            url=url,
            headers={k.replace("_", "-"): v for k, v in headers.items()},
            ip=ip,
        )
    return json.loads(route.calls.last.request.content)


@respx.mock
def test_path_is_masked_except_for_a_signature_that_covers_it():
    url = "https://my.api/api/auth/reset-password/9f8a7b6c5d4e3f2a1b0c"
    masked = "/api/auth/reset-password/[redacted]"
    assert _inspect(url)["path"] == masked
    assert _inspect(url, Signature_Input='s=("@authority")')["path"] == masked
    signed = _inspect(url, Signature_Input='s=("@authority" "@path")')
    assert signed["path"] == "/api/auth/reset-password/9f8a7b6c5d4e3f2a1b0c"


@respx.mock
def test_secret_header_values_never_leave_the_process():
    body = _inspect(
        Cookie="session=s3cret",
        Authorization="Bearer s3cret",
        X_Api_Key="s3cret",
        X_Custom="s3cret",
        User_Agent="curl/8.0",
    )
    assert "s3cret" not in json.dumps(body)
    assert body["headers"] == {
        "cookie": "[redacted]",
        "authorization": "[redacted]",
        "x-api-key": "[redacted]",
        "x-custom": "[redacted]",
        "user-agent": "curl/8.0",
    }
    assert body["userAgent"] == "curl/8.0"
    assert "authority" not in body
    assert "ip" not in body


@respx.mock
def test_signed_request_forwards_components_but_not_the_query():
    body = _inspect(
        url="https://my.api/data?token=s3cret",
        ip="203.0.113.7",
        Signature="sig1=:YQ==:",
        Signature_Input='sig1=("@authority");tag="web-bot-auth"',
        Signature_Agent='sig1="https://agent.bot.goog"',
    )
    assert "s3cret" not in json.dumps(body)
    assert body["authority"] == "my.api"
    assert body["scheme"] == "https"
    assert body["hasQuery"] is True
    assert body["ip"] == "203.0.113.7"
    assert body["headers"]["signature"] == "sig1=:YQ==:"


@respx.mock
def test_result_exposes_agent_and_confidence():
    respx.post(ENDPOINT).mock(return_value=Response(200, json=API_RESPONSE))
    with Sentinel(api_key="fiq_live_test") as sentinel:
        result = sentinel.inspect_raw(method="GET", url="https://my.api/", headers={})
    # The API has always called this callerConfidence; 0.2.0 read "confidence" and got 0.
    assert result.confidence == 0.85
    assert result.agent == SentinelAgent(
        name="Google-Agent",
        operator="Google",
        purpose="user_action",
        verified=True,
        verification="signature",
        contradicted=False,
        reason=None,
    )


@respx.mock
def test_agent_carries_identity_and_evidence():
    evidence = {
        "userAgent": "Claude-Agent",
        "signature": None,
        "ip": {"result": "ruled_out", "source": "https://claude.com/.well-known/sail"},
    }
    added = {"identity": "contradicted", "summary": "Says it is.", "evidence": evidence}
    response = {**API_RESPONSE, "agent": {**API_RESPONSE["agent"], **added}}
    respx.post(ENDPOINT).mock(return_value=Response(200, json=response))
    with Sentinel(api_key="fiq_live_test") as sentinel:
        agent = sentinel.inspect_raw(method="GET", url="https://my.api/", headers={}).agent
    assert agent.identity == "contradicted"
    assert agent.summary == "Says it is."
    assert agent.evidence == evidence


@respx.mock
def test_older_api_response_without_agent():
    respx.post(ENDPOINT).mock(return_value=Response(200, json={"callerType": "UNKNOWN"}))
    with Sentinel(api_key="fiq_live_test") as sentinel:
        assert sentinel.inspect_raw(method="GET", url="https://my.api/", headers={}).agent is None


@respx.mock
def test_middlewares_send_raw_path_repeated_headers_and_client_ip():
    route = respx.post(ENDPOINT).mock(return_value=Response(200, json=API_RESPONSE))
    options = {
        "api_key": "fiq_live_test",
        "mode": "blocking",
        "client_ip": lambda scope: "203.0.113.7",
        "authority": "public.example.com",
    }
    fastapi_app = FastAPI()
    fastapi_app.add_middleware(SentinelMiddleware, **options)
    for app in (fastapi_app, SentinelASGIMiddleware(FastAPI(), **options)):
        TestClient(app).get(
            "/a%20b?token=s3cret",
            headers=[
                ("x-forwarded-for", "198.51.100.1"),
                ("x-forwarded-for", "10.0.0.1"),
                ("signature-input", "sig1=()"),
                ("cookie", "s3cret"),
            ],
        )
        body = json.loads(route.calls.last.request.content)
        assert "s3cret" not in json.dumps(body)
        assert body["path"] == "/a%20b"
        assert body["headers"]["x-forwarded-for"] == "198.51.100.1, 10.0.0.1"
        assert body["ip"] == "203.0.113.7"
        assert body["authority"] == "public.example.com"
