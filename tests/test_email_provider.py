import json

import httpx
import pytest

from lib.email_provider import ProviderError, PostalProvider
from routers.email_public import postal_event


@pytest.mark.asyncio
async def test_postal_send_maps_payload_and_server_api_key():
    def handle(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/send/message"
        assert request.headers["X-Server-API-Key"] == "postal-server-key"
        body = json.loads(request.content)
        assert body["from"] == "sender@example.com"
        assert body["to"] == ["person@example.com"]
        assert body["html_body"] == "<p>Hello</p>"
        assert body["plain_body"] == "Hello"
        assert body["reply_to"] == "help@example.com"
        assert body["tag"] == "em_123"
        assert body["headers"]["X-Xesma-Email-ID"] == "em_123"
        return httpx.Response(200, json={"status": "success", "data": {"message_id": "postal-msg-1"}})

    provider = PostalProvider("https://postal.example", "postal-server-key", httpx.MockTransport(handle))
    message_id = await provider.send({
        "from": "sender@example.com",
        "to": ["person@example.com"],
        "subject": "Hello",
        "html": "<p>Hello</p>",
        "text": "Hello",
        "reply_to": "help@example.com",
    }, "em_123")

    assert message_id == "postal-msg-1"


@pytest.mark.asyncio
async def test_postal_http_200_api_error_is_not_reported_as_success():
    def handle(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={
            "status": "error",
            "data": {"code": "UnauthenticatedFromAddress", "message": "Sender not authorized"},
        })

    provider = PostalProvider("https://postal.example", "postal-server-key", httpx.MockTransport(handle))

    with pytest.raises(ProviderError, match="Sender not authorized") as exc:
        await provider.send({
            "from": "sender@example.com",
            "to": ["person@example.com"],
            "subject": "Hello",
            "text": "Hello",
        }, "em_123")

    assert exc.value.status == 422


@pytest.mark.asyncio
async def test_postal_network_failure_is_ambiguous_and_not_retried():
    def handle(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection dropped", request=request)

    provider = PostalProvider("https://postal.example", "postal-server-key", httpx.MockTransport(handle))

    with pytest.raises(ProviderError) as exc:
        await provider.send({
            "from": "sender@example.com",
            "to": ["person@example.com"],
            "subject": "Hello",
            "text": "Hello",
        }, "em_123")

    assert exc.value.ambiguous
    assert not exc.value.retryable


def test_postal_webhook_event_shapes_map_to_xesma_statuses():
    assert postal_event({"status": "Sent", "message": {"tag": "em_123"}}) == (
        "delivered", {"tag": "em_123"}, "email.delivered"
    )
    assert postal_event({
        "original_message": {"tag": "em_123", "to": "person@example.com"},
        "bounce": {"id": 2},
    }) == ("bounced", {"tag": "em_123", "to": "person@example.com"}, "email.bounced")
    assert postal_event({"url": "https://example.com", "message": {"tag": "em_123"}}) == (
        "clicked", {"tag": "em_123"}, "email.clicked"
    )
