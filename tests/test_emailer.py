import pytest
from fastapi import HTTPException

import emailer
from lib.email_provider import ProviderError


class FakeProvider:
    def __init__(self, error=None):
        self.error = error
        self.payload = None
        self.idempotency_key = None

    async def send(self, payload, idempotency_key):
        if self.error:
            raise self.error
        self.payload = payload
        self.idempotency_key = idempotency_key
        return "email_123"


@pytest.mark.asyncio
async def test_transactional_email_requires_resend_api_key(monkeypatch):
    monkeypatch.delenv("RESEND_API_KEY", raising=False)
    monkeypatch.setenv("RESEND_FROM_EMAIL", "no-reply@xesma.com")

    with pytest.raises(HTTPException) as exc:
        await emailer.send_email(
            to=["person@example.com"],
            subject="Confirme seu e-mail",
            html="<p>Seu código é 123456</p>",
        )

    assert exc.value.status_code == 503
    assert "RESEND_API_KEY" in exc.value.detail


@pytest.mark.asyncio
async def test_transactional_email_uses_resend_sender_and_key(monkeypatch):
    provider = FakeProvider()
    monkeypatch.setenv("RESEND_API_KEY", "re_test_key")
    monkeypatch.delenv("RESEND_FROM_EMAIL", raising=False)
    monkeypatch.setenv("EMAIL_FROM", "noreply@xesma.com")
    monkeypatch.setenv("EMAIL_FROM_NAME", "xesma")
    monkeypatch.setattr(emailer, "get_provider", lambda: provider)

    result = await emailer.send_email(
        to=["person@example.com"],
        subject="Confirme seu e-mail",
        html="<p>Seu código é 123456</p>",
    )

    assert result == "email_123"
    assert provider.payload["from"] == "xesma <noreply@xesma.com>"
    assert provider.payload["to"] == ["person@example.com"]
    assert isinstance(provider.idempotency_key, str)
    assert provider.idempotency_key


@pytest.mark.asyncio
async def test_transactional_email_requires_a_verified_sender(monkeypatch):
    monkeypatch.setenv("RESEND_API_KEY", "re_test_key")
    monkeypatch.delenv("RESEND_FROM_EMAIL", raising=False)
    monkeypatch.delenv("EMAIL_FROM", raising=False)

    with pytest.raises(HTTPException) as exc:
        await emailer.send_email(
            to=["person@example.com"],
            subject="Confirme seu e-mail",
            html="<p>Seu código é 123456</p>",
        )

    assert exc.value.status_code == 503
    assert "EMAIL_FROM" in exc.value.detail


@pytest.mark.asyncio
async def test_transactional_email_reports_resend_configuration_rejection(monkeypatch):
    provider = FakeProvider(error=ProviderError(403, "sender not verified"))
    monkeypatch.setenv("RESEND_API_KEY", "re_test_key")
    monkeypatch.setenv("RESEND_FROM_EMAIL", "no-reply@xesma.com")
    monkeypatch.setattr(emailer, "get_provider", lambda: provider)

    with pytest.raises(HTTPException) as exc:
        await emailer.send_email(
            to=["person@example.com"],
            subject="Confirme seu e-mail",
            html="<p>Seu código é 123456</p>",
        )

    assert exc.value.status_code == 503
    assert "remetente" in exc.value.detail
