"""Transactional email sent by xesma itself through the configured Resend account."""

import logging
import os
import secrets

from fastapi import HTTPException

from email_guard import _assert_safe_email
from lib.email_provider import ProviderError, get_provider

logger = logging.getLogger(__name__)
EMAIL_FROM_NAME = (os.environ.get("EMAIL_FROM_NAME") or "xesma").strip()


async def send_email(
    *, to: list[str], subject: str, html: str, idempotency_key: str | None = None
) -> str:
    """Send one email; `html` comes from a server-side template (G4). Returns the provider id."""
    _assert_safe_email(subject, html)
    key = os.environ.get("RESEND_API_KEY", "").strip()
    if not key:
        raise HTTPException(503, "Configure RESEND_API_KEY no ambiente do backend")
    from_email = (
        os.environ.get("RESEND_FROM_EMAIL") or os.environ.get("EMAIL_FROM") or ""
    ).strip()
    if not from_email:
        raise HTTPException(
            503,
            "Configure EMAIL_FROM ou RESEND_FROM_EMAIL com um remetente verificado no Resend",
        )

    from_name = (os.environ.get("EMAIL_FROM_NAME") or EMAIL_FROM_NAME).strip()
    payload = {
        "from": f"{from_name} <{from_email}>",
        "to": to,
        "subject": subject,
        "html": html,
    }
    if email_reply_to := os.environ.get("RESEND_REPLY_TO", "").strip():
        payload["reply_to"] = email_reply_to

    try:
        provider = get_provider()
        return await provider.send(
            payload, idempotency_key or secrets.token_urlsafe(32)
        )
    except ProviderError as exc:
        if exc.status == 503:
            logger.error("Resend provider is not configured or available")
            raise HTTPException(
                503,
                "Configure EMAIL_PROVIDER=resend e verifique a disponibilidade do Resend",
            ) from exc
        if exc.status == 429:
            logger.warning("Resend rate limit reached for transactional email")
            raise HTTPException(
                503, "O envio de e-mails está temporariamente limitado"
            ) from exc
        if exc.status in (401, 403, 422):
            logger.error("Resend rejected a transactional email (HTTP %s)", exc.status)
            raise HTTPException(
                503,
                "Resend recusou a chave ou o remetente; verifique a configuração no Resend",
            ) from exc
        logger.error("Resend transactional email failed (HTTP %s)", exc.status)
        raise HTTPException(502, "Falha ao enviar o e-mail de confirmação") from exc
