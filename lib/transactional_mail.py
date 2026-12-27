"""Persistent outbox for account welcome and paid-plan confirmation emails."""

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from html import escape

from fastapi import HTTPException
from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError, PyMongoError

from emailer import EMAIL_FROM_NAME, send_email
from lib.catalog import find_plan
from lib.db import db

logger = logging.getLogger(__name__)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _shell(title: str, body: str) -> str:
    return (
        '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
        'style="background:#0b0f14;padding:24px 0"><tr><td align="center">'
        '<table role="presentation" width="560" cellpadding="0" cellspacing="0" '
        'style="background:#11161d;border:1px solid #1f2a36;border-radius:12px;'
        'font-family:Arial,sans-serif;color:#e6edf3"><tr><td style="padding:28px 32px">'
        f'<p style="margin:0 0 6px;font-size:13px;letter-spacing:2px;color:#22d3ee">{escape(EMAIL_FROM_NAME.upper())}</p>'
        f'<h1 style="margin:0 0 16px;font-size:20px;color:#ffffff">{escape(title)}</h1>{body}'
        f'<p style="margin:20px 0 0;font-size:12px;line-height:18px;color:#6b7785">'
        f"Enviado por {escape(EMAIL_FROM_NAME)}. Nunca pedimos sua senha por e-mail.</p>"
        "</td></tr></table></td></tr></table>"
    )


async def _enqueue(email_id: str, to: str, subject: str, html: str) -> None:
    try:
        await db.transactional_emails.update_one(
            {"id": email_id},
            {
                "$setOnInsert": {
                    "id": email_id,
                    "to": to,
                    "subject": subject,
                    "html": html,
                    "status": "pending",
                    "attempts": 0,
                    "next_attempt_at": _now(),
                    "created_at": _now(),
                }
            },
            upsert=True,
        )
    except DuplicateKeyError:
        logger.info("Transactional email already queued: %s", email_id)


async def queue_welcome_email(user: dict) -> None:
    name = (user.get("name") or "").strip()
    greeting = f"Olá, {escape(name)}!" if name else "Olá!"
    body = (
        f'<p style="font-size:15px;line-height:24px">{greeting} Sua conta Xesma está pronta.</p>'
        '<p style="font-size:15px;line-height:24px">Acesse sua área para configurar seu perfil, '
        "explorar os recursos e acompanhar seu negócio em um só lugar.</p>"
        '<p style="margin:24px 0"><a href="https://xesma.com/app" '
        'style="background:#22d3ee;color:#000000;text-decoration:none;padding:12px 22px;'
        'border-radius:8px;font-weight:bold;font-size:15px">Acessar minha conta</a></p>'
    )
    await _enqueue(
        f"welcome:{user['id']}",
        user["email"],
        "Bem-vindo à Xesma",
        _shell("Sua conta está pronta", body),
    )


async def queue_payment_confirmation(tx: dict, session: dict) -> None:
    user = await db.users.find_one(
        {"id": tx["user_id"]}, {"_id": 0, "email": 1, "name": 1}
    )
    if not user or not user.get("email"):
        logger.error(
            "Cannot queue payment confirmation: user email missing for session %s",
            session["id"],
        )
        return

    plan = find_plan(tx["product"], tx["plan_id"])
    product_names = {
        "link_bio": "Link na Bio",
        "chatbot": "Atendimento Chatbot",
        "marketing": "Marketing Digital",
        "assinatura_docs": "Assinatura de Documentos",
        "rh": "RH",
    }
    product_name = product_names.get(
        tx["product"], tx["product"].replace("_", " ").title()
    )
    plan_name = plan["name"] if plan else tx["plan_id"]
    intervals = {"day": "Diário", "week": "Semanal", "month": "Mensal", "year": "Anual"}
    interval = intervals.get(tx["interval"], tx["interval"])
    paid = session.get("payment_status") == "paid"
    amount_cents = session.get("amount_total")
    if amount_cents is None:
        amount_cents = tx.get("amount_cents", 0)
    currency = (session.get("currency") or tx.get("currency") or "").upper()
    amount = (
        f"{currency} {amount_cents / 100:.2f}"
        if currency
        else f"{amount_cents / 100:.2f}"
    )
    name = (user.get("name") or "").strip()
    greeting = f"Olá, {escape(name)}!" if name else "Olá!"
    detail = (
        f'<p style="margin:8px 0">Valor confirmado: <strong>{escape(amount)}</strong></p>'
        if paid
        else '<p style="margin:8px 0">Esta ativação não gerou uma cobrança.</p>'
    )
    body = (
        f'<p style="font-size:15px;line-height:24px">{greeting} '
        f'{"Recebemos e confirmamos seu pagamento." if paid else "Seu plano foi ativado."}</p>'
        '<table role="presentation" cellpadding="0" cellspacing="0" '
        'style="margin:18px 0;padding:14px 18px;background:#0b0f14;border-radius:8px">'
        f"<tr><td><strong>{escape(product_name)} — {escape(plan_name)}</strong>"
        f'<p style="margin:8px 0">Período: {escape(interval)}</p>{detail}'
        f'<p style="margin:8px 0">Referência: {escape(session["id"])}</p></td></tr></table>'
        "<p>Acesse sua conta para acompanhar sua assinatura e os recursos liberados.</p>"
        '<p style="margin:24px 0"><a href="https://xesma.com/app" '
        'style="background:#22d3ee;color:#000000;text-decoration:none;padding:12px 22px;'
        'border-radius:8px;font-weight:bold;font-size:15px">Acessar minha conta</a></p>'
    )
    await _enqueue(
        f"payment:{session['id']}",
        user["email"],
        "Pagamento confirmado — Xesma" if paid else "Plano ativado — Xesma",
        _shell("Confirmação do plano", body),
    )


async def process_pending_emails(batch_size: int = 20) -> int:
    processed = 0
    stale_before = _now() - timedelta(minutes=5)
    for _ in range(batch_size):
        message = await db.transactional_emails.find_one_and_update(
            {
                "next_attempt_at": {"$lte": _now()},
                "$or": [
                    {"status": "pending"},
                    {"status": "sending", "locked_at": {"$lte": stale_before}},
                ],
            },
            {
                "$set": {"status": "sending", "locked_at": _now()},
                "$inc": {"attempts": 1},
            },
            sort=[("next_attempt_at", 1)],
            return_document=ReturnDocument.AFTER,
        )
        if not message:
            break
        try:
            await send_email(
                to=[message["to"]],
                subject=message["subject"],
                html=message["html"],
                idempotency_key=message["id"],
            )
        except (HTTPException, ValueError) as exc:
            attempts = message["attempts"]
            delay = min(3600, 15 * (2 ** min(attempts - 1, 8)))
            detail = exc.detail if isinstance(exc, HTTPException) else str(exc)
            await db.transactional_emails.update_one(
                {"id": message["id"], "status": "sending"},
                {
                    "$set": {
                        "status": "pending",
                        "next_attempt_at": _now() + timedelta(seconds=delay),
                        "last_error": str(detail)[:300],
                    },
                    "$unset": {"locked_at": ""},
                },
            )
            logger.exception(
                "Transactional email %s failed; retrying in %s seconds",
                message["id"],
                delay,
            )
        else:
            await db.transactional_emails.update_one(
                {"id": message["id"], "status": "sending"},
                {
                    "$set": {"status": "sent", "sent_at": _now()},
                    "$unset": {"locked_at": "", "last_error": ""},
                },
            )
        processed += 1
    return processed


async def transactional_email_worker() -> None:
    while True:
        try:
            await process_pending_emails()
        except asyncio.CancelledError:
            raise
        except PyMongoError:
            logger.exception("Transactional email queue iteration failed")
        await asyncio.sleep(3)
