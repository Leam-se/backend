from copy import deepcopy
from datetime import datetime, timezone

import pytest
from fastapi import HTTPException

import lib.transactional_mail as transactional_mail


class FakeCollection:
    def __init__(self, rows=None):
        self.rows = rows or []

    async def find_one(self, query, projection=None):
        return next(
            (row for row in self.rows if row.get("id") == query.get("id")), None
        )

    async def update_one(self, query, update, upsert=False):
        row = next(
            (item for item in self.rows if item.get("id") == query.get("id")), None
        )
        if row is None:
            if not upsert:
                return
            row = deepcopy(update.get("$setOnInsert", {}))
            self.rows.append(row)
        else:
            row.update(deepcopy(update.get("$set", {})))
            for key in update.get("$unset", {}):
                row.pop(key, None)

    async def find_one_and_update(self, query, update, **kwargs):
        now = datetime.now(timezone.utc)
        row = next(
            (
                item
                for item in self.rows
                if item.get("status") == "pending" and item["next_attempt_at"] <= now
            ),
            None,
        )
        if row is None:
            return None
        row.update(deepcopy(update["$set"]))
        for key, amount in update["$inc"].items():
            row[key] = row.get(key, 0) + amount
        return deepcopy(row)


class FakeDatabase:
    def __init__(self, users=None, emails=None):
        self.users = users or FakeCollection()
        self.transactional_emails = emails or FakeCollection()


@pytest.mark.asyncio
async def test_welcome_message_is_queued_once_and_escapes_user_name(monkeypatch):
    emails = FakeCollection()
    monkeypatch.setattr(transactional_mail, "db", FakeDatabase(emails=emails))
    user = {"id": "usr_1", "email": "ana@example.com", "name": "<Ana>"}

    await transactional_mail.queue_welcome_email(user)
    await transactional_mail.queue_welcome_email(user)

    assert len(emails.rows) == 1
    assert emails.rows[0]["id"] == "welcome:usr_1"
    assert "&lt;Ana&gt;" in emails.rows[0]["html"]


@pytest.mark.asyncio
async def test_paid_plan_confirmation_uses_stripe_amount_and_plan_details(monkeypatch):
    emails = FakeCollection()
    users = FakeCollection([{"id": "usr_1", "email": "ana@example.com", "name": "Ana"}])
    monkeypatch.setattr(
        transactional_mail, "db", FakeDatabase(users=users, emails=emails)
    )
    tx = {
        "user_id": "usr_1",
        "product": "link_bio",
        "plan_id": "pro",
        "interval": "month",
        "amount_cents": 1000,
        "currency": "brl",
    }

    await transactional_mail.queue_payment_confirmation(
        tx,
        {
            "id": "cs_test_123",
            "payment_status": "paid",
            "amount_total": 1000,
            "currency": "brl",
        },
    )

    queued = emails.rows[0]
    assert queued["id"] == "payment:cs_test_123"
    assert queued["to"] == "ana@example.com"
    assert queued["subject"] == "Pagamento confirmado — Xesma"
    assert "BRL 10.00" in queued["html"]
    assert "Link na Bio PRO" in queued["html"]


@pytest.mark.asyncio
async def test_outbox_retries_failed_delivery_without_losing_message(monkeypatch):
    queued = {
        "id": "welcome:usr_1",
        "to": "ana@example.com",
        "subject": "Bem-vindo à Xesma",
        "html": "<p>Bem-vinda</p>",
        "status": "pending",
        "attempts": 0,
        "next_attempt_at": datetime.now(timezone.utc),
    }
    emails = FakeCollection([queued])
    monkeypatch.setattr(transactional_mail, "db", FakeDatabase(emails=emails))

    async def fail_send(**kwargs):
        raise HTTPException(502, "provider unavailable")

    monkeypatch.setattr(transactional_mail, "send_email", fail_send)

    await transactional_mail.process_pending_emails()

    assert queued["status"] == "pending"
    assert queued["attempts"] == 1
    assert queued["last_error"] == "provider unavailable"
    assert queued["next_attempt_at"] > datetime.now(timezone.utc)
