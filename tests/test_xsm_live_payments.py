from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from starlette.requests import Request

import routers.xsm as xsm


class FakeCollection:
    def __init__(self, row=None):
        self.row = row
        self.updates = []

    async def find_one(self, query, projection=None):
        if self.row and all(self.row.get(key) == value for key, value in query.items()):
            return self.row.copy()
        return None

    async def update_one(self, query, update, upsert=False):
        self.updates.append((query, update, upsert))
        if self.row and all(self.row.get(key) == value for key, value in query.items()):
            self.row.update(update.get("$set", {}))
        elif upsert:
            self.row = update.get("$setOnInsert", {}).copy()

    async def insert_one(self, row):
        self.row = row.copy()


class FakePaymentStore:
    def __init__(self):
        self.rows = []

    async def find_one(self, query, projection=None):
        return next(
            (
                row.copy()
                for row in self.rows
                if all(row.get(key) == value for key, value in query.items())
            ),
            None,
        )

    async def insert_one(self, row):
        self.rows.append(row.copy())

    async def update_one(self, query, update, upsert=False):
        row = next(
            (
                r
                for r in self.rows
                if all(r.get(key) == value for key, value in query.items())
            ),
            None,
        )
        if row:
            row.update(update.get("$set", {}))


class FakeLedger(FakeCollection):
    def __init__(self):
        super().__init__()
        self.rows = {}

    async def update_one(self, query, update, upsert=False):
        self.rows.setdefault(query["id"], update["$setOnInsert"])


class FakeDatabase:
    def __init__(self, **collections):
        self.__dict__.update(collections)


def api_request(idempotency_key="request_1"):
    headers = []
    if idempotency_key:
        headers.append((b"idempotency-key", idempotency_key.encode()))
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/xsm/payments",
            "headers": headers,
            "query_string": b"",
            "server": ("testserver", 80),
            "client": ("127.0.0.1", 12345),
            "scheme": "https",
        }
    )


@pytest.mark.asyncio
async def test_angolan_business_is_blocked_from_stripe_connect(monkeypatch):
    monkeypatch.setattr(
        xsm,
        "db",
        FakeDatabase(
            profiles=FakeCollection({"user_id": "acct_1", "country": "AO"}),
        ),
    )
    monkeypatch.setattr(
        xsm, "stripe_live_ready", lambda: pytest.fail("Stripe must not be called")
    )

    with pytest.raises(HTTPException) as error:
        await xsm.connect_onboarding_link({"user_id": "acct_1"})

    assert error.value.status_code == 403


@pytest.mark.asyncio
async def test_brazilian_account_uses_stripe_express_onboarding(monkeypatch):
    accounts = FakeCollection()
    create_args = {}
    monkeypatch.setattr(
        xsm,
        "db",
        FakeDatabase(
            profiles=FakeCollection(
                {"user_id": "acct_1", "country": "BR", "company_name": "Loja Brasil"}
            ),
            xsm_connect_accounts=accounts,
        ),
    )
    monkeypatch.setattr(xsm, "stripe_live_ready", lambda: None)

    async def create_account(*args, **kwargs):
        create_args.update(kwargs)
        return SimpleNamespace(id="acct_stripe_1")

    async def create_account_link(*args, **kwargs):
        return SimpleNamespace(url="https://connect.stripe.com/onboarding")

    async def retrieve_platform(*args, **kwargs):
        return {"country": "BR"}

    monkeypatch.setattr(
        xsm,
        "stripe",
        SimpleNamespace(
            Account=SimpleNamespace(create=create_account, retrieve=retrieve_platform),
            AccountLink=SimpleNamespace(create=create_account_link),
        ),
    )

    async def stripe_call(func, *args, **kwargs):
        return await func(*args, **kwargs)

    monkeypatch.setattr(xsm, "stripe_call", stripe_call)
    result = await xsm.connect_onboarding_link(
        {"user_id": "acct_1", "email": "owner@example.com"}
    )

    assert result["url"] == "https://connect.stripe.com/onboarding"
    assert create_args["type"] == "express"
    assert create_args["country"] == "BR"
    assert create_args["capabilities"] == {"transfers": {"requested": True}}
    assert accounts.row["stripe_account_id"] == "acct_stripe_1"


@pytest.mark.asyncio
async def test_live_payment_requires_idempotency_key():
    with pytest.raises(HTTPException) as error:
        await xsm.create_payment(
            xsm.PaymentIn(
                environment="live",
                method="pix",
                amount=100,
                success_url="https://store.example/success",
                cancel_url="https://store.example/cancel",
            ),
            api_request(idempotency_key=""),
            {"user_id": "acct_1"},
        )

    assert error.value.status_code == 400
    assert "Idempotency-Key" in error.value.detail


@pytest.mark.asyncio
async def test_live_payment_rejects_non_brazilian_business(monkeypatch):
    monkeypatch.setattr(
        xsm,
        "db",
        FakeDatabase(
            profiles=FakeCollection({"user_id": "acct_1", "country": "AO"}),
        ),
    )

    with pytest.raises(HTTPException) as error:
        await xsm.create_payment(
            xsm.PaymentIn(
                environment="live",
                method="pix",
                amount=100,
                success_url="https://store.example/success",
                cancel_url="https://store.example/cancel",
            ),
            api_request(),
            {"user_id": "acct_1"},
        )

    assert error.value.status_code == 403


@pytest.mark.asyncio
async def test_brazilian_live_checkout_is_idempotent_and_returns_stripe_url(
    monkeypatch,
):
    payments = FakePaymentStore()
    stripe_calls = []
    monkeypatch.setattr(
        xsm,
        "db",
        FakeDatabase(
            profiles=FakeCollection(
                {"user_id": "acct_1", "country": "BR", "company_name": "Loja Brasil"}
            ),
            xsm_connect_accounts=FakeCollection(
                {
                    "account": "acct_1",
                    "country": "BR",
                    "stripe_account_id": "acct_stripe_1",
                }
            ),
            xsm_payments=payments,
            xsm_keys=FakeCollection(),
        ),
    )
    monkeypatch.setattr(xsm, "stripe_live_ready", lambda: None)

    async def retrieve_account(*args, **kwargs):
        return {
            "country": "BR",
            "details_submitted": True,
            "payouts_enabled": True,
            "capabilities": {"transfers": "active"},
        }

    async def create_session(*args, **kwargs):
        stripe_calls.append(kwargs)
        return SimpleNamespace(id="cs_1", url="https://checkout.stripe.com/session")

    monkeypatch.setattr(
        xsm,
        "stripe",
        SimpleNamespace(
            Account=SimpleNamespace(retrieve=retrieve_account),
            checkout=SimpleNamespace(Session=SimpleNamespace(create=create_session)),
        ),
    )

    async def stripe_call(func, *args, **kwargs):
        return await func(*args, **kwargs)

    monkeypatch.setattr(xsm, "stripe_call", stripe_call)
    body = xsm.PaymentIn(
        environment="live",
        method="pix",
        amount=100,
        success_url="https://store.example/success",
        cancel_url="https://store.example/cancel",
    )
    request = api_request("order_123")
    user = {"user_id": "acct_1"}

    first = await xsm.create_payment(body, request, user)
    second = await xsm.create_payment(body, request, user)

    assert first["status"] == "pending"
    assert first["checkout_url"] == "https://checkout.stripe.com/session"
    assert second["id"] == first["id"]
    assert len(stripe_calls) == 1
    assert stripe_calls[0]["payment_intent_data"]["transfer_group"] == first["id"]
    assert stripe_calls[0]["success_url"].endswith("?session_id={CHECKOUT_SESSION_ID}")


@pytest.mark.asyncio
async def test_paid_checkout_deducts_both_fees_and_queues_source_transaction_transfer(
    monkeypatch,
):
    payment = {
        "id": "pay_1",
        "account": "acct_1",
        "environment": "live",
        "amount": 100,
        "amount_cents": 10000,
        "connected_account_id": "acct_stripe_1",
        "status": "pending",
    }
    payments = FakeCollection(payment)
    ledger = FakeLedger()
    monkeypatch.setattr(
        xsm, "db", FakeDatabase(xsm_payments=payments, xsm_ledger=ledger)
    )

    async def retrieve_intent(*args, **kwargs):
        return {"latest_charge": {"id": "ch_1", "balance_transaction": {"fee": 320}}}

    transfer_args = {}

    async def create_transfer(*args, **kwargs):
        transfer_args.update(kwargs)
        return SimpleNamespace(id="tr_1")

    monkeypatch.setattr(
        xsm,
        "stripe",
        SimpleNamespace(
            PaymentIntent=SimpleNamespace(retrieve=retrieve_intent),
            Transfer=SimpleNamespace(create=create_transfer),
        ),
    )

    async def stripe_call(func, *args, **kwargs):
        return await func(*args, **kwargs)

    monkeypatch.setattr(xsm, "stripe_call", stripe_call)
    await xsm.handle_stripe_checkout_event(
        "checkout.session.completed",
        {
            "payment_status": "paid",
            "payment_intent": "pi_1",
            "metadata": {
                "kind": "xsm_payment",
                "payment_id": "pay_1",
                "account": "acct_1",
            },
        },
    )

    assert transfer_args["amount"] == 9442
    assert transfer_args["destination"] == "acct_stripe_1"
    assert transfer_args["source_transaction"] == "ch_1"
    assert payment["status"] == "paid"
    assert payment["stripe_fee_cents"] == 320
    assert payment["xesma_fee_cents"] == 238
    assert payment["transfer_id"] == "tr_1"
    assert len(ledger.rows) == 6


@pytest.mark.asyncio
async def test_live_refund_uses_stripe_and_reverses_the_connected_transfer(monkeypatch):
    payments = FakeCollection(
        {
            "id": "pay_1",
            "account": "acct_1",
            "environment": "live",
            "status": "paid",
            "stripe_payment_intent_id": "pi_1",
            "transfer_id": "tr_1",
        }
    )
    monkeypatch.setattr(xsm, "db", FakeDatabase(xsm_payments=payments))
    monkeypatch.setattr(xsm, "stripe_live_ready", lambda: None)
    refund_args = {}

    async def create_refund(*args, **kwargs):
        refund_args.update(kwargs)
        return SimpleNamespace(id="re_1", status="succeeded")

    async def retrieve_platform(*args, **kwargs):
        return {"country": "BR"}

    monkeypatch.setattr(
        xsm,
        "stripe",
        SimpleNamespace(
            Account=SimpleNamespace(retrieve=retrieve_platform),
            Refund=SimpleNamespace(create=create_refund),
        ),
    )

    async def stripe_call(func, *args, **kwargs):
        return await func(*args, **kwargs)

    monkeypatch.setattr(xsm, "stripe_call", stripe_call)
    result = await xsm.refund_payment("pay_1", {"user_id": "acct_1"})

    assert refund_args["payment_intent"] == "pi_1"
    assert refund_args["reverse_transfer"] is True
    assert result["status"] == "refunded"
    assert payments.row["refund_id"] == "re_1"
