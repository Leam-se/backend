import hashlib
import hmac
import logging
import os
import uuid
from datetime import datetime, timezone
from decimal import Decimal, ROUND_HALF_UP
from urllib.parse import urlparse

import stripe
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from pymongo.errors import DuplicateKeyError
from starlette.concurrency import run_in_threadpool

from lib.app_origin import frontend_origin
from lib.db import db
from lib.authz import require_member
from lib.api_key_auth import member_or_api_key
from lib.security import rate_limit


router = APIRouter(prefix="/xsm")
logger = logging.getLogger(__name__)


def now():
    return datetime.now(timezone.utc)


def key_hash(value: str):
    return hashlib.sha256(value.encode()).hexdigest()


def valid_https_url(value: str) -> bool:
    try:
        parsed = urlparse(value)
        return parsed.scheme == "https" and bool(parsed.hostname) and parsed.username is None and parsed.password is None
    except ValueError:
        return False


def public_payment(payment: dict) -> dict:
    internal_fields = {
        "_id", "idempotency_key_hash", "success_url", "cancel_url",
        "connected_account_id", "company_name", "stripe_payment_intent_id", "stripe_charge_id",
    }
    return {key: value for key, value in payment.items() if key not in internal_fields}


async def payment_access(request: Request) -> dict:
    return await member_or_api_key(
        request,
        collection="xsm_keys",
        prefix="xsm_sec_",
        key_type="secret",
    )


def check_payment_environment(user: dict, environment: str) -> None:
    key_environment = user.get("api_key_environment")
    if user.get("api_key_authenticated") and key_environment != environment:
        raise HTTPException(403, "API key inválida para este ambiente")


def stripe_live_ready() -> None:
    from payments import stripe_ready

    stripe_ready()
    if not (os.environ.get("STRIPE_SECRET_KEY") or "").startswith(("sk_live_", "rk_live_")):
        raise HTTPException(503, "A chave Stripe de produção ainda não está configurada")


async def stripe_call(func, *args, **kwargs):
    try:
        return await run_in_threadpool(func, *args, **kwargs)
    except stripe.StripeError as exc:
        logger.error("Xesma Pagamento: Stripe request failed (%s)", type(exc).__name__)
        raise HTTPException(502, "O Stripe não confirmou a operação. Tente novamente.") from exc


async def stripe_brazilian_platform_ready() -> None:
    stripe_live_ready()
    platform = await stripe_call(stripe.Account.retrieve)
    if platform.get("country") != "BR":
        raise HTTPException(503, "A conta Stripe da plataforma precisa estar registrada no Brasil")


async def brazilian_profile(user_id: str) -> dict:
    profile = await db.profiles.find_one({"user_id": user_id}, {"_id": 0})
    if not profile:
        raise HTTPException(409, "Complete o cadastro da empresa antes de configurar repasses")
    if profile.get("country") != "BR":
        raise HTTPException(403, "Stripe Connect está disponível somente para empresas cadastradas no Brasil")
    return profile


@router.get("/connect/account")
async def connect_account_status(user=Depends(require_member)):
    profile = await db.profiles.find_one({"user_id": user["user_id"]}, {"_id": 0, "country": 1})
    country = (profile or {}).get("country")
    if country != "BR":
        return {"available": False, "country": country, "status": "unsupported"}
    record = await db.xsm_connect_accounts.find_one({"account": user["user_id"]}, {"_id": 0})
    if not record:
        return {"available": True, "country": country, "status": "not_connected",
                "details_submitted": False, "payouts_enabled": False, "requirements_due": []}

    await stripe_brazilian_platform_ready()
    account = await stripe_call(stripe.Account.retrieve, record["stripe_account_id"])
    requirements = account.get("requirements") or {}
    capabilities = account.get("capabilities") or {}
    return {
        "available": True,
        "country": country,
        "status": "connected" if capabilities.get("transfers") == "active" and account.get("payouts_enabled") else "pending",
        "details_submitted": bool(account.get("details_submitted")),
        "payouts_enabled": bool(account.get("payouts_enabled")),
        "transfers_enabled": capabilities.get("transfers") == "active",
        "requirements_due": requirements.get("currently_due") or [],
    }


@router.post("/connect/onboarding-link")
async def connect_onboarding_link(user=Depends(require_member)):
    profile = await brazilian_profile(user["user_id"])
    await stripe_brazilian_platform_ready()
    record = await db.xsm_connect_accounts.find_one({"account": user["user_id"]}, {"_id": 0})
    if not record:
        account = await stripe_call(
            stripe.Account.create,
            type="express",
            country="BR",
            email=user.get("email"),
            business_profile={"name": profile["company_name"]},
            capabilities={"transfers": {"requested": True}},
            metadata={"xesma_user_id": user["user_id"]},
            idempotency_key="xsm-connect-" + hashlib.sha256(user["user_id"].encode()).hexdigest(),
        )
        await db.xsm_connect_accounts.update_one(
            {"account": user["user_id"]},
            {"$setOnInsert": {
                "account": user["user_id"],
                "country": "BR",
                "stripe_account_id": account.id,
                "created_at": now(),
            }},
            upsert=True,
        )
        record = await db.xsm_connect_accounts.find_one({"account": user["user_id"]}, {"_id": 0})

    origin = f"{frontend_origin()}/app/payments_api/repasses"
    link = await stripe_call(
        stripe.AccountLink.create,
        account=record["stripe_account_id"],
        refresh_url=f"{origin}?xsm_connect=refresh",
        return_url=f"{origin}?xsm_connect=return",
        type="account_onboarding",
    )
    return {"url": link.url}


@router.get("/usage")
async def usage(environment: str = "test", user=Depends(payment_access)):
    check_payment_environment(user, environment)
    if environment == "live":
        pipeline = [
            {"$match": {"account": user["user_id"], "environment": "live", "status": "paid"}},
            {"$group": {
                "_id": None,
                "transactions": {"$sum": 1},
                "amount_collected": {"$sum": "$xesma_fee_cents"},
                "stripe_fees": {"$sum": "$stripe_fee_cents"},
            }},
        ]
        rows = await db.xsm_payments.aggregate(pipeline).to_list(1)
        row = rows[0] if rows else {}
        return {
            "environment": "live",
            "transactions": row.get("transactions", 0),
            "amount_due": 0,
            "amount_collected": row.get("amount_collected", 0) / 100,
            "stripe_fees": row.get("stripe_fees", 0) / 100,
        }
    row = await db.xsm_usage.find_one({"account": user["user_id"], "environment": environment})
    return {"environment": environment, "transactions": row["transactions"] if row else 0,
            "amount_due": row["amount_due"] if row else 0, "amount_collected": 0, "stripe_fees": 0}


class KeyIn(BaseModel):
    type: str = Field(pattern="^(public|secret)$")
    name: str = "Padrão"
    environment: str = Field(pattern="^(test|live)$")


@router.post("/keys")
async def create_key(body: KeyIn, user=Depends(require_member)):
    prefix = "xsm_pub_" if body.type == "public" else "xsm_sec_"
    raw = prefix + body.environment + "_" + uuid.uuid4().hex
    key = {"id": "xkey_" + uuid.uuid4().hex[:12], "account": user["user_id"], "environment": body.environment,
           "type": body.type, "name": body.name, "hash": key_hash(raw),
           "prefix": raw[:16], "masked": raw[:10] + "..." + raw[-4:], "revoked": False,
           "created_at": now(), "last_used_at": None}
    await db.xsm_keys.insert_one(key)
    key.pop("_id", None)
    key.pop("hash", None)
    return {**key, "key": raw}


@router.get("/keys")
async def list_keys(environment: str = "test", user=Depends(require_member)):
    rows = await db.xsm_keys.find({"account": user["user_id"], "environment": environment},
                                  {"_id": 0, "hash": 0}).to_list(200)
    return rows


@router.delete("/keys/{item_id}")
async def revoke_key(item_id: str, user=Depends(require_member)):
    result = await db.xsm_keys.update_one({"id": item_id, "account": user["user_id"]},
                                          {"$set": {"revoked": True, "revoked_at": now()}})
    if not result.modified_count:
        raise HTTPException(404, "Chave não encontrada")
    return {"ok": True}


class PaymentIn(BaseModel):
    environment: str = Field(pattern="^(test|live)$")
    method: str = Field(pattern="^(pix|card|boleto)$")
    amount: Decimal = Field(gt=0, max_digits=12, decimal_places=2)
    currency: str = "BRL"
    api_key: str | None = None
    success_url: str | None = Field(default=None, max_length=2048)
    cancel_url: str | None = Field(default=None, max_length=2048)


@router.post("/payments", dependencies=[Depends(rate_limit(120, 60))])
async def create_payment(body: PaymentIn, request: Request, user=Depends(payment_access)):
    check_payment_environment(user, body.environment)
    if body.api_key:
        key = await db.xsm_keys.find_one({"hash": key_hash(body.api_key), "account": user["user_id"]})
        if not key or key["revoked"] or key["environment"] != body.environment:
            raise HTTPException(401, "Chave inválida para este ambiente")
    if body.environment == "live":
        if body.currency.upper() != "BRL":
            raise HTTPException(400, "Stripe Connect aceita repasses Xesma somente em BRL")
        if not body.success_url or not body.cancel_url:
            raise HTTPException(422, "Informe success_url e cancel_url HTTPS para o checkout")
        if not valid_https_url(body.success_url) or not valid_https_url(body.cancel_url):
            raise HTTPException(422, "As URLs de retorno do checkout devem usar HTTPS")
        idempotency_key = (request.headers.get("idempotency-key") or "").strip()
        if not idempotency_key or len(idempotency_key) > 255:
            raise HTTPException(400, "Envie um cabeçalho Idempotency-Key único para esta cobrança")
        profile = await brazilian_profile(user["user_id"])
        connected = await db.xsm_connect_accounts.find_one({"account": user["user_id"], "country": "BR"}, {"_id": 0})
        if not connected:
            raise HTTPException(409, "Conecte uma conta Stripe brasileira antes de criar cobranças")
        await stripe_brazilian_platform_ready()
        connected_account = await stripe_call(stripe.Account.retrieve, connected["stripe_account_id"])
        capabilities = connected_account.get("capabilities") or {}
        if not connected_account.get("details_submitted") or not connected_account.get("payouts_enabled") or capabilities.get("transfers") != "active":
            raise HTTPException(409, "Conclua a verificação Stripe Connect antes de criar cobranças")
        return await create_live_payment(body, user, profile, connected, idempotency_key)

    amount = float(body.amount)
    status = "paid" if body.environment == "test" else ("failed" if amount in (13.13, 13.14) else "created")
    payment = {"id": "pay_" + uuid.uuid4().hex[:12], "account": user["user_id"], "environment": body.environment,
               "method": body.method, "amount": round(amount, 2), "currency": body.currency,
               "status": status, "created_at": now()}
    await db.xsm_payments.insert_one(payment)
    if status == "paid":
        await settle_payment(payment)
    payment.pop("_id", None)
    return payment


async def create_live_payment(body: PaymentIn, user: dict, profile: dict, connected: dict, idempotency_key: str) -> dict:
    if not body.success_url or not body.cancel_url:
        raise HTTPException(422, "Informe success_url e cancel_url HTTPS para o checkout")
    amount_cents = int(body.amount * 100)
    idempotency_hash = hashlib.sha256(f'{user["user_id"]}:live:{idempotency_key}'.encode()).hexdigest()
    payment = await db.xsm_payments.find_one(
        {"account": user["user_id"], "environment": "live", "idempotency_key_hash": idempotency_hash},
        {"_id": 0},
    )
    if payment:
        if (payment.get("amount_cents") != amount_cents or payment.get("method") != body.method
                or payment.get("success_url") != body.success_url or payment.get("cancel_url") != body.cancel_url):
            raise HTTPException(409, "Idempotency-Key já foi usada com dados diferentes")
        if payment.get("checkout_url"):
            return public_payment(payment)
    else:
        payment = {
            "id": "pay_" + uuid.uuid4().hex[:12],
            "account": user["user_id"],
            "environment": "live",
            "method": body.method,
            "amount": amount_cents / 100,
            "amount_cents": amount_cents,
            "currency": "BRL",
            "status": "creating",
            "transfer_status": "pending",
            "connected_account_id": connected["stripe_account_id"],
            "idempotency_key_hash": idempotency_hash,
            "success_url": body.success_url,
            "cancel_url": body.cancel_url,
            "company_name": profile["company_name"],
            "created_at": now(),
        }
        try:
            await db.xsm_payments.insert_one(payment)
        except DuplicateKeyError:
            payment = await db.xsm_payments.find_one(
                {"account": user["user_id"], "environment": "live", "idempotency_key_hash": idempotency_hash},
                {"_id": 0},
            )
            if not payment:
                raise HTTPException(409, "Cobrança idempotente já está sendo processada")
            if (payment.get("amount_cents") != amount_cents or payment.get("method") != body.method
                    or payment.get("success_url") != body.success_url or payment.get("cancel_url") != body.cancel_url):
                raise HTTPException(409, "Idempotency-Key já foi usada com dados diferentes")
            if payment.get("checkout_url"):
                return public_payment(payment)

    metadata = {"kind": "xsm_payment", "payment_id": payment["id"], "account": user["user_id"]}
    parsed_success_url = urlparse(body.success_url)
    if "{CHECKOUT_SESSION_ID}" not in body.success_url:
        params = [part for part in parsed_success_url.query.split("&") if part and not part.startswith("session_id=")]
        params.append("session_id={CHECKOUT_SESSION_ID}")
        success_url = parsed_success_url._replace(query="&".join(params)).geturl()
    else:
        success_url = body.success_url
    stripe_idempotency_key = "xsm-payment-" + idempotency_hash
    try:
        session = await stripe_call(
            stripe.checkout.Session.create,
            mode="payment",
            payment_method_types=[body.method],
            line_items=[{
                "price_data": {
                    "currency": "brl",
                    "unit_amount": amount_cents,
                    "product_data": {"name": f"Pagamento para {profile['company_name']}"},
                },
                "quantity": 1,
            }],
            success_url=success_url,
            cancel_url=body.cancel_url,
            metadata=metadata,
            payment_intent_data={"transfer_group": payment["id"], "metadata": metadata},
            idempotency_key=stripe_idempotency_key,
        )
    except HTTPException:
        await db.xsm_payments.update_one(
            {"id": payment["id"]},
            {"$set": {"status": "failed", "transfer_status": "not_started", "updated_at": now()}},
        )
        raise
    await db.xsm_payments.update_one(
        {"id": payment["id"]},
        {"$set": {
            "status": "pending",
            "stripe_session_id": session.id,
            "checkout_url": session.url,
            "updated_at": now(),
        }},
    )
    return public_payment({**payment, "status": "pending", "stripe_session_id": session.id, "checkout_url": session.url})


async def settle_payment(payment: dict):
    fee = round(payment["amount"] * 0.0199 + 0.39, 2)
    await db.xsm_usage.update_one({"account": payment["account"], "environment": payment["environment"]},
                                  {"$inc": {"transactions": 1, "amount_due": fee}, "$set": {"updated_at": now()}},
                                  upsert=True)
    net = round(payment["amount"] - fee, 2)
    entries = [{"id": "led_" + uuid.uuid4().hex[:12], "account": payment["account"], "payment_id": payment["id"],
                "environment": payment["environment"], "accounting": "available", "debit": net, "credit": 0},
               {"id": "led_" + uuid.uuid4().hex[:12], "account": payment["account"], "payment_id": payment["id"],
                "environment": payment["environment"], "accounting": "fee", "debit": fee, "credit": net},
               {"id": "led_" + uuid.uuid4().hex[:12], "account": payment["account"], "payment_id": payment["id"],
                "environment": payment["environment"], "accounting": "gross", "debit": 0, "credit": payment["amount"]}]
    await db.xsm_ledger.insert_many(entries)
    await db.xsm_payments.update_one({"id": payment["id"]}, {"$set": {"status": "paid", "fee": fee}})


async def record_live_ledger_entry(payment: dict, name: str, accounting: str, debit: float, credit: float) -> None:
    entry_id = "led_" + hashlib.sha256(f'{payment["id"]}:{name}'.encode()).hexdigest()[:24]
    await db.xsm_ledger.update_one(
        {"id": entry_id},
        {"$setOnInsert": {
            "id": entry_id,
            "account": payment["account"],
            "payment_id": payment["id"],
            "environment": "live",
            "accounting": accounting,
            "debit": debit,
            "credit": credit,
            "created_at": now(),
        }},
        upsert=True,
    )


async def handle_stripe_checkout_event(event_type: str, session: dict) -> None:
    metadata = session.get("metadata") or {}
    if metadata.get("kind") != "xsm_payment":
        return
    payment = await db.xsm_payments.find_one(
        {"id": metadata.get("payment_id"), "account": metadata.get("account"), "environment": "live"},
        {"_id": 0},
    )
    if not payment:
        logger.error("Stripe XSM event references a missing payment")
        raise HTTPException(500, "Pagamento Xesma não encontrado para o evento Stripe")
    if payment.get("status") in {"failed", "expired", "refund_pending", "refunded", "partially_refunded"}:
        return

    if event_type in ("checkout.session.expired", "checkout.session.async_payment_failed"):
        await db.xsm_payments.update_one(
            {"id": payment["id"], "status": {"$nin": ["paid", "refunded"]}},
            {"$set": {"status": "failed", "transfer_status": "not_started", "updated_at": now()}},
        )
        return
    if event_type not in ("checkout.session.completed", "checkout.session.async_payment_succeeded"):
        return
    if event_type == "checkout.session.completed" and session.get("payment_status") != "paid":
        return
    if payment.get("transfer_id"):
        return

    payment_intent_id = session.get("payment_intent")
    if not payment_intent_id:
        logger.error("Stripe XSM session is missing its PaymentIntent")
        raise HTTPException(500, "Pagamento Stripe sem PaymentIntent")
    intent = await stripe_call(
        stripe.PaymentIntent.retrieve,
        payment_intent_id,
        expand=["latest_charge.balance_transaction"],
    )
    charge = intent.get("latest_charge")
    if isinstance(charge, str):
        charge = await stripe_call(stripe.Charge.retrieve, charge, expand=["balance_transaction"])
    if not charge:
        raise HTTPException(502, "O Stripe ainda não disponibilizou a cobrança")
    balance_transaction = charge.get("balance_transaction")
    if isinstance(balance_transaction, str):
        balance_transaction = await stripe_call(stripe.BalanceTransaction.retrieve, balance_transaction)
    if not balance_transaction or balance_transaction.get("fee") is None:
        raise HTTPException(502, "O Stripe ainda não disponibilizou a tarifa da cobrança")

    amount_cents = int(payment["amount_cents"])
    stripe_fee_cents = int(balance_transaction["fee"])
    xesma_fee_cents = int(
        (Decimal(amount_cents) * Decimal("0.0199") + Decimal(39)).quantize(Decimal("1"), rounding=ROUND_HALF_UP)
    )
    transfer_cents = amount_cents - stripe_fee_cents - xesma_fee_cents
    if transfer_cents <= 0:
        refund = await stripe_call(
            stripe.Refund.create,
            payment_intent=payment_intent_id,
            idempotency_key=f'xsm-refund-{payment["id"]}',
        )
        await db.xsm_payments.update_one(
            {"id": payment["id"]},
            {"$set": {
                "status": "refund_pending",
                "refund_id": refund.id,
                "refund_status": refund.status,
                "transfer_status": "blocked",
                "stripe_payment_intent_id": payment_intent_id,
                "updated_at": now(),
            }},
        )
        logger.error("Xesma payment %s was automatically refunded because fees exceed its amount", payment["id"])
        return

    charge_id = charge["id"]
    transfer = await stripe_call(
        stripe.Transfer.create,
        amount=transfer_cents,
        currency="brl",
        destination=payment["connected_account_id"],
        source_transaction=charge_id,
        transfer_group=payment["id"],
        metadata={"xesma_payment_id": payment["id"]},
        idempotency_key=f'xsm-transfer-{payment["id"]}',
    )

    gross = amount_cents / 100
    stripe_fee = stripe_fee_cents / 100
    xesma_fee = xesma_fee_cents / 100
    transfer_amount = transfer_cents / 100
    for name, accounting, debit, credit in (
        ("gross", "gross", 0, gross),
        ("stripe-fee", "stripe_fee", stripe_fee, 0),
        ("xesma-fee", "fee", xesma_fee, 0),
        ("payout-pending", "available", transfer_amount, 0),
        ("payout-sent", "available", 0, transfer_amount),
        ("payout-settled", "settled", transfer_amount, 0),
    ):
        await record_live_ledger_entry(payment, name, accounting, debit, credit)
    await db.xsm_payments.update_one(
        {"id": payment["id"]},
        {"$set": {
            "status": "paid",
            "stripe_payment_intent_id": payment_intent_id,
            "stripe_charge_id": charge_id,
            "stripe_fee_cents": stripe_fee_cents,
            "xesma_fee_cents": xesma_fee_cents,
            "transfer_cents": transfer_cents,
            "transfer_id": transfer.id,
            "transfer_status": "created",
            "paid_at": now(),
            "updated_at": now(),
        }},
    )


async def handle_stripe_refund_event(charge: dict) -> None:
    payment_intent_id = charge.get("payment_intent")
    if not payment_intent_id:
        return
    payment = await db.xsm_payments.find_one(
        {"stripe_payment_intent_id": payment_intent_id, "environment": "live"},
        {"_id": 0},
    )
    if not payment:
        return
    fully_refunded = bool(charge.get("refunded"))
    await db.xsm_payments.update_one(
        {"id": payment["id"]},
        {"$set": {
            "status": "refunded" if fully_refunded else "partially_refunded",
            "refund_status": "succeeded",
            "refunded_at": now(),
            "amount_refunded": charge.get("amount_refunded", 0) / 100,
            "transfer_status": "needs_review" if not fully_refunded else "reversed",
            "updated_at": now(),
        }},
    )
    if fully_refunded and payment.get("transfer_cents"):
        amount = payment["transfer_cents"] / 100
        await record_live_ledger_entry(payment, "refund-gross", "gross", payment["amount"], 0)
        await record_live_ledger_entry(payment, "refund-xesma-fee", "fee", 0, payment["xesma_fee_cents"] / 100)
        await record_live_ledger_entry(payment, "refund-payout", "settled", 0, amount)


@router.get("/payments")
async def list_payments(environment: str = "test", status: str = "", user=Depends(payment_access),
                        page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=100)):
    check_payment_environment(user, environment)
    query = {"account": user["user_id"], "environment": environment}
    if status:
        query["status"] = status
    total = await db.xsm_payments.count_documents(query)
    items = await db.xsm_payments.find(query, {"_id": 0}).sort("created_at", -1).skip((page - 1) * page_size).limit(page_size).to_list(page_size)
    return {"total": total, "page": page, "items": [public_payment(item) for item in items]}


@router.post("/payments/{item_id}/refund", dependencies=[Depends(rate_limit(120, 60))])
async def refund_payment(item_id: str, user=Depends(payment_access)):
    payment = await db.xsm_payments.find_one({"id": item_id, "account": user["user_id"]}, {"_id": 0})
    if not payment:
        raise HTTPException(404, "Pagamento não encontrado")
    if payment.get("refund_id"):
        return public_payment(payment)
    if payment["status"] != "paid":
        raise HTTPException(409, "Somente pagamento pago pode ser reembolsado")
    check_payment_environment(user, payment["environment"])
    if payment["environment"] == "live":
        await stripe_brazilian_platform_ready()
        refund = await stripe_call(
            stripe.Refund.create,
            payment_intent=payment["stripe_payment_intent_id"],
            reverse_transfer=bool(payment.get("transfer_id")),
            idempotency_key=f'xsm-refund-{payment["id"]}',
        )
        status = "refunded" if refund.status == "succeeded" else "refund_pending"
        await db.xsm_payments.update_one(
            {"id": item_id},
            {"$set": {
                "status": status,
                "refund_id": refund.id,
                "refund_status": refund.status,
                "refunded_at": now() if status == "refunded" else None,
                "updated_at": now(),
            }},
        )
        return public_payment({**payment, "status": status, "refund_status": refund.status, "refund_id": refund.id})
    await db.xsm_payments.update_one({"id": item_id}, {"$set": {"status": "refunded", "refunded_at": now()}})
    return public_payment({**payment, "status": "refunded"})


@router.get("/ledger")
async def ledger(environment: str = "test", user=Depends(payment_access)):
    check_payment_environment(user, environment)
    items = await db.xsm_ledger.find({"account": user["user_id"], "environment": environment}, {"_id": 0}).sort("created_at", -1).to_list(1000)
    available = sum(r["debit"] - r["credit"] for r in items if r["accounting"] == "available")
    settled = (sum(r["debit"] - r["credit"] for r in items if r["accounting"] == "settled")
               if environment == "live" else sum(r["debit"] for r in items))
    return {"available": available, "blocked": 0, "settled": settled, "items": items}


class WebhookIn(BaseModel):
    url: str
    events: list[str]
    environment: str = Field(pattern="^(test|live)$")


@router.post("/webhooks", dependencies=[Depends(rate_limit(120, 60))])
async def webhook_create(body: WebhookIn, user=Depends(payment_access)):
    check_payment_environment(user, body.environment)
    if not body.url.startswith("https://"):
        raise HTTPException(400, "A URL do webhook deve usar HTTPS")
    secret = "whsec_" + uuid.uuid4().hex
    row = {"id": "wh_" + uuid.uuid4().hex[:12], "account": user["user_id"], "environment": body.environment,
           "url": body.url, "events": body.events, "secret": secret, "created_at": now()}
    await db.xsm_webhooks.insert_one(row)
    row.pop("_id", None)
    return row


@router.get("/webhooks")
async def webhook_list(environment: str = "test", user=Depends(payment_access)):
    check_payment_environment(user, environment)
    rows = await db.xsm_webhooks.find({"account": user["user_id"], "environment": environment},
                                      {"_id": 0, "secret": 0}).to_list(200)
    return rows
