import hashlib
import hmac
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from lib.db import db
from lib.authz import require_member
from lib.api_key_auth import member_or_api_key
from lib.security import rate_limit


router = APIRouter(prefix="/xsm")


def now():
    return datetime.now(timezone.utc)


def key_hash(value: str):
    return hashlib.sha256(value.encode()).hexdigest()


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


@router.get("/usage")
async def usage(environment: str = "test", user=Depends(payment_access)):
    check_payment_environment(user, environment)
    row = await db.xsm_usage.find_one({"account": user["user_id"], "environment": environment})
    return {"environment": environment, "transactions": row["transactions"] if row else 0,
            "amount_due": row["amount_due"] if row else 0}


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
    amount: float = Field(gt=0)
    currency: str = "BRL"
    api_key: str | None = None


@router.post("/payments", dependencies=[Depends(rate_limit(120, 60))])
async def create_payment(body: PaymentIn, user=Depends(payment_access)):
    check_payment_environment(user, body.environment)
    if body.api_key:
        key = await db.xsm_keys.find_one({"hash": key_hash(body.api_key), "account": user["user_id"]})
        if not key or key["revoked"] or key["environment"] != body.environment:
            raise HTTPException(401, "Chave inválida para este ambiente")
    status = "paid" if body.environment == "test" else ("failed" if body.amount in (13.13, 13.14) else "created")
    payment = {"id": "pay_" + uuid.uuid4().hex[:12], "account": user["user_id"], "environment": body.environment,
               "method": body.method, "amount": round(body.amount, 2), "currency": body.currency,
               "status": status, "created_at": now()}
    await db.xsm_payments.insert_one(payment)
    if status == "paid":
        await settle_payment(payment)
    payment.pop("_id", None)
    return payment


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


@router.get("/payments")
async def list_payments(environment: str = "test", status: str = "", user=Depends(payment_access),
                        page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=100)):
    check_payment_environment(user, environment)
    query = {"account": user["user_id"], "environment": environment}
    if status:
        query["status"] = status
    total = await db.xsm_payments.count_documents(query)
    items = await db.xsm_payments.find(query, {"_id": 0}).sort("created_at", -1).skip((page - 1) * page_size).limit(page_size).to_list(page_size)
    return {"total": total, "page": page, "items": items}


@router.post("/payments/{item_id}/refund", dependencies=[Depends(rate_limit(120, 60))])
async def refund_payment(item_id: str, user=Depends(payment_access)):
    payment = await db.xsm_payments.find_one({"id": item_id, "account": user["user_id"]}, {"_id": 0})
    if not payment:
        raise HTTPException(404, "Pagamento não encontrado")
    if payment["status"] != "paid":
        raise HTTPException(409, "Somente pagamento pago pode ser reembolsado")
    check_payment_environment(user, payment["environment"])
    await db.xsm_payments.update_one({"id": item_id}, {"$set": {"status": "refunded", "refunded_at": now()}})
    return {**payment, "status": "refunded"}


@router.get("/ledger")
async def ledger(environment: str = "test", user=Depends(payment_access)):
    check_payment_environment(user, environment)
    items = await db.xsm_ledger.find({"account": user["user_id"], "environment": environment}, {"_id": 0}).sort("created_at", -1).to_list(1000)
    return {"available": sum(r["debit"] - r["credit"] for r in items if r["accounting"] == "available"),
            "blocked": 0, "settled": sum(r["debit"] for r in items), "items": items}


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
