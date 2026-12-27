"""Platform owner (admin): overview, users/companies, create accounts with password, suspend, grant/revoke plans."""
import os

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from pymongo.errors import DuplicateKeyError

from session_auth import require_user
from lib.passwords import hash_password, password_problem
from routers.auth import new_user, norm
from lib.authz import admin_emails, audit, is_admin, require_admin, user_email
from lib.catalog import currency_for, find_plan
from lib.db import db
from lib.transactional_mail import queue_welcome_email
from lib.documents import doc_hash, mask, validate_document
from lib.email_provider import ProviderError, get_provider
from lib.email_service import now
from lib import google_oauth
from routers.account import grant

router = APIRouter(prefix="/admin")
PRODUCTS = ["link_bio", "chatbot", "marketing", "assinatura_docs"]


@router.get("/check")
async def check(user=Depends(require_user)):
    return {"is_admin": await is_admin(user["user_id"])}


class GoogleOAuthConfigIn(BaseModel):
    client_id: str = Field(min_length=10, max_length=500)
    client_secret: str | None = Field(default=None, min_length=10, max_length=500)


@router.get("/google-oauth")
async def google_oauth_status(request: Request, _=Depends(require_admin)):
    settings = await db.google_oauth_config.find_one({"_id": "google"}, {"client_id": 1})
    env_client_id = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
    forwarded_host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or "").split(",")[0].strip()
    callback = (os.environ.get("GOOGLE_REDIRECT_URI") or "").strip()
    if not callback and forwarded_host:
        callback = f"https://{forwarded_host}/api/auth/google/callback"
    return {
        "configured": await google_oauth.configured(),
        "client_id": (settings or {}).get("client_id") or env_client_id,
        "source": "database" if settings else ("environment" if env_client_id else None),
        "redirect_uri": callback,
    }


@router.put("/google-oauth")
async def save_google_oauth(body: GoogleOAuthConfigIn, admin=Depends(require_admin)):
    client_id = body.client_id.strip()
    client_secret = body.client_secret.strip() if body.client_secret else None
    await google_oauth.save_credentials(client_id, client_secret)
    await audit(admin["user_id"], "google_oauth.configure", "google")
    return {"ok": True, "configured": await google_oauth.configured()}


async def active_products(uid: str) -> list[dict]:
    out = []
    async for s in db.subscriptions.find({"user_id": uid, "status": "active"}, {"_id": 0}):
        exp = s.get("expires_at")
        if exp and exp.replace(tzinfo=None) < now().replace(tzinfo=None):
            continue
        out.append({"product": s["product"], "plan_id": s["plan_id"], "interval": s["interval"], "source": s.get("source"),
                    "expires_at": exp})
    return out


@router.get("/overview")
async def overview(_=Depends(require_admin)):
    live = {"legacy": {"$ne": True}, "email": {"$nin": list(admin_emails())}}
    total = await db.profiles.count_documents(live)
    blocked = await db.profiles.count_documents({**live, "blocked": True})
    by_product = {p: await db.subscriptions.count_documents({"product": p, "status": "active"}) for p in PRODUCTS}
    paying = len(await db.subscriptions.distinct("user_id", {"status": "active", "source": "stripe"}))
    return {"users": total, "active": total - blocked, "blocked": blocked, "paying": paying, "by_product": by_product,
            "email_domains": await db.email_domains.count_documents({}),
            "emails_month": await db.emails.count_documents({"created_at": {"$gte": now().replace(day=1, hour=0, minute=0, second=0)}})}


@router.get("/users")
async def users(_=Depends(require_admin), q: str = "", status: str = ""):
    f: dict = {"legacy": {"$ne": True}, "email": {"$nin": list(admin_emails())}}
    if status == "blocked":
        f["blocked"] = True
    elif status == "active":
        f["blocked"] = {"$ne": True}
    if q:
        import re
        rx = {"$regex": re.escape(q), "$options": "i"}
        f["$or"] = [{"full_name": rx}, {"company_name": rx}, {"email": rx}]
    out = []
    async for p in db.profiles.find(f, {"_id": 0, "doc_hash": 0}).sort("created_at", -1).limit(500):
        if not p.get("email"):
            p["email"] = await user_email(p["user_id"])
            if p["email"]:
                await db.profiles.update_one({"user_id": p["user_id"]}, {"$set": {"email": p["email"]}})
        p["products"] = await active_products(p["user_id"])
        p["blocked"] = bool(p.get("blocked"))
        out.append(p)
    return out


def billing_status(tx: dict) -> str:
    if tx.get("payment_status") in ("failed", "requires_payment_method") or tx.get("status") == "failed":
        return "failed"
    if (
        tx.get("subscription_status") in ("canceled", "unpaid", "incomplete_expired")
        or tx.get("status") in ("canceled", "expired")
    ):
        return "canceled"
    if tx.get("status") in ("refunded", "partially_refunded"):
        return tx["status"]
    if tx.get("payment_status") == "paid":
        return "paid"
    return "pending"


@router.get("/billing/summary")
async def billing_summary(_=Depends(require_admin)):
    revenue = await db.payment_transactions.aggregate([
        {"$match": {"payment_status": "paid"}},
        {"$group": {
            "_id": {"$toUpper": {"$ifNull": ["$currency", ""]}},
            "amount_cents": {"$sum": "$amount_cents"},
            "transactions": {"$sum": 1},
        }},
        {"$sort": {"_id": 1}},
    ]).to_list(None)
    return {
        "paid": await db.payment_transactions.count_documents({"payment_status": "paid"}),
        "pending": await db.payment_transactions.count_documents({"payment_status": "pending"}),
        "failed": await db.payment_transactions.count_documents({
            "$or": [
                {"payment_status": {"$in": ["failed", "requires_payment_method"]}},
                {"status": "failed"},
            ],
        }),
        "canceled_subscriptions": await db.subscriptions.count_documents({"status": "canceled"}),
        "revenue": [
            {
                "currency": item["_id"],
                "amount_cents": item["amount_cents"],
                "transactions": item["transactions"],
            }
            for item in revenue
        ],
    }


@router.get("/billing/transactions")
async def billing_transactions(
    status: str = Query(default="all", pattern="^(all|paid|pending|canceled|failed)$"),
    _=Depends(require_admin),
):
    filters = {
        "paid": {"payment_status": "paid"},
        "pending": {"payment_status": "pending"},
        "failed": {"$or": [
            {"payment_status": {"$in": ["failed", "requires_payment_method"]}},
            {"status": "failed"},
        ]},
        "canceled": {"$or": [
            {"subscription_status": {"$in": ["canceled", "unpaid", "incomplete_expired"]}},
            {"status": {"$in": ["canceled", "expired"]}},
        ]},
    }
    query = filters.get(status, {})
    transactions = await db.payment_transactions.find(query, {"_id": 0}).sort("created_at", -1).limit(200).to_list(200)
    user_ids = list({tx.get("user_id") for tx in transactions if tx.get("user_id")})
    user_rows = await db.profiles.find(
        {"user_id": {"$in": user_ids}},
        {"_id": 0, "user_id": 1, "email": 1, "full_name": 1},
    ).to_list(len(user_ids)) if user_ids else []
    users_by_id = {user["user_id"]: user for user in user_rows}
    return [
        {
            "session_id": tx["session_id"],
            "user_email": users_by_id.get(tx.get("user_id"), {}).get("email", ""),
            "user_name": users_by_id.get(tx.get("user_id"), {}).get("full_name", ""),
            "product": tx.get("product", ""),
            "plan_id": tx.get("plan_id", ""),
            "interval": tx.get("interval", ""),
            "status": billing_status(tx),
            "amount_cents": tx.get("amount_cents", 0),
            "currency": (tx.get("currency") or "").upper(),
            "created_at": tx.get("created_at"),
            "updated_at": tx.get("updated_at"),
        }
        for tx in transactions
    ]


class CreateUserIn(BaseModel):
    email: str = Field(max_length=320)
    password: str = Field(min_length=8, max_length=72)
    full_name: str = Field(min_length=2, max_length=120)
    company_name: str = Field(min_length=1, max_length=120)
    country: str = Field(pattern="^(BR|AO|PT|US|OTHER)$")
    doc_type: str = Field(max_length=20)
    doc_number: str = Field(min_length=4, max_length=40)
    passport_country: str = Field("", max_length=60)


@router.post("/users")
async def create_user(body: CreateUserIn, admin=Depends(require_admin)):
    normalized, err = validate_document(body.country, body.doc_type, body.doc_number)
    if err:
        raise HTTPException(400, err)
    h = doc_hash(body.doc_type, normalized + (f":{body.passport_country}" if body.doc_type == "PASSPORT" else ""))
    if await db.profiles.find_one({"doc_hash": h}):
        raise HTTPException(409, "Este documento já está vinculado a outra conta")
    if p := password_problem(body.password):
        raise HTTPException(422, p)
    email = norm(body.email)
    if email in admin_emails():
        raise HTTPException(422, "Este e-mail é reservado ao administrador")
    if await db.users.find_one({"email": email}):
        raise HTTPException(409, "Já existe uma conta com este e-mail")
    # The admin vouches for the address; the person can change the password later via "Esqueci minha senha".
    uid = (await new_user(email, body.full_name, password_hash=hash_password(body.password), email_verified=True,
                          created_by_admin=True))["id"]
    prof = {"user_id": uid, "full_name": body.full_name.strip(), "company_name": body.company_name.strip(), "segment": "Geral",
            "country": body.country, "currency": currency_for(body.country), "doc_type": body.doc_type,
            "doc_masked": mask(normalized), "created_at": now(), "email": body.email.strip().lower(),
            "doc_hash": h, "accepted_terms_at": None, "created_by_admin": True}
    try:
        await db.profiles.insert_one(prof)
    except DuplicateKeyError:
        await db.users.update_one({"id": uid}, {"$set": {"status": "disabled", "orphaned": True}})
        raise HTTPException(409, "Este documento já está vinculado a outra conta")
    await audit(admin["user_id"], "user.create", uid, {"email": prof["email"]})
    await queue_welcome_email({"id": uid, "email": prof["email"], "name": prof["full_name"]})
    return {"user_id": uid, "email": prof["email"]}


class StatusIn(BaseModel):
    active: bool


@router.post("/users/{uid}/status")
async def set_status(uid: str, body: StatusIn, admin=Depends(require_admin)):
    if not await db.profiles.find_one({"user_id": uid}):
        raise HTTPException(404, "Usuário não encontrado")
    # Suspension also ends every open session (session_version bump).
    await db.users.update_one({"id": uid}, {"$set": {"status": "active" if body.active else "disabled"},
                                            **({} if body.active else {"$inc": {"session_version": 1}})})
    await db.profiles.update_one({"user_id": uid}, {"$set": {"blocked": not body.active, "status_changed_at": now()}})
    await audit(admin["user_id"], "user.activate" if body.active else "user.suspend", uid)
    return {"ok": True}


class GrantIn(BaseModel):
    product: str
    plan_id: str
    interval: str = Field(pattern="^(week|month|year)$")


@router.post("/users/{uid}/grant")
async def grant_plan(uid: str, body: GrantIn, admin=Depends(require_admin)):
    if not await db.profiles.find_one({"user_id": uid}):
        raise HTTPException(404, "Usuário não encontrado")
    if not find_plan(body.product, body.plan_id):
        raise HTTPException(400, "Plano inválido para este produto")
    await grant(uid, body.product, body.plan_id, body.interval, "admin")
    await audit(admin["user_id"], "plan.grant", uid, body.model_dump())
    return {"ok": True}


class RevokeIn(BaseModel):
    product: str


@router.post("/users/{uid}/revoke")
async def revoke_plan(uid: str, body: RevokeIn, admin=Depends(require_admin)):
    sub = await db.subscriptions.find_one({"user_id": uid, "product": body.product, "status": "active"})
    if not sub:
        raise HTTPException(404, "Plano ativo não encontrado")
    if sub.get("stripe_subscription_id"):
        import payments
        await payments.cancel_stripe_subscription(sub["stripe_subscription_id"])
    await db.subscriptions.update_one({"_id": sub["_id"]}, {"$set": {"status": "canceled"}})
    await audit(admin["user_id"], "plan.revoke", uid, body.model_dump())
    return {"ok": True}


@router.get("/audit")
async def audit_log(_=Depends(require_admin)):
    return await db.audit_log.find({}, {"_id": 0}).sort("at", -1).to_list(100)


@router.get("/email-provider")
async def provider_status(_=Depends(require_admin)):
    cfg = await db.provider_config.find_one({"_id": "resend"}) or {}
    return {"api_key": bool(os.environ.get("RESEND_API_KEY")),
            "webhook": bool(os.environ.get("RESEND_WEBHOOK_SECRET") or cfg.get("webhook_secret")),
            "webhook_url": cfg.get("url")}


@router.post("/email-provider/webhook")
async def setup_provider_webhook(request: Request, admin=Depends(require_admin)):
    base = os.environ.get("APP_URL") or f"https://{request.headers.get('x-forwarded-host') or request.headers.get('host')}"
    url = f"{base.rstrip('/')}/api/email-provider/webhook"
    events = ["email.sent", "email.delivered", "email.delivery_delayed", "email.bounced", "email.failed",
              "email.opened", "email.clicked", "email.complained", "email.suppressed", "domain.updated"]
    try:
        wid, secret = await get_provider().create_webhook(url, events)
    except ProviderError as e:
        raise HTTPException(502, f"Provedor recusou: {e.message}")
    await db.provider_config.update_one({"_id": "resend"}, {"$set": {"webhook_id": wid, "webhook_secret": secret,
                                                                    "url": url, "at": now()}}, upsert=True)
    await audit(admin["user_id"], "email_provider.webhook", wid, {"url": url})
    return {"ok": True, "url": url}
