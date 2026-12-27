import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pymongo.errors import DuplicateKeyError

from session_auth import require_user
from lib.catalog import currency_for, find_plan
from lib.security import rate_limit
from lib.db import db
from lib.platform_settings import test_mode_enabled
from lib.documents import doc_hash, mask, validate_document
from models.account import (ActivateIn, CancelIn, GeoOut, OkOut, OnboardRequest, Profile, ProfileUpdate, Subscription,
                            SubscriptionEvent, SubscriptionsOut, WaitlistIn)

router = APIRouter()
DURATION = {"day": 1, "week": 7, "month": 30, "year": 365}


def now():
    return datetime.now(timezone.utc)


def aware(dt):
    return dt.replace(tzinfo=timezone.utc) if dt and dt.tzinfo is None else dt


@router.get("/geo", response_model=GeoOut)
async def geo(request: Request):
    h = request.headers
    country = h.get("cf-ipcountry") or h.get("x-vercel-ip-country") or h.get("x-country-code") or h.get("cloudfront-viewer-country")
    country = country.upper() if country and country.upper() not in ("XX", "T1") else None
    return GeoOut(country=country, currency=currency_for(country))


@router.get("/me", response_model=Profile | None)
async def me(user=Depends(require_user)):
    """The account's company profile, or null before onboarding (the frontend then shows the sign-up form)."""
    doc = await db.profiles.find_one({"user_id": user["user_id"]}, {"_id": 0, "doc_hash": 0})
    if not doc:
        return None
    doc["created_at"] = aware(doc["created_at"])
    return Profile(**doc)


@router.put("/me", response_model=Profile)
async def update_me(body: ProfileUpdate, user=Depends(require_user)):
    existing = await db.profiles.find_one({"user_id": user["user_id"]})
    if not existing:
        raise HTTPException(404, "Complete o cadastro antes de editar o perfil")
    values = body.model_dump()
    await db.profiles.update_one({"user_id": user["user_id"]}, {"$set": values})
    updated = await db.profiles.find_one({"user_id": user["user_id"]}, {"_id": 0, "doc_hash": 0})
    updated["created_at"] = aware(updated["created_at"])
    return Profile(**updated)


@router.post("/me/onboard", response_model=Profile, dependencies=[Depends(rate_limit(8, 60))])
async def onboard(body: OnboardRequest, user=Depends(require_user)):
    if not body.accepted_terms:
        raise HTTPException(400, "É preciso aceitar os Termos de Serviço e a Política de Privacidade")
    if await db.profiles.find_one({"user_id": user["user_id"]}):
        raise HTTPException(409, "Esta conta já possui cadastro completo")
    country = body.country.upper()
    normalized, err = validate_document(country, body.doc_type, body.doc_number)
    if err:
        raise HTTPException(400, err)
    h = doc_hash(body.doc_type, normalized + (f":{body.passport_country}" if body.doc_type == "PASSPORT" else ""))
    profile = Profile(user_id=user["user_id"], full_name=body.full_name.strip(), company_name=body.company_name.strip(),
                      segment=body.segment.strip() or "Geral", country=country,
                      currency=currency_for(country),
                      doc_type=body.doc_type, doc_masked=mask(normalized), created_at=now())
    try:
        await db.profiles.insert_one({**profile.model_dump(), "doc_hash": h, "accepted_terms_at": now()})
    except DuplicateKeyError:
        raise HTTPException(409, "Este documento já está vinculado a outra conta xesma")
    return profile


@router.post("/waitlist", response_model=OkOut, dependencies=[Depends(rate_limit(5, 60))])
async def waitlist(body: WaitlistIn):
    await db.waitlist.update_one({"product": body.product, "email": body.email},
                                 {"$setOnInsert": {"id": str(uuid.uuid4()), "created_at": now()}}, upsert=True)
    return OkOut(message="Você está na lista de espera")


async def record_event(user_id, product, action, plan_id, interval, amount_cents=0, currency="", event_id=None):
    # A fixed event_id (e.g. per Stripe session) makes retries idempotent.
    eid = event_id or str(uuid.uuid4())
    await db.subscription_events.update_one(
        {"id": eid},
        {"$setOnInsert": {"id": eid, "user_id": user_id, "product": product, "action": action, "plan_id": plan_id,
                          "interval": interval, "amount_cents": amount_cents, "currency": currency, "at": now()}},
        upsert=True)


async def grant(user_id, product, plan_id, interval, source, stripe_subscription_id=None):
    expires = None if source == "stripe" else now() + timedelta(days=DURATION[interval])
    # A plan change while still active keeps the renewal anchor, so quotas don't restart on every switch.
    cur = await db.subscriptions.find_one({"user_id": user_id, "product": product, "status": "active"})
    cur_exp = aware(cur.get("expires_at")) if cur else None
    still_active = bool(cur) and (cur_exp is None or cur_exp > now())
    anchor = aware(cur.get("period_anchor") or cur["started_at"]) if still_active else now()
    await db.subscriptions.update_one(
        {"user_id": user_id, "product": product},
        {"$set": {"plan_id": plan_id, "interval": interval, "status": "active", "source": source,
                  "started_at": now(), "period_anchor": anchor, "expires_at": expires,
                  "stripe_subscription_id": stripe_subscription_id}},
        upsert=True)


@router.get("/subscriptions", response_model=SubscriptionsOut)
async def list_subscriptions(user=Depends(require_user)):
    items = []
    for d in await db.subscriptions.find({"user_id": user["user_id"]}, {"_id": 0}).to_list(100):
        d["started_at"], d["expires_at"] = aware(d["started_at"]), aware(d.get("expires_at"))
        if d["status"] == "active" and d["expires_at"] and d["expires_at"] < now():
            d["status"] = "expired"
        items.append(Subscription(**d))
    hist = await db.subscription_events.find({"user_id": user["user_id"]}, {"_id": 0}).sort("at", -1).to_list(200)
    history = [SubscriptionEvent(**{**e, "at": aware(e["at"])}) for e in hist]
    return SubscriptionsOut(items=items, history=history)


@router.get("/subscriptions/test-mode")
async def subscription_test_mode(user=Depends(require_user)):
    return {"enabled": await test_mode_enabled()}


@router.get("/products")
async def products(user=Depends(require_user)):
    return [
        {"id": "rh", "name": "RH", "status": "active", "ready": True, "lock": False},
        {"id": "crm", "name": "CRM de Vendas", "status": "active", "ready": True, "lock": False},
        {"id": "payments_api", "name": "Xesma Pagamento", "status": "active", "ready": True, "lock": False},
        {"id": "marketplace", "name": "Marketplace", "status": "active", "ready": True, "lock": False},
    ]


@router.post("/subscriptions/activate", response_model=OkOut)
async def activate_test(body: ActivateIn, user=Depends(require_user)):
    if not await test_mode_enabled():
        raise HTTPException(403, "A ativação em modo de teste está desativada pelo administrador")
    plan = find_plan(body.product, body.plan_id)
    if not plan or body.interval not in [i for i, _ in plan["prices"]]:
        raise HTTPException(400, "Plano inválido")
    current = await db.subscriptions.find_one({"user_id": user["user_id"], "product": body.product, "status": "active"})
    if current and current.get("stripe_subscription_id"):
        raise HTTPException(409, "Você já tem uma assinatura paga deste produto. Cancele-a antes de usar o modo teste.")
    await grant(user["user_id"], body.product, body.plan_id, body.interval, "teste")
    await record_event(user["user_id"], body.product, "ativado_teste", body.plan_id, body.interval)
    return OkOut(message=f"{plan['name']} ativado em modo teste")


@router.post("/subscriptions/cancel", response_model=OkOut)
async def cancel(body: CancelIn, user=Depends(require_user)):
    sub = await db.subscriptions.find_one({"user_id": user["user_id"], "product": body.product})
    if not sub:
        raise HTTPException(404, "Assinatura não encontrada")
    if sub.get("stripe_subscription_id"):
        from payments import cancel_stripe_subscription
        await cancel_stripe_subscription(sub["stripe_subscription_id"])
    await db.subscriptions.update_one({"_id": sub["_id"]}, {"$set": {"status": "canceled"}})
    await record_event(user["user_id"], body.product, "cancelado", sub["plan_id"], sub["interval"])
    return OkOut(message="Assinatura cancelada")
