import json
import logging
import os
from datetime import datetime, timezone
from urllib.parse import urlparse

import stripe
from fastapi import APIRouter, Depends, HTTPException, Request
from starlette.concurrency import run_in_threadpool

from session_auth import require_user
from lib.catalog import PLANS, all_prices, parse_lookup
from lib.db import db
from lib.security import rate_limit
from models.account import CheckoutIn, CheckoutOut, PaymentStatusOut, PlanOut, PriceOut

logger = logging.getLogger(__name__)
router = APIRouter()
TAX_MODE = "calc_only"  # user's STRIPE_TAX_MODE choice
PAID = ("paid", "no_payment_required")
OPEN = ["pending", "failed", "expired"]
TAX_CODE = "txcd_10103001"  # SaaS


def stripe_ready() -> None:
    key = os.environ.get("STRIPE_SECRET_KEY")
    if not key:
        raise HTTPException(503, "Pagamentos ainda não configurados")
    stripe.api_key = key


def now():
    return datetime.now(timezone.utc)


def sync_catalog() -> None:
    """Create missing products and prices; safe to re-run."""
    plan_ids = {f"xesma_{plan['product']}_{plan['plan_id']}" for plan in PLANS}
    products = {}
    for product in stripe.Product.list(active=True, limit=100).auto_paging_iter():
        metadata = product.to_dict().get("metadata") or {}
        product_id = next((value for value in metadata.values() if value in plan_ids), None)
        if product_id:
            products[product_id] = product
    for plan in PLANS:
        pid = f"xesma_{plan['product']}_{plan['plan_id']}"
        product = products.get(pid) or stripe.Product.create(
            name=f"xesma · {plan['name']}" if plan["product"] != "link_bio" else plan["name"], tax_code=TAX_CODE,
            metadata={"managed_by": "xesma", "xesma_product_id": pid})
        for p, interval, cur, cents, lk in all_prices():
            if p is not plan:
                continue
            try:
                found = stripe.Price.list(lookup_keys=[lk], active=True, limit=1).data
                if found and (found[0].unit_amount != cents or found[0].currency != cur or found[0].product != product.id):
                    stripe.Price.modify(found[0].id, active=False)
                    found = []
                if not found:
                    stripe.Price.create(product=product.id, unit_amount=cents, currency=cur, lookup_key=lk,
                                        transfer_lookup_key=True, recurring={"interval": interval})
            except stripe.StripeError as e:
                logger.error("Stripe price %s failed: %s", lk, e)


async def sync_catalog_on_startup():
    if os.environ.get("STRIPE_MODE") == "live" or not os.environ.get("STRIPE_SECRET_KEY"):
        return
    stripe_ready()
    try:
        await run_in_threadpool(sync_catalog)
    except stripe.StripeError as e:
        logger.error("Stripe catalog sync failed: %s", e)


def create_session(kwargs: dict):
    if TAX_MODE != "diy":
        try:
            if stripe.tax.Settings.retrieve().status == "active":
                return stripe.checkout.Session.create(**kwargs, automatic_tax={"enabled": True},
                                                      billing_address_collection="required")
        except stripe.StripeError:
            pass
        logger.warning("Stripe Tax is not set up (head office address in Stripe Tax settings); no tax charged")
    return stripe.checkout.Session.create(**kwargs)


@router.get("/payments/plans", response_model=list[PlanOut])
async def plans():
    out: dict[str, PlanOut] = {}
    for plan, interval, cur, cents, lk in all_prices():
        key = f"{plan['product']}:{plan['plan_id']}"
        if key not in out:
            out[key] = PlanOut(product=plan["product"], plan_id=plan["plan_id"], name=plan["name"],
                               tagline=plan["tagline"], features=plan["features"],
                               highlight=plan.get("highlight", False), prices=[])
        out[key].prices.append(PriceOut(interval=interval, currency=cur.upper(), amount_cents=cents, lookup_key=lk))
    return list(out.values())


@router.post("/payments/checkout", response_model=CheckoutOut, dependencies=[Depends(rate_limit(10, 60))])
async def checkout(req: CheckoutIn, request: Request, user=Depends(require_user)):
    host = urlparse(req.origin_url).hostname
    allowed = {request.url.hostname, (request.headers.get("x-forwarded-host") or "").split(",")[0].strip()}
    if host not in allowed:
        raise HTTPException(400, "Invalid origin_url")
    parsed = parse_lookup(req.lookup_key)
    if not parsed:
        raise HTTPException(400, "Plano desconhecido")
    plan, interval, cur, cents = parsed
    stripe_ready()
    prices = (await run_in_threadpool(stripe.Price.list, lookup_keys=[req.lookup_key], active=True, limit=1)).data
    if not prices:
        raise HTTPException(503, "Preço ainda não sincronizado com o Stripe, tente novamente em instantes")
    meta = {"user_id": user["user_id"], "product": plan["product"], "plan_id": plan["plan_id"],
            "interval": interval, "lookup_key": req.lookup_key}
    try:
        session = await run_in_threadpool(create_session, dict(
            line_items=[{"price": prices[0].id, "quantity": 1}], mode="subscription",
            success_url=f"{req.origin_url}/payment/success?session_id={{CHECKOUT_SESSION_ID}}",
            cancel_url=f"{req.origin_url}/payment/cancel", metadata=meta,
            subscription_data={"metadata": meta}))
    except stripe.StripeError as e:
        logger.error("Stripe checkout failed: %s", e)
        raise HTTPException(502, f"Stripe recusou o checkout: {getattr(e, 'user_message', None) or 'erro'}")
    await db.payment_transactions.insert_one({
        "session_id": session.id, **meta, "amount_cents": cents, "currency": cur,
        "status": "initiated", "payment_status": "pending", "created_at": now(), "updated_at": now()})
    return CheckoutOut(checkout_url=session.url, session_id=session.id)


async def mark_paid(s: dict) -> None:
    """Grant first (idempotent upsert), then mark paid — a failed grant leaves the tx open so retries re-fulfil."""
    tx = await db.payment_transactions.find_one({"session_id": s["id"]})
    if not tx or tx["payment_status"] not in OPEN:
        return
    from routers.account import grant, record_event
    new_sub = s.get("subscription")
    previous = await db.subscriptions.find_one({"user_id": tx["user_id"], "product": tx["product"]})
    await grant(tx["user_id"], tx["product"], tx["plan_id"], tx["interval"], "stripe", new_sub)
    await record_event(tx["user_id"], tx["product"], "pago_stripe", tx["plan_id"], tx["interval"],
                       tx["amount_cents"], tx["currency"].upper(), event_id=f"pay_{s['id']}")
    from lib.transactional_mail import queue_payment_confirmation
    await queue_payment_confirmation(tx, s)
    await db.payment_transactions.update_one(
        {"session_id": s["id"], "payment_status": {"$in": OPEN}},
        {"$set": {"status": "completed", "payment_status": "paid", "stripe_customer_id": s.get("customer"),
                  "stripe_subscription_id": new_sub, "subscription_status": "active", "updated_at": now()}})
    # Plan change: stop billing the old Stripe subscription for this product so the buyer isn't charged twice.
    old_sub = (previous or {}).get("stripe_subscription_id")
    if old_sub and old_sub != new_sub and previous.get("status") == "active":
        try:
            await cancel_stripe_subscription(old_sub)
        except HTTPException:
            logger.error("Could not cancel replaced subscription %s", old_sub)


async def cancel_stripe_subscription(sub_id: str) -> None:
    """Cancel in Stripe; raise 502 if Stripe refuses (an already-canceled/missing subscription counts as done)."""
    stripe_ready()
    try:
        await run_in_threadpool(stripe.Subscription.cancel, sub_id)
    except stripe.InvalidRequestError as e:
        if getattr(e, "code", None) == "resource_missing" or "canceled" in str(e).lower():
            pass
        else:
            logger.error("Stripe cancel failed: %s", e)
            raise HTTPException(502, "O Stripe não confirmou o cancelamento. Tente novamente.")
    except stripe.StripeError as e:
        logger.error("Stripe cancel failed: %s", e)
        raise HTTPException(502, "O Stripe não confirmou o cancelamento. Tente novamente.")
    await db.payment_transactions.update_many(
        {"stripe_subscription_id": sub_id},
        {"$set": {"subscription_status": "canceled", "updated_at": now()}},
    )


@router.get("/payments/status/{session_id}", response_model=PaymentStatusOut)
async def payment_status(session_id: str, user=Depends(require_user)):
    record = await db.payment_transactions.find_one({"session_id": session_id, "user_id": user["user_id"]}, {"_id": 0})
    if not record:
        raise HTTPException(404, "Pagamento não encontrado")
    if record["payment_status"] in OPEN:
        stripe_ready()
        try:
            s = await run_in_threadpool(stripe.checkout.Session.retrieve, session_id)
            if s.payment_status in PAID:
                await mark_paid(s.to_dict())
                record = await db.payment_transactions.find_one({"session_id": session_id}, {"_id": 0})
        except stripe.StripeError:
            pass
    return PaymentStatusOut(session_id=session_id, status=record["status"],
                            payment_status=record["payment_status"], product=record.get("product", ""))


@router.post("/stripe/webhook")
async def stripe_webhook(request: Request):
    stripe_ready()
    payload, secret = await request.body(), os.environ.get("STRIPE_WEBHOOK_SECRET")
    try:
        if secret:
            event = stripe.Webhook.construct_event(payload, request.headers.get("stripe-signature", ""), secret)
        else:
            event = await run_in_threadpool(stripe.Event.retrieve, json.loads(payload)["id"])
    except (ValueError, KeyError, TypeError, stripe.SignatureVerificationError, stripe.InvalidRequestError):
        raise HTTPException(400, "Invalid event")
    event = event.to_dict()
    obj, t = event["data"]["object"], event["type"]
    if (obj.get("metadata") or {}).get("kind") == "xsm_payment":
        from routers.xsm import handle_stripe_checkout_event
        await handle_stripe_checkout_event(t, obj)
        return {"received": True}
    if (obj.get("metadata") or {}).get("kind") == "email_invoice":
        if t in ("checkout.session.completed", "checkout.session.async_payment_succeeded") and obj.get("payment_status") in PAID:
            await db.email_invoices.update_one({"id": obj["metadata"]["invoice_id"], "session_id": obj["id"]},
                                               {"$set": {"status": "paid", "paid_at": now()}})
        return {"received": True}
    if t in ("checkout.session.completed", "checkout.session.async_payment_succeeded"):
        if obj.get("payment_status") in PAID:
            await mark_paid(obj)
    elif t in ("checkout.session.async_payment_failed", "checkout.session.expired"):
        state = "failed" if t.endswith("failed") else "expired"
        await db.payment_transactions.update_one(
            {"session_id": obj["id"], "payment_status": {"$ne": "paid"}},
            {"$set": {"status": state, "payment_status": state, "updated_at": now()}})
    elif t in ("customer.subscription.updated", "customer.subscription.deleted"):
        await db.payment_transactions.update_many(
            {"stripe_subscription_id": obj["id"]}, {"$set": {"subscription_status": obj["status"], "updated_at": now()}})
        if obj["status"] not in ("active", "trialing"):
            await db.subscriptions.update_many({"stripe_subscription_id": obj["id"]}, {"$set": {"status": "canceled"}})
    elif t == "charge.refunded":
        state = "refunded" if obj.get("refunded") else "partially_refunded"
        await db.payment_transactions.update_one(
            {"stripe_payment_intent_id": obj.get("payment_intent")},
            {"$set": {"status": state, "payment_status": state, "updated_at": now()}})
        from routers.xsm import handle_stripe_refund_event
        await handle_stripe_refund_event(obj)
    return {"received": True}
