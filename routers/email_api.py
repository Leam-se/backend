"""Email API dashboard (signed-in owner): domains, keys, send, logs, metrics, webhooks, automations, inboxes, billing."""
import uuid
import smtplib
import os
from datetime import datetime, timedelta, timezone

import httpx
import stripe
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from pymongo.errors import DuplicateKeyError
from starlette.concurrency import run_in_threadpool

from lib.authz import require_member
from lib.catalog import RATES
from lib.db import db
from lib.email_provider import provider_status
from lib.email_service import (EVENTS, INVOICE_GRACE_DAYS, PRICE_PER_EMAIL_BRL_CENTS, enqueue_email, free_domain_id,
                               month_key, new_secret, now, prepare_postal_domain, safe_webhook_url, start_run)
from lib.smtp import SmtpIn, smtp_encrypt, smtp_message, smtp_send
from lib.security import rate_limit
import hashlib

router = APIRouter(prefix="/email")
smtp_router = APIRouter(prefix="/email-api")
NO_ID = {"_id": 0}


async def own(coll: str, account: str, oid: str) -> dict:
    d = await db[coll].find_one({"id": oid, "account": account}, NO_ID)
    if not d:
        raise HTTPException(404, "Não encontrado")
    return d


# ---------------- domains ----------------
class DomainIn(BaseModel):
    name: str = Field(min_length=3, max_length=253, pattern=r"^[a-z0-9][a-z0-9-]*(\.[a-z0-9-]+)+$")


class TrackingIn(BaseModel):
    open_tracking: bool
    click_tracking: bool


async def dmarc_record(name: str) -> str | None:
    try:
        async with httpx.AsyncClient(timeout=6) as c:
            r = await c.get("https://cloudflare-dns.com/dns-query", params={"name": f"_dmarc.{name}", "type": "TXT"},
                            headers={"accept": "application/dns-json"})
        for a in r.json().get("Answer", []):
            v = a.get("data", "").strip('"').replace('" "', "")
            if v.lower().startswith("v=dmarc1"):
                return v
    except Exception:
        return None
    return None


@router.get("/provider-status")
async def get_provider_status(user=Depends(require_member)):
    return await provider_status()


@router.get("/domains")
async def list_domains(user=Depends(require_member)):
    acc = user["user_id"]
    free = await free_domain_id(acc)
    usage = {u["domain_id"]: u async for u in db.email_usage.find({"account": acc, "month": month_key()}, NO_ID)}
    out = []
    async for d in db.email_domains.find({"account": acc}, NO_ID).sort("created_at", 1):
        d = await prepare_postal_domain(d)
        u = usage.get(d["id"], {})
        out.append({**d, "free": d["id"] == free, "month_emails": u.get("emails", 0),
                    "month_cost_brl_cents": u.get("cost_brl_cents", 0)})
    return out


@router.post("/domains", dependencies=[Depends(rate_limit(10, 60))])
async def add_domain(body: DomainIn, user=Depends(require_member)):
    acc = user["user_id"]
    existing = await db.email_domains.find_one({"name": body.name})
    if existing:
        if existing["account"] != acc:
            raise HTTPException(409, "Este domínio já está cadastrado em outra conta")
        if existing.get("provider") == "postal":
            raise HTTPException(409, "Este domínio já está cadastrado na sua conta")
    elif await db.email_domains.count_documents({"account": acc}) >= 20:
        raise HTTPException(403, "Máximo de 20 domínios por conta")
    if not await db.provider_config.find_one({"_id": "postal", "api_key": {"$exists": True}}):
        raise HTTPException(503, "O administrador ainda não configurou o servidor Postal")
    d = {"id": existing["id"] if existing else "dom_" + uuid.uuid4().hex[:16], "account": acc, "name": body.name, "provider": "postal",
         "provider_id": None, "status": "pending_setup", "records": [], "region": None,
         "open_tracking": False, "click_tracking": False, "dmarc": None,
         "created_at": existing["created_at"] if existing else now(), "verified_at": None}
    try:
        if existing:
            await db.email_domains.update_one({"id": existing["id"], "account": acc}, {"$set": d})
        else:
            await db.email_domains.insert_one(d)
    except DuplicateKeyError:
        raise HTTPException(409, "Este domínio já está cadastrado na xesma")
    d.pop("_id", None)
    return d


@router.post("/domains/{did}/verify", dependencies=[Depends(rate_limit(20, 60))])
async def verify_domain(did: str, user=Depends(require_member)):
    d = await own("email_domains", user["user_id"], did)
    if not d.get("records"):
        raise HTTPException(409, "Aguardando o administrador cadastrar este domínio no Postal e informar os registros DNS")
    records = []
    for record in d["records"]:
        name = dns_record_name(record["name"], d["name"])
        values = await dns_record_values(name, record["type"])
        expected = record["value"]
        if record["type"] == "MX" and record.get("priority") is not None:
            expected = f"{record['priority']} {expected}"
        verified = normalize_dns_value(expected, record["type"]) in {
            normalize_dns_value(value, record["type"]) for value in values
        }
        records.append({**record, "status": "verified" if verified else "pending"})
    is_verified = all(record["status"] == "verified" for record in records)
    upd = {"status": "verified" if is_verified else "pending_dns", "records": records,
           "dmarc": await dmarc_record(d["name"]), "checked_at": now()}
    if is_verified and not d.get("verified_at"):
        upd["verified_at"] = now()
    await db.email_domains.update_one({"id": did}, {"$set": upd})
    return {**d, **upd}


def dns_record_name(name: str, domain: str) -> str:
    name = name.strip().rstrip(".").lower()
    domain = domain.lower()
    if name in ("", "@"):
        return domain
    if name == domain or name.endswith("." + domain):
        return name
    return f"{name}.{domain}"


def normalize_dns_value(value: str, record_type: str) -> str:
    normalized = value.strip().lower().rstrip(".")
    if record_type == "TXT":
        normalized = normalized.replace('" "', "").replace('"', "")
    return " ".join(normalized.split())


async def dns_record_values(name: str, record_type: str) -> list[str]:
    try:
        async with httpx.AsyncClient(timeout=6) as client:
            response = await client.get(
                "https://cloudflare-dns.com/dns-query",
                params={"name": name, "type": record_type},
                headers={"accept": "application/dns-json"},
            )
        response.raise_for_status()
        answer_payload = response.json()
        if not isinstance(answer_payload, dict):
            raise ValueError("Invalid DNS response")
        answers = answer_payload.get("Answer", [])
        if not isinstance(answers, list):
            raise ValueError("Invalid DNS response")
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(502, "Não foi possível consultar o DNS agora; tente novamente") from exc
    return [answer["data"].strip() for answer in answers if isinstance(answer, dict) and answer.get("data")]


@router.patch("/domains/{did}")
async def tracking(did: str, body: TrackingIn, user=Depends(require_member)):
    await own("email_domains", user["user_id"], did)
    raise HTTPException(409, "O rastreamento é configurado pelo administrador no servidor Postal")


@router.delete("/domains/{did}")
async def delete_domain(did: str, user=Depends(require_member)):
    await own("email_domains", user["user_id"], did)
    await db.email_domains.delete_one({"id": did})
    return {"ok": True}


# ---------------- API keys ----------------
class KeyIn(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    permission: str = Field(pattern="^(full|sending)$")
    domain_id: str | None = None


@router.get("/keys")
async def list_keys(user=Depends(require_member)):
    return await db.email_api_keys.find({"account": user["user_id"]}, {"_id": 0, "hash": 0}).sort("created_at", -1).to_list(100)


@router.post("/keys")
async def create_key(body: KeyIn, user=Depends(require_member)):
    if body.domain_id:
        await own("email_domains", user["user_id"], body.domain_id)
    raw = new_secret("xs_live_")
    k = {"id": "key_" + uuid.uuid4().hex[:12], "account": user["user_id"], "name": body.name, "permission": body.permission,
         "domain_id": body.domain_id, "prefix": raw[:14], "hash": hashlib.sha256(raw.encode()).hexdigest(),
         "revoked": False, "created_at": now(), "last_used_at": None}
    await db.email_api_keys.insert_one(k)
    k.pop("_id"), k.pop("hash")
    return {**k, "key": raw}  # full key shown only once


@router.delete("/keys/{kid}")
async def revoke_key(kid: str, user=Depends(require_member)):
    await own("email_api_keys", user["user_id"], kid)
    await db.email_api_keys.update_one({"id": kid}, {"$set": {"revoked": True, "revoked_at": now()}})
    return {"ok": True}


# ---------------- send + logs ----------------
class SendIn(BaseModel):
    from_: str = Field(alias="from", max_length=320)
    to: list[str] = Field(min_length=1, max_length=50)
    subject: str = Field(max_length=998)
    html: str | None = None
    text: str | None = None
    reply_to: str | None = None


@router.post("/send", dependencies=[Depends(rate_limit(30, 60))])
async def send(body: SendIn, user=Depends(require_member)):
    return await enqueue_email(user["user_id"], body.from_, body.to, body.subject, body.html, body.text,
                               body.reply_to, source="painel")


@router.get("/logs")
async def logs(user=Depends(require_member), status: str = "", domain: str = "", q: str = "", days: int = Query(30, le=365),
               page: int = Query(1, ge=1)):
    f: dict = {"account": user["user_id"], "created_at": {"$gte": now() - timedelta(days=days)}}
    if status:
        f["status"] = status
    if domain:
        f["domain"] = domain
    if q:
        import re
        rx = {"$regex": re.escape(q), "$options": "i"}
        f["$or"] = [{"subject": rx}, {"to": rx}, {"from": rx}, {"id": rx}]
    total = await db.emails.count_documents(f)
    items = await db.emails.find(f, {"_id": 0, "html": 0, "text": 0, "events": 0}).sort("created_at", -1) \
        .skip((page - 1) * 25).limit(25).to_list(25)
    return {"total": total, "page": page, "items": items}


@router.get("/logs/{eid}")
async def log_detail(eid: str, user=Depends(require_member)):
    return await own("emails", user["user_id"], eid)


@router.get("/metrics")
async def metrics(user=Depends(require_member), days: int = Query(30, le=365), domain: str = ""):
    acc = user["user_id"]
    match: dict = {"account": acc, "created_at": {"$gte": now() - timedelta(days=days)}}
    if domain:
        match["domain"] = domain
    by_status = {r["_id"]: r["n"] async for r in db.emails.aggregate([{"$match": match}, {"$group": {"_id": "$status", "n": {"$sum": 1}}}])}
    opened = await db.emails.count_documents({**match, "opened": True})
    clicked = await db.emails.count_documents({**match, "clicked": True})
    series = [r async for r in db.emails.aggregate([
        {"$match": match},
        {"$group": {"_id": {"$dateToString": {"format": "%Y-%m-%d", "date": "$created_at"}},
                    "total": {"$sum": 1},
                    "delivered": {"$sum": {"$cond": [{"$in": ["$status", ["delivered", "opened", "clicked"]]}, 1, 0]}},
                    "bounced": {"$sum": {"$cond": [{"$eq": ["$status", "bounced"]}, 1, 0]}}}},
        {"$sort": {"_id": 1}}])]
    total = sum(by_status.values())
    sent_like = total - by_status.get("queued", 0) - by_status.get("sending", 0)
    delivered = sum(by_status.get(s, 0) for s in ("delivered", "opened", "clicked"))
    rejected = sum(by_status.get(s, 0) for s in ("failed", "rejected", "suppressed"))
    usage = await db.email_usage.find({"account": acc}, NO_ID).sort("month", -1).to_list(500)
    return {"total": total, "by_status": by_status, "delivered": delivered, "bounced": by_status.get("bounced", 0),
            "rejected": rejected, "complained": by_status.get("complained", 0),
            "delivery_rate": round(delivered / sent_like * 100, 1) if sent_like else 0,
            "open_rate": round(opened / delivered * 100, 1) if delivered else 0,
            "click_rate": round(clicked / delivered * 100, 1) if delivered else 0,
            "series": [{"day": s["_id"], "total": s["total"], "delivered": s["delivered"], "bounced": s["bounced"]} for s in series],
            "usage": usage}


# ---------------- webhooks ----------------
class WebhookIn(BaseModel):
    url: str = Field(max_length=500)
    events: list[str] = Field(min_length=1)
    active: bool = True


def public_webhook(w: dict) -> dict:
    """The signing secret is shown only once, at creation; afterwards only a hint."""
    w = {k: v for k, v in w.items() if k not in ("_id", "secret", "account")}
    return w


@router.get("/webhooks")
async def list_webhooks(user=Depends(require_member)):
    rows = await db.email_webhooks.find({"account": user["user_id"]}, NO_ID).sort("created_at", -1).to_list(50)
    return [public_webhook(w) for w in rows]


@router.post("/webhooks")
async def create_webhook(body: WebhookIn, user=Depends(require_member)):
    safe_webhook_url(body.url)
    if any(e not in EVENTS for e in body.events):
        raise HTTPException(422, "Evento desconhecido")
    w = {"id": "wh_" + uuid.uuid4().hex[:12], "account": user["user_id"], **body.model_dump(),
         "secret": new_secret("whsec_"), "created_at": now()}
    w["secret_hint"] = w["secret"][:6] + "…" + w["secret"][-4:]
    await db.email_webhooks.insert_one(w)
    w.pop("_id")
    return w


@router.patch("/webhooks/{wid}")
async def update_webhook(wid: str, body: WebhookIn, user=Depends(require_member)):
    await own("email_webhooks", user["user_id"], wid)
    safe_webhook_url(body.url)
    await db.email_webhooks.update_one({"id": wid}, {"$set": body.model_dump()})
    return public_webhook(await own("email_webhooks", user["user_id"], wid))


@router.delete("/webhooks/{wid}")
async def delete_webhook(wid: str, user=Depends(require_member)):
    await own("email_webhooks", user["user_id"], wid)
    await db.email_webhooks.delete_one({"id": wid})
    return {"ok": True}


@router.get("/webhooks/{wid}/deliveries")
async def deliveries(wid: str, user=Depends(require_member)):
    await own("email_webhooks", user["user_id"], wid)
    return await db.webhook_deliveries.find({"webhook_id": wid}, NO_ID).sort("created_at", -1).to_list(50)


@router.post("/webhooks/{wid}/test")
async def test_webhook(wid: str, user=Depends(require_member)):
    w = await own("email_webhooks", user["user_id"], wid)
    await db.webhook_deliveries.insert_one({
        "id": "whd_" + uuid.uuid4().hex, "account": w["account"], "webhook_id": wid, "event": "webhook.test",
        "payload": {"type": "webhook.test", "created_at": now().isoformat(), "data": {"message": "Evento de teste da xesma"}},
        "status": "pending", "attempts": 0, "next_at": now(), "response_code": None, "error": None, "created_at": now()})
    return {"ok": True}


@router.post("/webhooks/deliveries/{did}/resend")
async def resend_delivery(did: str, user=Depends(require_member)):
    await own("webhook_deliveries", user["user_id"], did)
    await db.webhook_deliveries.update_one({"id": did}, {"$set": {"status": "pending", "next_at": now(), "attempts": 0}})
    return {"ok": True}


# ---------------- automations ----------------
class StepIn(BaseModel):
    delay_minutes: int = Field(ge=0, le=60 * 24 * 90)
    subject: str = Field(min_length=1, max_length=998)
    html: str = Field(min_length=1, max_length=100_000)


class TriggerIn(BaseModel):
    type: str = Field(pattern="^(event|schedule|manual)$")
    event: str = ""
    at: datetime | None = None
    recipients: list[str] = []


class AutomationIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    from_: str = Field(alias="from", max_length=320)
    trigger: TriggerIn
    steps: list[StepIn] = Field(min_length=1, max_length=10)
    status: str = Field("active", pattern="^(active|paused)$")


class RunIn(BaseModel):
    email: str = Field(max_length=320)
    data: dict = {}


def _auto_doc(body: AutomationIn) -> dict:
    d = body.model_dump(by_alias=True)
    if d["trigger"]["at"] and d["trigger"]["at"].tzinfo is None:
        d["trigger"]["at"] = d["trigger"]["at"].replace(tzinfo=timezone.utc)
    if body.trigger.type == "event" and not body.trigger.event.strip():
        raise HTTPException(422, "Informe o nome do evento")
    if body.trigger.type == "schedule" and (not body.trigger.at or not body.trigger.recipients):
        raise HTTPException(422, "Agendamento precisa de data e destinatários")
    return d


@router.get("/automations")
async def list_automations(user=Depends(require_member)):
    out = []
    async for a in db.email_automations.find({"account": user["user_id"]}, NO_ID).sort("created_at", -1):
        a["runs"] = await db.automation_runs.count_documents({"automation_id": a["id"]})
        out.append(a)
    return out


@router.post("/automations")
async def create_automation(body: AutomationIn, user=Depends(require_member)):
    a = {"id": "auto_" + uuid.uuid4().hex[:12], "account": user["user_id"], **_auto_doc(body), "fired": False, "created_at": now()}
    await db.email_automations.insert_one(a)
    a.pop("_id")
    return a


@router.put("/automations/{aid}")
async def update_automation(aid: str, body: AutomationIn, user=Depends(require_member)):
    await own("email_automations", user["user_id"], aid)
    await db.email_automations.update_one({"id": aid}, {"$set": {**_auto_doc(body), "fired": False}})
    return await own("email_automations", user["user_id"], aid)


@router.delete("/automations/{aid}")
async def delete_automation(aid: str, user=Depends(require_member)):
    await own("email_automations", user["user_id"], aid)
    await db.email_automations.delete_one({"id": aid})
    await db.automation_runs.update_many({"automation_id": aid, "status": "active"}, {"$set": {"status": "canceled"}})
    return {"ok": True}


@router.post("/automations/{aid}/run")
async def run_automation(aid: str, body: RunIn, user=Depends(require_member)):
    a = await own("email_automations", user["user_id"], aid)
    if a["status"] != "active":
        raise HTTPException(409, "Automação pausada")
    return {"run_id": await start_run(a, body.email.strip().lower(), body.data, "manual")}


@router.get("/automations/{aid}/runs")
async def automation_runs(aid: str, user=Depends(require_member)):
    await own("email_automations", user["user_id"], aid)
    return await db.automation_runs.find({"automation_id": aid}, NO_ID).sort("created_at", -1).to_list(50)


# ---------------- inboxes (configuration only — inbound not enabled) ----------------
class InboxIn(BaseModel):
    local_part: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9._-]+$")
    domain_id: str
    forward_to: str = ""
    label: str = Field("", max_length=60)


@router.get("/inboxes")
async def list_inboxes(user=Depends(require_member)):
    return await db.email_inboxes.find({"account": user["user_id"]}, NO_ID).to_list(100)


@router.post("/inboxes")
async def create_inbox(body: InboxIn, user=Depends(require_member)):
    d = await own("email_domains", user["user_id"], body.domain_id)
    i = {"id": "inb_" + uuid.uuid4().hex[:12], "account": user["user_id"], **body.model_dump(),
         "address": f"{body.local_part}@{d['name']}", "receiving": False, "created_at": now()}
    await db.email_inboxes.insert_one(i)
    i.pop("_id")
    return i


@smtp_router.get("/smtp")
async def get_smtp(user=Depends(require_member)):
    row = await db.smtp_settings.find_one({"account": user["user_id"]}, {"_id": 0, "password": 0})
    return row or None


@smtp_router.post("/smtp")
async def save_smtp(body: SmtpIn, user=Depends(require_member)):
    row = {"account": user["user_id"], **body.model_dump(exclude={"password"}),
           "password": smtp_encrypt(body.password) if body.password else "",
           "updated_at": now()}
    await db.smtp_settings.update_one({"account": user["user_id"]}, {"$set": row}, upsert=True)
    row.pop("password", None)
    row.pop("_id", None)
    return row


@smtp_router.post("/smtp/test")
async def test_smtp(user=Depends(require_member)):
    row = await db.smtp_settings.find_one({"account": user["user_id"]})
    if not row:
        raise HTTPException(409, "Configure o servidor SMTP antes de testar")
    message = smtp_message(sender=row["sender"], to=[row["sender"]], subject="Teste SMTP Xesma",
                           text="Conexao SMTP propria configurada com sucesso.", html="<p>Conexao SMTP propria configurada com sucesso.</p>")
    try:
        await run_in_threadpool(smtp_send, row, message)
    except (smtplib.SMTPException, OSError) as exc:
        raise HTTPException(502, f"Falha SMTP: {type(exc).__name__}") from exc
    return {"ok": True, "message": "E-mail de teste aceito pelo servidor SMTP"}


@router.delete("/inboxes/{iid}")
async def delete_inbox(iid: str, user=Depends(require_member)):
    await own("email_inboxes", user["user_id"], iid)
    await db.email_inboxes.delete_one({"id": iid})
    return {"ok": True}


# ---------------- billing (usage, invoiced at month end) ----------------
async def close_months(acc: str, currency: str) -> None:
    current = month_key()
    months: dict[str, int] = {}
    async for u in db.email_usage.find({"account": acc, "month": {"$lt": current}}):
        months[u["month"]] = months.get(u["month"], 0) + u.get("cost_brl_cents", 0)
    for m, brl in months.items():
        if brl <= 0:
            continue
        y, mo = map(int, m.split("-"))
        end = datetime(y + (mo == 12), mo % 12 + 1, 1, tzinfo=timezone.utc)
        cur = currency.lower() if currency.lower() in RATES else "brl"
        await db.email_invoices.update_one({"account": acc, "month": m}, {"$setOnInsert": {
            "id": "inv_" + uuid.uuid4().hex[:12], "account": acc, "month": m, "amount_brl_cents": brl, "currency": cur.upper(),
            "amount_cents": max(int(round(brl * RATES[cur])), 1), "status": "open", "created_at": now(),
            "due_at": end + timedelta(days=INVOICE_GRACE_DAYS)}}, upsert=True)


@router.get("/billing")
async def billing(user=Depends(require_member)):
    acc = user["user_id"]
    prof = await db.profiles.find_one({"user_id": acc}, {"currency": 1}) or {}
    await close_months(acc, prof.get("currency", "BRL"))
    cur = await db.email_usage.find({"account": acc, "month": month_key()}, NO_ID).to_list(100)
    return {"price_per_email_brl_cents": PRICE_PER_EMAIL_BRL_CENTS, "free_domain_id": await free_domain_id(acc),
            "current_month": month_key(), "current": cur,
            "current_total_brl_cents": sum(u.get("cost_brl_cents", 0) for u in cur),
            "invoices": await db.email_invoices.find({"account": acc}, NO_ID).sort("month", -1).to_list(36)}


class PayIn(BaseModel):
    origin_url: str = Field(max_length=300)


@router.post("/billing/invoices/{iid}/pay")
async def pay_invoice(iid: str, body: PayIn, user=Depends(require_member)):
    inv = await own("email_invoices", user["user_id"], iid)
    if inv["status"] == "paid":
        raise HTTPException(409, "Fatura já paga")
    if not body.origin_url.startswith(("https://", "http://localhost")):
        raise HTTPException(400, "Origem inválida")
    import payments
    payments.stripe_ready()
    s = await run_in_threadpool(lambda: stripe.checkout.Session.create(
        mode="payment", line_items=[{"quantity": 1, "price_data": {
            "currency": inv["currency"].lower(), "unit_amount": inv["amount_cents"],
            "product_data": {"name": f"xesma Email API — consumo {inv['month']}"}}}],
        success_url=f"{body.origin_url}/app/email_api/faturamento?paid=1",
        cancel_url=f"{body.origin_url}/app/email_api/faturamento",
        metadata={"kind": "email_invoice", "invoice_id": iid, "user_id": user["user_id"]}))
    await db.email_invoices.update_one({"id": iid}, {"$set": {"session_id": s.id}})
    return {"url": s.url}
