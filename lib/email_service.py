"""Email API core: validation + enqueue, usage billing, customer webhooks, and the background worker."""
import asyncio
import hashlib
import hmac
import ipaddress
import json
import logging
import re
import secrets
import socket
import uuid
from datetime import datetime, timedelta, timezone
from email.utils import parseaddr
from urllib.parse import urlparse

import httpx
from fastapi import HTTPException

from lib.db import db
from lib.email_provider import ProviderError, get_email_api_provider

logger = logging.getLogger("email_service")

PRICE_PER_EMAIL_BRL_CENTS = 1          # R$ 0,010 per e-mail (per recipient) on paid domains
MAX_RECIPIENTS = 50
DAILY_CAP = 5000                        # anti-abuse cap per account per day
MAX_HTML = 512 * 1024
MAX_ATTEMPTS = 4
INVOICE_GRACE_DAYS = 10
EMAIL_RE = re.compile(r"^[^@\s<>]+@[^@\s<>]+\.[A-Za-z]{2,}$")
STATUS_RANK = {"queued": 0, "sending": 1, "sent": 2, "delayed": 3, "delivered": 4, "opened": 5, "clicked": 6,
               "bounced": 7, "complained": 7, "failed": 7, "rejected": 7, "suppressed": 7}
EVENTS = ["email.queued", "email.sent", "email.delivered", "email.delivery_delayed", "email.bounced",
          "email.complained", "email.failed", "email.opened", "email.clicked", "domain.verified"]


def now() -> datetime:
    return datetime.now(timezone.utc)


def month_key(dt: datetime | None = None) -> str:
    return (dt or now()).strftime("%Y-%m")


def render(tpl: str, data: dict) -> str:
    return re.sub(r"\{\{\s*(\w+)\s*\}\}", lambda m: str(data.get(m.group(1), "")), tpl or "")


async def free_domain_id(account: str) -> str | None:
    d = await db.email_domains.find_one({"account": account}, sort=[("created_at", 1)])
    return d["id"] if d else None


async def prepare_postal_domain(domain: dict) -> dict:
    if domain.get("provider") == "postal":
        return domain
    update = {
        "provider": "postal",
        "provider_id": None,
        "status": "pending_setup",
        "records": [],
        "legacy_records": domain.get("records", []),
        "region": None,
        "open_tracking": False,
        "click_tracking": False,
        "dmarc": None,
        "verified_at": None,
    }
    await db.email_domains.update_one(
        {"id": domain["id"], "account": domain["account"]},
        {"$set": update},
    )
    return {**domain, **update}


async def overdue(account: str) -> bool:
    return bool(await db.email_invoices.find_one({"account": account, "status": "open", "due_at": {"$lt": now()}}))


async def enqueue_email(account: str, sender: str, to: list[str], subject: str, html: str | None, text: str | None,
                        reply_to: str | None = None, source: str = "api", key_id: str | None = None,
                        automation_id: str | None = None, tags: dict | None = None) -> dict:
    """Validate everything server-side and queue the e-mail. Raises HTTPException with a clear message."""
    addr = parseaddr(sender)[1].lower()
    if not EMAIL_RE.match(addr):
        raise HTTPException(422, "Remetente inválido")
    dom_name = addr.split("@", 1)[1]
    postal = await db.provider_config.find_one({"_id": "postal"}, {"last_test_at": 1})
    if not postal or not postal.get("last_test_at"):
        raise HTTPException(503, "O servidor Postal ainda não foi configurado e testado pelo administrador")
    domain = await db.email_domains.find_one({"account": account, "name": dom_name})
    if not domain:
        raise HTTPException(403, f"O domínio {dom_name} não pertence a esta conta")
    if domain.get("provider") != "postal":
        raise HTTPException(403, "Este domínio ainda não foi configurado no Postal da Xesma")
    if domain.get("status") != "verified":
        raise HTTPException(403, f"O domínio {dom_name} ainda não foi verificado (SPF/DKIM)")
    rcpts = list(dict.fromkeys(t.strip().lower() for t in to if t.strip()))
    if not rcpts or len(rcpts) > MAX_RECIPIENTS:
        raise HTTPException(422, f"Informe de 1 a {MAX_RECIPIENTS} destinatários")
    bad = [t for t in rcpts if not EMAIL_RE.match(t)]
    if bad:
        raise HTTPException(422, f"Destinatário inválido: {bad[0]}")
    if not subject.strip() or len(subject) > 998:
        raise HTTPException(422, "Assunto obrigatório (até 998 caracteres)")
    if not (html or text):
        raise HTTPException(422, "Informe html ou text")
    if len((html or "") + (text or "")) > MAX_HTML:
        raise HTTPException(413, "Conteúdo maior que 512 KB")
    if await overdue(account):
        raise HTTPException(402, "Há uma fatura vencida do Email API. Pague para voltar a enviar.")
    day = now().replace(hour=0, minute=0, second=0, microsecond=0)
    if await db.emails.count_documents({"account": account, "created_at": {"$gte": day}}) >= DAILY_CAP:
        raise HTTPException(429, f"Limite diário de {DAILY_CAP} e-mails atingido")
    suppressed = {s["email"] async for s in db.email_suppressions.find({"account": account, "email": {"$in": rcpts}})}
    allowed = [t for t in rcpts if t not in suppressed]
    eid = "em_" + uuid.uuid4().hex
    doc = {"id": eid, "account": account, "domain_id": domain["id"], "domain": dom_name, "from": sender, "to": rcpts,
           "subject": subject, "html": html, "text": text, "reply_to": reply_to, "source": source, "key_id": key_id,
           "automation_id": automation_id, "tags": tags or {}, "status": "queued" if allowed else "suppressed",
           "attempts": 0, "next_attempt_at": now(), "provider_id": None, "error": None if allowed else
           "Todos os destinatários estão na lista de supressão (bounce/reclamação)", "response_code": None,
           "opened": False, "clicked": False, "created_at": now(), "updated_at": now(),
           "events": [{"type": "queued", "at": now(), "detail": f"{len(allowed)} destinatário(s)"}],
           "skipped": sorted(suppressed)}
    if allowed:
        doc["to"] = allowed
    await db.emails.insert_one(doc)
    await emit(account, "email.queued" if allowed else "email.failed", public_email(doc))
    return public_email(doc)


def public_email(d: dict) -> dict:
    return {"id": d["id"], "from": d["from"], "to": d["to"], "subject": d["subject"], "status": d["status"],
            "domain": d["domain"], "created_at": d["created_at"], "error": d.get("error")}


async def record_usage(email: dict) -> None:
    free = await free_domain_id(email["account"]) == email["domain_id"]
    n = len(email["to"])
    await db.email_usage.update_one(
        {"account": email["account"], "domain_id": email["domain_id"], "month": month_key()},
        {"$inc": {"emails": n, "billable": 0 if free else n, "cost_brl_cents": 0 if free else n * PRICE_PER_EMAIL_BRL_CENTS},
         "$set": {"domain": email["domain"]}}, upsert=True)


# ---------------- customer webhooks ----------------
def safe_webhook_url(url: str) -> None:
    """Block SSRF: https only, public hosts only."""
    p = urlparse(url)
    if p.scheme != "https" or not p.hostname:
        raise HTTPException(422, "Use uma URL https:// pública")
    try:
        for info in socket.getaddrinfo(p.hostname, None):
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                raise HTTPException(422, "URL aponta para um endereço interno")
    except socket.gaierror:
        raise HTTPException(422, "Não foi possível resolver o host da URL")


def sign_payload(secret: str, body: str, ts: int) -> str:
    return hmac.new(secret.encode(), f"{ts}.{body}".encode(), hashlib.sha256).hexdigest()


async def emit(account: str, event: str, data: dict) -> None:
    async for wh in db.email_webhooks.find({"account": account, "active": True, "events": event}):
        await db.webhook_deliveries.insert_one({
            "id": "whd_" + uuid.uuid4().hex, "account": account, "webhook_id": wh["id"], "event": event,
            "payload": {"type": event, "created_at": now().isoformat(), "data": json.loads(json.dumps(data, default=str))},
            "status": "pending", "attempts": 0, "next_at": now(), "response_code": None, "error": None,
            "created_at": now(), "delivered_at": None})


async def deliver(d: dict) -> None:
    wh = await db.email_webhooks.find_one({"id": d["webhook_id"]})
    if not wh:
        await db.webhook_deliveries.update_one({"id": d["id"]}, {"$set": {"status": "failed", "error": "Webhook removido"}})
        return
    body = json.dumps(d["payload"], separators=(",", ":"))
    ts = int(now().timestamp())
    headers = {"Content-Type": "application/json", "User-Agent": "xesma-webhooks/1.0", "X-Xesma-Event": d["event"],
               "X-Xesma-Delivery": d["id"], "X-Xesma-Signature": f"t={ts},v1={sign_payload(wh['secret'], body, ts)}"}
    code, err = None, None
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=False) as c:
            r = await c.post(wh["url"], content=body, headers=headers)
        code = r.status_code
        ok = 200 <= code < 300
        if not ok:
            err = f"HTTP {code}"
    except httpx.HTTPError as e:
        ok, err = False, type(e).__name__
    attempts = d["attempts"] + 1
    if ok:
        upd = {"status": "delivered", "delivered_at": now()}
    elif attempts >= 6:
        upd = {"status": "failed"}
    else:
        upd = {"status": "pending", "next_at": now() + timedelta(seconds=30 * 2 ** attempts)}
    await db.webhook_deliveries.update_one({"id": d["id"]}, {"$set": {**upd, "attempts": attempts, "response_code": code,
                                                                       "error": err, "last_attempt_at": now()}})


# ---------------- worker ----------------
async def send_one(e: dict) -> None:
    payload = {"from": e["from"], "to": e["to"], "subject": e["subject"],
               "tags": [{"name": "xesma_email_id", "value": e["id"]}]}
    for k in ("html", "text", "reply_to"):
        if e.get(k):
            payload[k] = e[k]
    attempts = e["attempts"] + 1
    try:
        provider = await get_email_api_provider()
        pid = await provider.send(payload, e["id"])
    except ProviderError as err:
        if err.ambiguous:
            await db.emails.update_one({"id": e["id"]}, {
                "$set": {"status": "delayed", "attempts": attempts, "response_code": err.status, "error": err.message,
                         "updated_at": now()},
                "$push": {"events": {"type": "delayed", "at": now(), "detail": err.message}}})
            await emit(e["account"], "email.delivery_delayed", {**public_email(e), "status": "delayed", "error": err.message})
            return
        if err.retryable and attempts < MAX_ATTEMPTS:
            await db.emails.update_one({"id": e["id"]}, {
                "$set": {"status": "queued", "attempts": attempts, "response_code": err.status, "error": err.message,
                         "next_attempt_at": now() + timedelta(seconds=20 * 2 ** attempts), "updated_at": now()},
                "$push": {"events": {"type": "retry", "at": now(), "detail": f"{err.status}: {err.message}"}}})
        else:
            await db.emails.update_one({"id": e["id"]}, {
                "$set": {"status": "failed", "attempts": attempts, "response_code": err.status, "error": err.message,
                         "updated_at": now()},
                "$push": {"events": {"type": "failed", "at": now(), "detail": f"{err.status}: {err.message}"}}})
            await emit(e["account"], "email.failed", {**public_email(e), "status": "failed", "error": err.message})
        return
    await db.emails.update_one({"id": e["id"]}, {
        "$set": {"status": "sent", "attempts": attempts, "provider_id": pid, "response_code": 200, "error": None,
                 "sent_at": now(), "updated_at": now()},
        "$push": {"events": {"type": "sent", "at": now(), "detail": f"Aceito pelo provedor ({pid})"}}})
    await record_usage(e)
    await emit(e["account"], "email.sent", {**public_email(e), "status": "sent"})


async def run_automation_steps() -> None:
    async for run in db.automation_runs.find({"status": "active", "next_at": {"$lte": now()}}).limit(20):
        auto = await db.email_automations.find_one({"id": run["automation_id"]})
        if not auto or auto["status"] != "active":
            await db.automation_runs.update_one({"id": run["id"]}, {"$set": {"status": "canceled"}})
            continue
        step = auto["steps"][run["step"]]
        data = {**run.get("data", {}), "email": run["email"]}
        try:
            em = await enqueue_email(run["account"], auto["from"], [run["email"]], render(step["subject"], data),
                                     render(step["html"], data), None, source="automation", automation_id=auto["id"])
            entry = {"step": run["step"], "at": now(), "email_id": em["id"], "ok": True, "detail": "E-mail na fila"}
        except HTTPException as ex:
            entry = {"step": run["step"], "at": now(), "email_id": None, "ok": False, "detail": ex.detail}
        nxt = run["step"] + 1
        upd = {"step": nxt, "updated_at": now()}
        if nxt >= len(auto["steps"]) or not entry["ok"]:
            upd["status"] = "completed" if entry["ok"] else "failed"
        else:
            upd["next_at"] = now() + timedelta(minutes=auto["steps"][nxt]["delay_minutes"])
        await db.automation_runs.update_one({"id": run["id"]}, {"$set": upd, "$push": {"history": entry}})


async def start_run(auto: dict, email: str, data: dict, trigger: str) -> str:
    rid = "run_" + uuid.uuid4().hex[:16]
    first = auto["steps"][0]["delay_minutes"] if auto["steps"] else 0
    await db.automation_runs.insert_one({"id": rid, "account": auto["account"], "automation_id": auto["id"], "email": email,
                                         "data": data, "trigger": trigger, "step": 0, "status": "active",
                                         "next_at": now() + timedelta(minutes=first), "history": [], "created_at": now()})
    return rid


async def fire_schedules() -> None:
    async for a in db.email_automations.find({"status": "active", "trigger.type": "schedule", "fired": {"$ne": True},
                                              "trigger.at": {"$lte": now()}}):
        await db.email_automations.update_one({"id": a["id"]}, {"$set": {"fired": True}})
        for rc in a["trigger"].get("recipients", []):
            await start_run(a, rc, {}, "schedule")


async def worker_loop() -> None:
    while True:
        try:
            for _ in range(20):
                e = await db.emails.find_one_and_update(
                    {"status": "queued", "next_attempt_at": {"$lte": now()}},
                    {"$set": {"status": "sending", "updated_at": now()}}, sort=[("next_attempt_at", 1)])
                if not e:
                    break
                await send_one(e)
            await fire_schedules()
            await run_automation_steps()
            async for d in db.webhook_deliveries.find({"status": "pending", "next_at": {"$lte": now()}}).limit(20):
                await deliver(d)
            # recover e-mails stuck in "sending" (process restart)
            await db.emails.update_many({"status": "sending", "updated_at": {"$lt": now() - timedelta(minutes=5)}},
                                        {"$set": {"status": "queued", "next_attempt_at": now()}})
        except Exception:
            logger.exception("email worker iteration failed")
        await asyncio.sleep(2)


def new_secret(prefix: str) -> str:
    return prefix + secrets.token_urlsafe(32)
