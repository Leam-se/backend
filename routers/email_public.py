"""Public Email API v1 (API-key auth) and the sending provider's delivery webhook."""
import hashlib
import json
import os
import time
from collections import defaultdict, deque

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from pymongo.errors import DuplicateKeyError
from svix.webhooks import Webhook, WebhookVerificationError

from lib.db import db
from lib.email_service import STATUS_RANK, emit, enqueue_email, now, public_email, start_run

router = APIRouter()
_key_hits: dict[str, deque] = defaultdict(deque)


async def api_key(request: Request) -> dict:
    auth = request.headers.get("authorization", "")
    raw = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    if not raw.startswith("xs_"):
        raise HTTPException(401, "API key ausente. Use Authorization: Bearer xs_live_...")
    k = await db.email_api_keys.find_one({"hash": hashlib.sha256(raw.encode()).hexdigest(), "revoked": False})
    if not k:
        raise HTTPException(401, "API key inválida ou revogada")
    prof = await db.profiles.find_one({"user_id": k["account"]}, {"blocked": 1})
    if prof and prof.get("blocked"):
        raise HTTPException(403, "Conta suspensa")
    q, t = _key_hits[k["id"]], time.monotonic()
    while q and t - q[0] > 60:
        q.popleft()
    if len(q) >= 120:
        raise HTTPException(429, "Limite de 120 requisições por minuto por chave")
    q.append(t)
    await db.email_api_keys.update_one({"id": k["id"]}, {"$set": {"last_used_at": now()}})
    return k


class V1Email(BaseModel):
    from_: str = Field(alias="from", max_length=320)
    to: list[str] | str
    subject: str = Field(max_length=998)
    html: str | None = None
    text: str | None = None
    reply_to: str | None = None
    tags: dict[str, str] = {}


@router.post("/v1/emails", status_code=202)
async def v1_send(body: V1Email, key=Depends(api_key)):
    to = [body.to] if isinstance(body.to, str) else body.to
    if key.get("domain_id"):
        d = await db.email_domains.find_one({"id": key["domain_id"]})
        if not d or not body.from_.lower().rstrip(">").endswith("@" + d["name"]):
            raise HTTPException(403, "Esta chave só pode enviar pelo domínio vinculado")
    return await enqueue_email(key["account"], body.from_, to, body.subject, body.html, body.text, body.reply_to,
                               source="api", key_id=key["id"], tags=body.tags)


@router.get("/v1/emails/{eid}")
async def v1_get(eid: str, key=Depends(api_key)):
    if key["permission"] != "full":
        raise HTTPException(403, "Chave apenas de envio")
    e = await db.emails.find_one({"id": eid, "account": key["account"]}, {"_id": 0})
    if not e:
        raise HTTPException(404, "E-mail não encontrado")
    return {**public_email(e), "opened": e["opened"], "clicked": e["clicked"],
            "events": [{"type": x["type"], "at": x["at"]} for x in e["events"]]}


class V1Event(BaseModel):
    event: str = Field(min_length=1, max_length=80)
    email: str = Field(max_length=320)
    data: dict = {}


@router.post("/v1/events", status_code=202)
async def v1_event(body: V1Event, key=Depends(api_key)):
    runs = []
    async for a in db.email_automations.find({"account": key["account"], "status": "active",
                                              "trigger.type": "event", "trigger.event": body.event}):
        runs.append(await start_run(a, body.email.strip().lower(), body.data, f"event:{body.event}"))
    return {"event": body.event, "runs_started": len(runs), "run_ids": runs}


@router.get("/v1/domains")
async def v1_domains(key=Depends(api_key)):
    return [{"id": d["id"], "name": d["name"], "status": d["status"]}
            async for d in db.email_domains.find({"account": key["account"]})]


# ---------------- provider webhook (Resend → xesma) ----------------
MAP = {"email.delivered": ("delivered", "email.delivered"), "email.bounced": ("bounced", "email.bounced"),
       "email.complained": ("complained", "email.complained"), "email.failed": ("failed", "email.failed"),
       "email.delivery_delayed": ("delayed", "email.delivery_delayed"), "email.opened": ("opened", "email.opened"),
       "email.clicked": ("clicked", "email.clicked"), "email.suppressed": ("failed", "email.failed")}


async def webhook_secret() -> str:
    cfg = await db.provider_config.find_one({"_id": "resend"}) or {}
    return os.environ.get("RESEND_WEBHOOK_SECRET") or cfg.get("webhook_secret", "")


@router.post("/email-provider/webhook", status_code=204)
async def provider_webhook(request: Request):
    raw = await request.body()
    secret = await webhook_secret()
    if not secret:
        raise HTTPException(503, "Webhook do provedor não configurado")
    try:
        Webhook(secret).verify(raw, dict(request.headers))
    except WebhookVerificationError:
        raise HTTPException(400, "Assinatura inválida")
    try:
        await db.provider_events.insert_one({"_id": request.headers.get("svix-id"), "at": now()})
    except DuplicateKeyError:
        return Response(status_code=204)
    ev = json.loads(raw)
    t, data = ev.get("type", ""), ev.get("data", {})
    if t == "domain.updated":
        st = data.get("status")
        if st:
            await db.email_domains.update_one({"provider_id": data.get("id")}, {"$set": {"status": st}})
        return Response(status_code=204)
    if t not in MAP:
        return Response(status_code=204)
    e = await db.emails.find_one({"provider_id": data.get("email_id")})
    if not e:
        return Response(status_code=204)
    status, out_event = MAP[t]
    detail = (data.get("bounce") or {}).get("message") or (data.get("click") or {}).get("link") or ""
    upd: dict = {"updated_at": now()}
    if t == "email.opened":
        upd["opened"] = True
    if t == "email.clicked":
        upd["clicked"] = upd["opened"] = True
    if STATUS_RANK.get(status, 0) >= STATUS_RANK.get(e["status"], 0):
        upd["status"] = status
    if status in ("bounced", "complained", "failed") and detail:
        upd["error"] = detail
    await db.emails.update_one({"id": e["id"]}, {"$set": upd, "$push": {"events": {"type": status, "at": now(), "detail": detail}}})
    if status in ("bounced", "complained"):
        for rc in data.get("to", []):
            await db.email_suppressions.update_one({"account": e["account"], "email": rc.lower()},
                                                   {"$set": {"reason": status, "at": now()}}, upsert=True)
    await emit(e["account"], out_event, {**public_email(e), "status": upd.get("status", e["status"]), "detail": detail})
    return Response(status_code=204)
