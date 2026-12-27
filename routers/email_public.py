"""Public Email API v1 (API-key auth) and the sending provider's delivery webhook."""
import hashlib
import hmac
import json
import time
from collections import defaultdict, deque

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from pymongo.errors import DuplicateKeyError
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


# ---------------- Postal delivery webhook ----------------
POSTAL_STATUS_MAP = {
    "sent": ("delivered", "email.delivered"),
    "messagesent": ("delivered", "email.delivered"),
    "messagedelivered": ("delivered", "email.delivered"),
    "delayed": ("delayed", "email.delivery_delayed"),
    "messagedelayed": ("delayed", "email.delivery_delayed"),
    "deliveryfailed": ("failed", "email.failed"),
    "messagedeliveryfailed": ("failed", "email.failed"),
    "held": ("delayed", "email.delivery_delayed"),
    "messageheld": ("delayed", "email.delivery_delayed"),
}


def postal_event(payload: dict) -> tuple[str, dict, str] | None:
    message = payload.get("message") or payload.get("original_message") or {}
    if not isinstance(message, dict):
        return None
    event = str(payload.get("event") or payload.get("type") or "").replace("_", "").lower()
    status = str(payload.get("status") or "").replace("_", "").lower()
    original = payload.get("original_message")
    if (isinstance(original, dict) and payload.get("bounce")) or "messagebounced" in event:
        if isinstance(original, dict):
            return "bounced", original, "email.bounced"
    if payload.get("url") and message:
        return "clicked", message, "email.clicked"
    if payload.get("ip_address") and message:
        return "opened", message, "email.opened"
    mapped = POSTAL_STATUS_MAP.get(event) or POSTAL_STATUS_MAP.get(status)
    if mapped:
        return mapped[0], message, mapped[1]
    return None


@router.post("/email-provider/webhook/{token}", status_code=204)
async def postal_webhook(token: str, request: Request):
    config = await db.provider_config.find_one({"_id": "postal"}, {"webhook_token_hash": 1})
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    if not config or not config.get("webhook_token_hash") or not hmac.compare_digest(
        token_hash, config["webhook_token_hash"]
    ):
        raise HTTPException(401, "Webhook token inválido")

    raw = await request.body()
    try:
        payload = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(400, "Payload Postal inválido") from exc
    if not isinstance(payload, dict):
        raise HTTPException(400, "Payload Postal inválido")

    event = postal_event(payload)
    if event is None:
        return Response(status_code=204)
    status, message, out_event = event
    tag = str(message.get("tag") or "")
    email = None
    if tag:
        email = await db.emails.find_one({"id": tag})
    if email is None and message.get("message_id"):
        email = await db.emails.find_one({"provider_id": message["message_id"]})
    if email is None:
        raise HTTPException(404, "Mensagem Postal não encontrada")

    try:
        event_id = hashlib.sha256(raw).hexdigest()
        await db.provider_events.insert_one({"_id": f"postal:{event_id}", "at": now()})
    except DuplicateKeyError:
        return Response(status_code=204)

    detail = str(payload.get("details") or payload.get("url") or "")
    upd: dict = {"updated_at": now()}
    if status == "opened":
        upd["opened"] = True
    if status == "clicked":
        upd["clicked"] = upd["opened"] = True
    if STATUS_RANK.get(status, 0) >= STATUS_RANK.get(email["status"], 0):
        upd["status"] = status
    if status in ("bounced", "failed") and detail:
        upd["error"] = detail
    await db.emails.update_one(
        {"id": email["id"]},
        {"$set": upd, "$push": {"events": {"type": status, "at": now(), "detail": detail}}},
    )
    if status == "bounced":
        recipient = str(message.get("to") or "").lower()
        if recipient:
            await db.email_suppressions.update_one(
                {"account": email["account"], "email": recipient},
                {"$set": {"reason": status, "at": now()}},
                upsert=True,
            )
    await emit(email["account"], out_event, {**public_email(email), "status": upd.get("status", email["status"]), "detail": detail})
    return Response(status_code=204)
