"""CRM de Vendas: pipelines (customisable stages), deals with drag-and-drop moves, contacts, companies,
unified activity history, sellers, automations and the sales dashboard. Every query is scoped to the
signed-in account; deletes are soft (deleted_at)."""
import re
import uuid

from fastapi import APIRouter, Depends, HTTPException

from lib import crm_automation as auto
from lib.authz import require_member
from lib.db import db
from lib.email_service import now
from models.crm import (ActivityIn, AutomationIn, CompanyIn, ContactIn, DealIn, MoveIn, PipelineIn, SellerIn,
                        SettingsIn)

router = APIRouter(prefix="/crm")
NO_ID = {"_id": 0}
DEFAULT_STAGES = [("Lead", "open", 10), ("Qualificado", "open", 30), ("Proposta Enviada", "open", 50),
                  ("Negociação", "open", 75), ("Ganho", "won", 100), ("Perdido", "lost", 0)]


def oid(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:14]}"


def acc(user: dict) -> str:
    return user["user_id"]


async def owned(coll: str, account: str, id_: str | None, label: str) -> dict | None:
    if not id_:
        return None
    d = await db[coll].find_one({"id": id_, "account": account, "deleted_at": None}, NO_ID)
    if not d:
        raise HTTPException(404, f"{label} não encontrado")
    return d


async def ensure_default_pipeline(account: str) -> None:
    if await db.crm_pipelines.count_documents({"account": account, "deleted_at": None}, limit=1):
        return
    await db.crm_pipelines.insert_one({
        "id": oid("pip"), "account": account, "name": "Funil de vendas", "created_at": now(), "deleted_at": None,
        "stages": [{"id": oid("stg"), "name": n, "kind": k, "probability": p} for n, k, p in DEFAULT_STAGES]})


# ---------- pipelines ----------

@router.get("/pipelines")
async def list_pipelines(user=Depends(require_member)):
    await ensure_default_pipeline(acc(user))
    return await db.crm_pipelines.find({"account": acc(user), "deleted_at": None}, NO_ID).sort("created_at", 1).to_list(50)


def build_stages(body: PipelineIn) -> list[dict]:
    if not any(s.kind == "won" for s in body.stages) or not any(s.kind == "lost" for s in body.stages):
        raise HTTPException(422, "O funil precisa de uma etapa de Ganho e uma de Perdido")
    return [{"id": s.id or oid("stg"), "name": s.name.strip(), "kind": s.kind, "probability": s.probability} for s in body.stages]


@router.post("/pipelines")
async def create_pipeline(body: PipelineIn, user=Depends(require_member)):
    p = {"id": oid("pip"), "account": acc(user), "name": body.name.strip(), "stages": build_stages(body),
         "created_at": now(), "deleted_at": None}
    await db.crm_pipelines.insert_one(p)
    p.pop("_id", None)
    return p


@router.put("/pipelines/{pid}")
async def update_pipeline(pid: str, body: PipelineIn, user=Depends(require_member)):
    p = await owned("crm_pipelines", acc(user), pid, "Funil")
    stages = build_stages(body)
    removed = {s["id"] for s in p["stages"]} - {s["id"] for s in stages}
    if removed and await db.crm_deals.count_documents({"pipeline_id": pid, "stage_id": {"$in": list(removed)}, "deleted_at": None}, limit=1):
        raise HTTPException(409, "Mova os negócios antes de remover uma etapa que ainda tem negócios")
    await db.crm_pipelines.update_one({"id": pid}, {"$set": {"name": body.name.strip(), "stages": stages}})
    return await owned("crm_pipelines", acc(user), pid, "Funil")


@router.delete("/pipelines/{pid}")
async def delete_pipeline(pid: str, user=Depends(require_member)):
    await owned("crm_pipelines", acc(user), pid, "Funil")
    if await db.crm_pipelines.count_documents({"account": acc(user), "deleted_at": None}) <= 1:
        raise HTTPException(409, "Mantenha pelo menos um funil")
    await db.crm_pipelines.update_one({"id": pid}, {"$set": {"deleted_at": now()}})
    await db.crm_deals.update_many({"pipeline_id": pid, "account": acc(user)}, {"$set": {"deleted_at": now()}})
    return {"ok": True}


# ---------- deals ----------

def stage_of(p: dict, sid: str) -> dict:
    s = next((x for x in p["stages"] if x["id"] == sid), None)
    if not s:
        raise HTTPException(422, "Etapa inválida para este funil")
    return s


@router.get("/deals")
async def list_deals(pipeline_id: str, q: str = "", user=Depends(require_member)):
    f: dict = {"account": acc(user), "pipeline_id": pipeline_id, "deleted_at": None}
    if q:
        f["title"] = {"$regex": re.escape(q), "$options": "i"}
    return await db.crm_deals.find(f, NO_ID).sort("stage_changed_at", -1).to_list(2000)


@router.post("/deals")
async def create_deal(body: DealIn, user=Depends(require_member)):
    a = acc(user)
    p = await owned("crm_pipelines", a, body.pipeline_id, "Funil")
    s = stage_of(p, body.stage_id)
    await owned("crm_contacts", a, body.contact_id, "Contato")
    await owned("crm_companies", a, body.company_id, "Empresa")
    await owned("crm_sellers", a, body.owner_id, "Vendedor")
    d = {"id": oid("deal"), "account": a, **body.model_dump(), "status": s["kind"], "lost_reason": "",
         "created_at": now(), "stage_changed_at": now(), "last_activity_at": now(), "closed_at": now() if s["kind"] != "open" else None,
         "deleted_at": None}
    await db.crm_deals.insert_one(d)
    d.pop("_id", None)
    await auto.log_activity(a, "note", f"Negócio criado em “{s['name']}”", deal_id=d["id"], author=user.get("name") or "você")
    results = await auto.run(a, "deal_created", deal=d) + await auto.run(a, "stage_entered", deal=d, stage_id=s["id"])
    return {**await owned("crm_deals", a, d["id"], "Negócio"), "automations": results}


@router.put("/deals/{did}")
async def update_deal(did: str, body: DealIn, user=Depends(require_member)):
    a = acc(user)
    d = await owned("crm_deals", a, did, "Negócio")
    if body.pipeline_id != d["pipeline_id"] or body.stage_id != d["stage_id"]:
        raise HTTPException(422, "Use mover para trocar a etapa")
    await owned("crm_contacts", a, body.contact_id, "Contato")
    await owned("crm_companies", a, body.company_id, "Empresa")
    await owned("crm_sellers", a, body.owner_id, "Vendedor")
    await db.crm_deals.update_one({"id": did}, {"$set": {**body.model_dump(), "last_activity_at": now()}})
    return await owned("crm_deals", a, did, "Negócio")


@router.post("/deals/{did}/move")
async def move_deal(did: str, body: MoveIn, user=Depends(require_member)):
    a = acc(user)
    d = await owned("crm_deals", a, did, "Negócio")
    p = await owned("crm_pipelines", a, d["pipeline_id"], "Funil")
    s, old = stage_of(p, body.stage_id), stage_of(p, d["stage_id"])
    if s["id"] == old["id"]:
        return {**d, "automations": []}
    if s["kind"] == "lost" and not body.lost_reason.strip():
        raise HTTPException(422, "Informe o motivo da perda")
    await db.crm_deals.update_one({"id": did}, {"$set": {
        "stage_id": s["id"], "status": s["kind"], "stage_changed_at": now(), "last_activity_at": now(),
        "lost_reason": body.lost_reason.strip() if s["kind"] == "lost" else "",
        "closed_at": now() if s["kind"] != "open" else None}})
    extra = f" · motivo: {body.lost_reason.strip()}" if s["kind"] == "lost" else ""
    await auto.log_activity(a, "note", f"Etapa: {old['name']} → {s['name']}{extra}", deal_id=did, author=user.get("name") or "você")
    d = await owned("crm_deals", a, did, "Negócio")
    results = await auto.run(a, "stage_entered", deal=d, stage_id=s["id"])
    return {**await owned("crm_deals", a, did, "Negócio"), "automations": results}


@router.delete("/deals/{did}")
async def delete_deal(did: str, user=Depends(require_member)):
    await owned("crm_deals", acc(user), did, "Negócio")
    await db.crm_deals.update_one({"id": did}, {"$set": {"deleted_at": now()}})
    return {"ok": True}


# ---------- contacts & companies ----------

@router.get("/contacts")
async def list_contacts(q: str = "", tag: str = "", user=Depends(require_member)):
    f: dict = {"account": acc(user), "deleted_at": None}
    if q:
        rx = {"$regex": re.escape(q), "$options": "i"}
        f["$or"] = [{"name": rx}, {"email": rx}, {"phone": rx}]
    if tag:
        f["tags"] = tag
    return await db.crm_contacts.find(f, NO_ID).sort("created_at", -1).to_list(2000)


@router.post("/contacts")
async def create_contact(body: ContactIn, user=Depends(require_member)):
    a = acc(user)
    await owned("crm_companies", a, body.company_id, "Empresa")
    await owned("crm_sellers", a, body.owner_id, "Vendedor")
    c = {"id": oid("ctc"), "account": a, **body.model_dump(), "email": body.email.strip().lower(),
         "created_at": now(), "deleted_at": None}
    await db.crm_contacts.insert_one(c)
    c.pop("_id", None)
    results = await auto.run(a, "contact_created", contact=c)
    return {**await owned("crm_contacts", a, c["id"], "Contato"), "automations": results}


@router.put("/contacts/{cid}")
async def update_contact(cid: str, body: ContactIn, user=Depends(require_member)):
    a = acc(user)
    await owned("crm_contacts", a, cid, "Contato")
    await owned("crm_companies", a, body.company_id, "Empresa")
    await owned("crm_sellers", a, body.owner_id, "Vendedor")
    await db.crm_contacts.update_one({"id": cid}, {"$set": {**body.model_dump(), "email": body.email.strip().lower()}})
    return await owned("crm_contacts", a, cid, "Contato")


@router.delete("/contacts/{cid}")
async def delete_contact(cid: str, user=Depends(require_member)):
    await owned("crm_contacts", acc(user), cid, "Contato")
    await db.crm_contacts.update_one({"id": cid}, {"$set": {"deleted_at": now()}})
    return {"ok": True}


@router.get("/companies")
async def list_companies(user=Depends(require_member)):
    return await db.crm_companies.find({"account": acc(user), "deleted_at": None}, NO_ID).sort("name", 1).to_list(2000)


@router.post("/companies")
async def create_company(body: CompanyIn, user=Depends(require_member)):
    c = {"id": oid("cmp"), "account": acc(user), **body.model_dump(), "created_at": now(), "deleted_at": None}
    await db.crm_companies.insert_one(c)
    c.pop("_id", None)
    return c


@router.put("/companies/{cid}")
async def update_company(cid: str, body: CompanyIn, user=Depends(require_member)):
    await owned("crm_companies", acc(user), cid, "Empresa")
    await db.crm_companies.update_one({"id": cid}, {"$set": body.model_dump()})
    return await owned("crm_companies", acc(user), cid, "Empresa")


@router.delete("/companies/{cid}")
async def delete_company(cid: str, user=Depends(require_member)):
    await owned("crm_companies", acc(user), cid, "Empresa")
    await db.crm_companies.update_one({"id": cid}, {"$set": {"deleted_at": now()}})
    await db.crm_contacts.update_many({"account": acc(user), "company_id": cid}, {"$set": {"company_id": None}})
    return {"ok": True}


# ---------- activities (unified history, follow-ups) ----------

@router.get("/activities")
async def list_activities(deal_id: str = "", contact_id: str = "", open_tasks: bool = False, user=Depends(require_member)):
    f: dict = {"account": acc(user)}
    if deal_id:
        f["deal_id"] = deal_id
    if contact_id:
        deals = [d["id"] async for d in db.crm_deals.find({"account": acc(user), "contact_id": contact_id}, {"id": 1})]
        f["$or"] = [{"contact_id": contact_id}, {"deal_id": {"$in": deals}}]
    if open_tasks:
        f.update({"type": "task", "done": False})
        return await db.crm_activities.find(f, NO_ID).sort("due_at", 1).to_list(500)
    return await db.crm_activities.find(f, NO_ID).sort("created_at", -1).to_list(500)


@router.post("/activities")
async def create_activity(body: ActivityIn, user=Depends(require_member)):
    a = acc(user)
    await owned("crm_deals", a, body.deal_id, "Negócio")
    await owned("crm_contacts", a, body.contact_id, "Contato")
    if body.type == "task" and not body.due_at:
        raise HTTPException(422, "Informe a data do follow-up")
    return await auto.log_activity(a, body.type, body.text.strip(), deal_id=body.deal_id, contact_id=body.contact_id,
                                   due_at=body.due_at, author=user.get("name") or "você")


@router.post("/activities/{aid}/done")
async def complete_activity(aid: str, user=Depends(require_member)):
    r = await db.crm_activities.update_one({"id": aid, "account": acc(user), "type": "task"},
                                           {"$set": {"done": True, "done_at": now()}})
    if not r.matched_count:
        raise HTTPException(404, "Tarefa não encontrada")
    return {"ok": True}


@router.get("/alerts")
async def alerts(user=Depends(require_member)):
    a = acc(user)
    stale = await db.crm_deals.find(await auto.stale_filter(a), NO_ID).sort("last_activity_at", 1).to_list(100)
    overdue = await db.crm_activities.find({"account": a, "type": "task", "done": False, "due_at": {"$lt": now()}}, NO_ID).to_list(100)
    return {"stale_days": await auto.stale_days(a), "stale_deals": stale, "overdue_tasks": overdue}


@router.get("/settings")
async def get_settings(user=Depends(require_member)):
    return {"stale_days": await auto.stale_days(acc(user))}


@router.put("/settings")
async def put_settings(body: SettingsIn, user=Depends(require_member)):
    await db.crm_settings.update_one({"account": acc(user)}, {"$set": body.model_dump()}, upsert=True)
    return body.model_dump()


# ---------- sellers & automations ----------

@router.get("/sellers")
async def list_sellers(user=Depends(require_member)):
    return await db.crm_sellers.find({"account": acc(user), "deleted_at": None}, NO_ID).sort("name", 1).to_list(200)


@router.post("/sellers")
async def create_seller(body: SellerIn, user=Depends(require_member)):
    s = {"id": oid("sel"), "account": acc(user), **body.model_dump(), "created_at": now(), "deleted_at": None,
         "last_assigned_at": None}
    await db.crm_sellers.insert_one(s)
    s.pop("_id", None)
    return s


@router.put("/sellers/{sid}")
async def update_seller(sid: str, body: SellerIn, user=Depends(require_member)):
    await owned("crm_sellers", acc(user), sid, "Vendedor")
    await db.crm_sellers.update_one({"id": sid}, {"$set": body.model_dump()})
    return await owned("crm_sellers", acc(user), sid, "Vendedor")


@router.delete("/sellers/{sid}")
async def delete_seller(sid: str, user=Depends(require_member)):
    await owned("crm_sellers", acc(user), sid, "Vendedor")
    await db.crm_sellers.update_one({"id": sid}, {"$set": {"deleted_at": now(), "active": False}})
    return {"ok": True}


@router.get("/automations")
async def list_automations(user=Depends(require_member)):
    return await db.crm_automations.find({"account": acc(user), "deleted_at": None}, NO_ID).sort("created_at", 1).to_list(100)


async def check_rule(account: str, body: AutomationIn) -> None:
    if body.trigger == "stage_entered":
        if not body.stage_id:
            raise HTTPException(422, "Escolha a etapa que dispara a automação")
        if not await db.crm_pipelines.find_one({"account": account, "deleted_at": None, "stages.id": body.stage_id}):
            raise HTTPException(422, "Etapa inválida")
    if body.action == "add_tag" and not body.tag.strip():
        raise HTTPException(422, "Informe a tag")


@router.post("/automations")
async def create_automation(body: AutomationIn, user=Depends(require_member)):
    await check_rule(acc(user), body)
    r = {"id": oid("aut"), "account": acc(user), **body.model_dump(), "runs": 0, "last_run_at": None,
         "created_at": now(), "deleted_at": None}
    await db.crm_automations.insert_one(r)
    r.pop("_id", None)
    return r


@router.put("/automations/{rid}")
async def update_automation(rid: str, body: AutomationIn, user=Depends(require_member)):
    await owned("crm_automations", acc(user), rid, "Automação")
    await check_rule(acc(user), body)
    await db.crm_automations.update_one({"id": rid}, {"$set": body.model_dump()})
    return await owned("crm_automations", acc(user), rid, "Automação")


@router.delete("/automations/{rid}")
async def delete_automation(rid: str, user=Depends(require_member)):
    await owned("crm_automations", acc(user), rid, "Automação")
    await db.crm_automations.update_one({"id": rid}, {"$set": {"deleted_at": now()}})
    return {"ok": True}


# ---------- dashboard ----------

@router.get("/dashboard")
async def dashboard(pipeline_id: str, user=Depends(require_member)):
    a = acc(user)
    p = await owned("crm_pipelines", a, pipeline_id, "Funil")
    deals = await db.crm_deals.find({"account": a, "pipeline_id": pipeline_id, "deleted_at": None}, NO_ID).to_list(5000)
    prob = {s["id"]: s["probability"] for s in p["stages"]}
    open_ = [d for d in deals if d["status"] == "open"]
    won = [d for d in deals if d["status"] == "won"]
    lost = [d for d in deals if d["status"] == "lost"]
    sellers = {s["id"]: s["name"] async for s in db.crm_sellers.find({"account": a}, {"id": 1, "name": 1})}
    reasons: dict[str, int] = {}
    for d in lost:
        reasons[d.get("lost_reason") or "Sem motivo"] = reasons.get(d.get("lost_reason") or "Sem motivo", 0) + 1
    ranking: dict[str, dict] = {}
    for d in won:
        k = d.get("owner_id") or ""
        r = ranking.setdefault(k, {"seller": sellers.get(k, "Sem responsável"), "won": 0, "value_cents": 0})
        r["won"] += 1
        r["value_cents"] += d["value_cents"]
    closed = len(won) + len(lost)
    return {
        "pipeline_value_cents": sum(d["value_cents"] for d in open_),
        "forecast_cents": round(sum(d["value_cents"] * prob.get(d["stage_id"], 0) / 100 for d in open_)),
        "won_value_cents": sum(d["value_cents"] for d in won),
        "avg_ticket_cents": round(sum(d["value_cents"] for d in won) / len(won)) if won else 0,
        "conversion_rate": round(len(won) / closed * 100, 1) if closed else 0.0,
        "counts": {"open": len(open_), "won": len(won), "lost": len(lost)},
        "stale_count": await db.crm_deals.count_documents(await auto.stale_filter(a)),
        "loss_reasons": sorted(({"reason": k, "count": v} for k, v in reasons.items()), key=lambda x: -x["count"]),
        "ranking": sorted(ranking.values(), key=lambda x: -x["value_cents"]),
        "by_stage": [{"stage_id": s["id"], "name": s["name"], "count": sum(1 for d in deals if d["stage_id"] == s["id"]),
                      "value_cents": sum(d["value_cents"] for d in deals if d["stage_id"] == s["id"])} for s in p["stages"]],
    }
