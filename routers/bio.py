"""Link na Bio persisted on the server: owner CRUD, public page, metrics that exclude the owner's own visits/clicks."""
import secrets
import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from pymongo.errors import DuplicateKeyError

from lib.authz import optional_user_id, require_member
from lib.db import db
from lib.email_service import now
from lib.limits import active_sub
from lib.security import client_ip, rate_limit

router = APIRouter()
PRO_BLOCKS = {"image_button", "youtube", "form"}
NO_ID = {"_id": 0}


class Social(BaseModel):
    id: str
    network: str = Field(max_length=30)
    url: str = Field(max_length=500)


class Block(BaseModel):
    id: str
    type: str = Field(pattern="^(link|image_button|youtube|form)$")
    title: str = Field(max_length=120)
    url: str = Field("", max_length=500)
    image: str = Field("", max_length=400_000)
    clicks: int = 0


class Item(BaseModel):
    id: str
    title: str = Field(max_length=120)
    description: str = Field("", max_length=600)
    price_cents: int = Field(ge=0)
    image: str = Field("", max_length=400_000)


class BioPageIn(BaseModel):
    id: str = Field(max_length=40)
    slug: str = Field(min_length=3, max_length=60, pattern=r"^[a-z0-9-]+$")
    title: str = Field(max_length=120)
    bio: str = Field("", max_length=600)
    avatar: str = Field("", max_length=400_000)
    theme: dict
    socials: list[Social] = Field(max_length=20)
    blocks: list[Block] = Field(max_length=40)
    catalog: list[Item] = Field(max_length=50)
    pixKey: str = Field("", max_length=120)
    pixName: str = Field("", max_length=60)
    pixCity: str = Field("", max_length=40)
    domain: str = Field("", max_length=120)
    stage: str = Field(pattern="^(rascunho|publicada|destaque|pausada)$")
    createdAt: str = ""


def with_metrics(d: dict) -> dict:
    clicks = d.get("block_clicks", {})
    d["blocks"] = [{**b, "clicks": clicks.get(b["id"], 0)} for b in d["blocks"]]
    d["views"] = d.get("views", 0)
    for k in ("user_id", "block_clicks", "_id"):
        d.pop(k, None)
    return d


@router.get("/bio/state")
async def state(user=Depends(require_member)):
    uid = user["user_id"]
    pages = [with_metrics(p) async for p in db.bio_pages.find({"user_id": uid}).sort("created_at", 1)]
    leads = await db.bio_leads.find({"owner": uid}, NO_ID).sort("at", -1).to_list(500)
    orders = await db.bio_orders.find({"owner": uid}, NO_ID).sort("at", -1).to_list(500)
    return {"pages": pages, "leads": leads, "orders": orders}


@router.put("/bio/pages/{pid}")
async def save_page(pid: str, body: BioPageIn, user=Depends(require_member)):
    uid = user["user_id"]
    pro = bool(await active_sub(uid, "link_bio"))
    existing = await db.bio_pages.find_one({"id": pid})
    if existing and existing["user_id"] != uid:
        raise HTTPException(404, "Página não encontrada")
    if not existing and await db.bio_pages.count_documents({"user_id": uid}) >= (5 if pro else 1):
        raise HTTPException(403, "Limite de páginas do seu plano atingido" + ("" if pro else " (grátis: 1 página)"))
    if not pro:
        if len(body.socials) > 3:
            raise HTTPException(403, "Plano grátis permite até 3 redes sociais")
        if any(b.type in PRO_BLOCKS for b in body.blocks) or body.catalog or body.domain:
            raise HTTPException(403, "Recurso PRO: assine o Link na Bio PRO")
    data = body.model_dump()
    data["blocks"] = [{k: v for k, v in b.items() if k != "clicks"} for b in data["blocks"]]
    slug = body.slug
    if not existing:
        taken = await db.bio_pages.find_one({"slug": slug})
        if taken:
            slug = f"{slug[:52]}-{secrets.token_hex(3)}"
    data["slug"] = slug
    try:
        if existing:
            await db.bio_pages.update_one({"id": pid}, {"$set": {**data, "updated_at": now()}})
        else:
            await db.bio_pages.insert_one({**data, "user_id": uid, "views": 0, "block_clicks": {}, "created_at": now()})
    except DuplicateKeyError:
        raise HTTPException(409, "Este endereço já está em uso por outra página")
    return with_metrics(await db.bio_pages.find_one({"id": pid}))


@router.delete("/bio/pages/{pid}")
async def delete_page(pid: str, user=Depends(require_member)):
    res = await db.bio_pages.delete_one({"id": pid, "user_id": user["user_id"]})
    if not res.deleted_count:
        raise HTTPException(404, "Página não encontrada")
    return {"ok": True}


@router.patch("/bio/orders/{oid}")
async def confirm_order(oid: str, user=Depends(require_member)):
    res = await db.bio_orders.update_one({"id": oid, "owner": user["user_id"]}, {"$set": {"status": "pago"}})
    if not res.matched_count:
        raise HTTPException(404, "Pedido não encontrado")
    return {"ok": True}


# ---------------- public ----------------
async def public_page(slug: str) -> dict:
    p = await db.bio_pages.find_one({"slug": slug, "stage": {"$ne": "pausada"}})
    if not p:
        raise HTTPException(404, "Página não encontrada")
    return p


@router.get("/public/bio/{slug}")
async def get_public(slug: str, request: Request):
    p = await public_page(slug)
    is_owner = (await optional_user_id(request)) == p["user_id"]
    pro = bool(await active_sub(p["user_id"], "link_bio"))
    out = with_metrics(p)
    for b in out["blocks"]:
        b.pop("clicks", None)
    out.pop("views", None)
    return {"page": out, "pro": pro, "is_owner": is_owner}


class Visit(BaseModel):
    visitor: str = Field(min_length=8, max_length=64)


async def countable(request: Request, p: dict, visitor: str, kind: str, ref: str) -> bool:
    """Owner interactions never count; the same visitor counts once per 30 minutes per target."""
    if (await optional_user_id(request)) == p["user_id"]:
        return False
    key = f"{kind}:{p['id']}:{ref}:{visitor}:{client_ip(request)}"
    since = now() - timedelta(minutes=30)
    res = await db.bio_hits.update_one({"key": key, "at": {"$lt": since}}, {"$set": {"at": now()}})
    if res.modified_count:
        return True
    try:
        await db.bio_hits.insert_one({"key": key, "at": now()})
        return True
    except DuplicateKeyError:
        return False


@router.post("/public/bio/{slug}/view", dependencies=[Depends(rate_limit(60, 60))])
async def view(slug: str, body: Visit, request: Request):
    p = await public_page(slug)
    counted = await countable(request, p, body.visitor, "view", "-")
    if counted:
        await db.bio_pages.update_one({"id": p["id"]}, {"$inc": {"views": 1}})
    return {"counted": counted}


@router.post("/public/bio/{slug}/click/{block_id}", dependencies=[Depends(rate_limit(120, 60))])
async def click(slug: str, block_id: str, body: Visit, request: Request):
    p = await public_page(slug)
    if not any(b["id"] == block_id for b in p["blocks"]):
        raise HTTPException(404, "Link não encontrado")
    counted = await countable(request, p, body.visitor, "click", block_id)
    if counted:
        await db.bio_pages.update_one({"id": p["id"]}, {"$inc": {f"block_clicks.{block_id}": 1}})
    return {"counted": counted}


class LeadIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    email: str = Field("", max_length=320)
    phone: str = Field("", max_length=40)


@router.post("/public/bio/{slug}/lead", dependencies=[Depends(rate_limit(10, 60))])
async def lead(slug: str, body: LeadIn):
    p = await public_page(slug)
    await db.bio_leads.insert_one({"id": uuid.uuid4().hex[:12], "owner": p["user_id"], "pageId": p["id"],
                                   **body.model_dump(), "at": now().isoformat()})
    return {"ok": True}


class OrderIn(BaseModel):
    item_id: str
    buyer: str = Field("", max_length=120)
    txid: str = Field(max_length=40)


@router.post("/public/bio/{slug}/order", dependencies=[Depends(rate_limit(10, 60))])
async def order(slug: str, body: OrderIn):
    p = await public_page(slug)
    item = next((i for i in p.get("catalog", []) if i["id"] == body.item_id), None)
    if not item:
        raise HTTPException(404, "Produto não encontrado")
    await db.bio_orders.insert_one({"id": uuid.uuid4().hex[:12], "owner": p["user_id"], "pageId": p["id"], "itemId": item["id"],
                                    "title": item["title"], "price_cents": item["price_cents"], "buyer": body.buyer or "Cliente",
                                    "status": "aguardando", "txid": body.txid, "at": now().isoformat()})
    return {"ok": True}
