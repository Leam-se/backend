import hashlib
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from lib.db import db
from lib.authz import require_member
from lib.api_key_auth import member_or_api_key
from lib.security import rate_limit


router = APIRouter(prefix="/mkt")


def now():
    return datetime.now(timezone.utc)


async def marketplace_access(request: Request) -> dict:
    return await member_or_api_key(
        request,
        collection="mkt_keys",
        prefix="mkt_live_",
    )


async def own(collection: str, account: str, item_id: str):
    item = await db[collection].find_one({"id": item_id, "account": account}, {"_id": 0})
    if not item:
        raise HTTPException(404, "Registro não encontrado")
    return item


@router.get("/usage")
async def usage(user=Depends(marketplace_access)):
    row = await db.mkt_usage.find_one({"account": user["user_id"]})
    return {"requests": row["requests"] if row else 0, "order_volume": row["order_volume"] if row else 0,
            "amount_due": row["amount_due"] if row else 0}


class SellerIn(BaseModel):
    name: str = Field(min_length=2)
    email: str
    commission_percent: float = Field(default=10, ge=0, le=100)


@router.post("/sellers", dependencies=[Depends(rate_limit(120, 60))])
async def seller_create(body: SellerIn, user=Depends(marketplace_access)):
    item = {"id": "seller_" + uuid.uuid4().hex[:12], "account": user["user_id"], **body.model_dump(),
            "status": "pending", "created_at": now()}
    await db.mkt_sellers.insert_one(item)
    item.pop("_id", None)
    await db.mkt_usage.update_one({"account": user["user_id"]}, {"$inc": {"requests": 1, "amount_due": 0.005}}, upsert=True)
    return item


@router.get("/sellers")
async def seller_list(user=Depends(marketplace_access)):
    return await db.mkt_sellers.find({"account": user["user_id"]}, {"_id": 0}).to_list(500)


@router.patch("/sellers/{item_id}/approve", dependencies=[Depends(rate_limit(120, 60))])
async def seller_approve(item_id: str, user=Depends(marketplace_access)):
    await own("mkt_sellers", user["user_id"], item_id)
    await db.mkt_sellers.update_one({"id": item_id}, {"$set": {"status": "approved", "approved_at": now()}})
    return await own("mkt_sellers", user["user_id"], item_id)


class ProductIn(BaseModel):
    seller_id: str
    name: str = Field(min_length=2)
    price: float = Field(gt=0)
    stock: int = Field(ge=0)


@router.post("/products", dependencies=[Depends(rate_limit(120, 60))])
async def product_create(body: ProductIn, user=Depends(marketplace_access)):
    seller = await own("mkt_sellers", user["user_id"], body.seller_id)
    if seller["status"] != "approved":
        raise HTTPException(409, "A loja precisa ser aprovada")
    item = {"id": "mprod_" + uuid.uuid4().hex[:12], "account": user["user_id"], **body.model_dump(), "created_at": now()}
    await db.mkt_products.insert_one(item)
    item.pop("_id", None)
    return item


@router.get("/products")
async def product_list(user=Depends(marketplace_access)):
    return await db.mkt_products.find({"account": user["user_id"]}, {"_id": 0}).to_list(500)


class OrderIn(BaseModel):
    product_id: str
    buyer_name: str


@router.post("/orders", dependencies=[Depends(rate_limit(120, 60))])
async def order_create(body: OrderIn, user=Depends(marketplace_access)):
    product = await own("mkt_products", user["user_id"], body.product_id)
    if product["stock"] <= 0:
        raise HTTPException(409, "Produto sem estoque")
    seller = await own("mkt_sellers", user["user_id"], product["seller_id"])
    commission = round(product["price"] * seller["commission_percent"] / 100, 2)
    payout = round(product["price"] - commission, 2)
    item = {"id": "ord_" + uuid.uuid4().hex[:12], "account": user["user_id"], "buyer_name": body.buyer_name,
            "product_id": product["id"], "product_name": product["name"], "seller_id": seller["id"],
            "total": product["price"], "commission": commission, "payout": payout, "status": "created", "created_at": now()}
    await db.mkt_products.update_one({"id": product["id"]}, {"$inc": {"stock": -1}})
    await db.mkt_orders.insert_one(item)
    await db.mkt_usage.update_one({"account": user["user_id"]},
                                  {"$inc": {"requests": 1, "order_volume": product["price"], "amount_due": product["price"] * 0.005 + 0.005}},
                                  upsert=True)
    item.pop("_id", None)
    return item


@router.get("/orders")
async def order_list(page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=100), user=Depends(marketplace_access)):
    query = {"account": user["user_id"]}
    total = await db.mkt_orders.count_documents(query)
    items = await db.mkt_orders.find(query, {"_id": 0}).sort("created_at", -1).skip((page - 1) * page_size).limit(page_size).to_list(page_size)
    return {"total": total, "page": page, "items": items}


class MktKeyIn(BaseModel):
    name: str = "Marketplace"


@router.post("/keys")
async def key_create(body: MktKeyIn, user=Depends(require_member)):
    raw = "mkt_live_" + uuid.uuid4().hex
    row = {"id": "mkey_" + uuid.uuid4().hex[:12], "account": user["user_id"], "name": body.name,
           "hash": hashlib.sha256(raw.encode()).hexdigest(), "masked": raw[:9] + "..." + raw[-4:],
           "revoked": False, "created_at": now(), "last_used_at": None}
    await db.mkt_keys.insert_one(row)
    row.pop("_id", None)
    row.pop("hash", None)
    return {**row, "key": raw}


@router.get("/keys")
async def key_list(user=Depends(require_member)):
    return await db.mkt_keys.find({"account": user["user_id"]}, {"_id": 0, "hash": 0}).to_list(200)


@router.delete("/keys/{item_id}")
async def key_revoke(item_id: str, user=Depends(require_member)):
    result = await db.mkt_keys.update_one(
        {"id": item_id, "account": user["user_id"]},
        {"$set": {"revoked": True, "revoked_at": now()}},
    )
    if not result.modified_count:
        raise HTTPException(404, "Chave não encontrada")
    return {"ok": True}
