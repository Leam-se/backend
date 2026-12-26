"""Public, no-login routes: a signer's personal link (signs only their own part) and the
protocol verification page anyone can use to confirm a signed PDF is authentic."""
import re

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from lib import pdfsign
from lib.app_origin import app_origin
from lib.db import db
from lib.security import client_ip, rate_limit
from lib.signing import Placement, apply_signature, base_pdf, current_pdf, is_expired, token_hash

router = APIRouter()


async def by_token(token: str) -> tuple[dict, dict]:
    if not (20 <= len(token) <= 100):
        raise HTTPException(404, "Link de assinatura inválido")
    h = token_hash(token)
    d = await db.sign_docs.find_one({"signers.token_hash": h})
    if not d:
        raise HTTPException(404, "Link de assinatura inválido ou já utilizado")
    return d, next(s for s in d["signers"] if s.get("token_hash") == h)


def signer_view(d: dict, me: dict) -> dict:
    stage = "expirado" if is_expired(d) else d["stage"]
    return {"title": d["title"], "protocol": d["protocol"], "stage": stage, "expires_at": d.get("expires_at"),
            "me": {"id": me["id"], "name": me["name"], "email": me["email"], "signed": bool(me.get("signed_at"))},
            "signers": [{"name": s["name"], "signed": bool(s.get("signed_at"))} for s in d["signers"]]}


@router.get("/public/sign/{token}", dependencies=[Depends(rate_limit(60, 60))])
async def sign_info(token: str):
    d, me = await by_token(token)
    return signer_view(d, me)


@router.get("/public/sign/{token}/pages", dependencies=[Depends(rate_limit(60, 60))])
async def sign_pages(token: str):
    d, _ = await by_token(token)
    return {"count": pdfsign.page_count(await base_pdf(d))}


@router.get("/public/sign/{token}/page/{n}", dependencies=[Depends(rate_limit(120, 60))])
async def sign_page(token: str, n: int):
    d, _ = await by_token(token)
    try:
        png = pdfsign.render_page(await current_pdf(d), n)
    except IndexError:
        raise HTTPException(404, "Página inexistente")
    return Response(png, media_type="image/png", headers={"Cache-Control": "no-store"})


class PublicSignIn(BaseModel):
    image: str = Field(min_length=100, max_length=600_000)
    placement: Placement
    agree: bool


@router.post("/public/sign/{token}", dependencies=[Depends(rate_limit(10, 60))])
async def sign_by_link(token: str, body: PublicSignIn, request: Request):
    d, me = await by_token(token)
    await apply_signature(d, me["id"], body.image, body.placement, body.agree, client_ip(request), app_origin(request))
    fresh = await db.sign_docs.find_one({"id": d["id"]})
    me2 = next(s for s in fresh["signers"] if s["id"] == me["id"])
    return signer_view(fresh, me2) | {"completed": fresh["stage"] == "assinado"}


PROTOCOL = re.compile(r"^XES-\d{4}-[0-9A-F]{8}$")


@router.get("/public/verify/{protocol}", dependencies=[Depends(rate_limit(30, 60))])
async def verify(protocol: str):
    p = protocol.strip().upper()
    if not PROTOCOL.match(p):
        raise HTTPException(422, "Protocolo inválido. Formato: XES-AAAA-XXXXXXXX")
    d = await db.sign_docs.find_one({"protocol": p, "stage": {"$ne": "rascunho"}})
    if not d:
        raise HTTPException(404, "Nenhum documento encontrado com este protocolo")
    signed = d["stage"] == "assinado"
    return {"protocol": p, "title": d["title"], "status": "expirado" if is_expired(d) else d["stage"],
            "completed_at": d.get("signed_at"), "hash": d.get("hash") if signed else "",
            "base_hash": d.get("base_hash", ""),
            "signers": [{"name": s["name"], "signed_at": s.get("signed_at")} for s in d["signers"]]}
