"""Assinatura de Documentos + Meus Currículos, persisted per account with plan limits enforced here."""
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Body, Depends, File, HTTPException, Request, Response, UploadFile
from pymongo.errors import DuplicateKeyError
from pydantic import BaseModel, Field

from lib import pdfsign
from lib.authz import require_member, user_email
from lib.db import db
from lib.email_service import now
from lib.files import delete_file, get_file, put_file
from lib.app_origin import app_origin
from lib.limits import DOC_LIMITS, RH_LIMITS, active_sub, consume, period_window, require_plan, usage
from lib.sign_mail import send_invite
from lib.signing import Placement, apply_signature, base_pdf, current_pdf, new_token
from lib.security import client_ip, rate_limit

router = APIRouter()
NO_ID = {"_id": 0, "user_id": 0}


def limits_for(sub: dict) -> dict:
    return DOC_LIMITS.get(sub["plan_id"], DOC_LIMITS["semanal"])


async def own_doc(uid: str, did: str) -> dict:
    d = await db.sign_docs.find_one({"id": did, "user_id": uid})
    if not d:
        raise HTTPException(404, "Documento não encontrado")
    return d


def view(d: dict) -> dict:
    out = {k: v for k, v in d.items() if k not in ("_id", "user_id")}
    if out["stage"] != "assinado" and out.get("expires_at") and out["expires_at"].replace(tzinfo=timezone.utc) < now():
        out["stage"] = "expirado"
    out["signers"] = [{k: v for k, v in s.items() if k not in ("signature_png", "ip", "token_hash")} | {"signed": bool(s.get("signed_at"))}
                      for s in out["signers"]]
    return out


class SignerIn(BaseModel):
    id: str = Field(max_length=40)
    name: str = Field("", max_length=120)
    email: str = Field("", max_length=320)
    doc_id: str = Field("", max_length=30)


class DocIn(BaseModel):
    title: str = Field(min_length=1, max_length=160)
    content: str = Field("", max_length=200_000)
    signers: list[SignerIn] = Field(max_length=50)
    expires_days: int = Field(15, ge=1, le=365)


@router.get("/docs")
async def list_docs(user=Depends(require_member)):
    return [view(d) async for d in db.sign_docs.find({"user_id": user["user_id"]}).sort("updated_at", -1)]


@router.get("/docs/usage")
async def docs_usage(user=Depends(require_member)):
    sub = await active_sub(user["user_id"], "assinatura_docs")
    if not sub:
        return {"plan": None, "docs_used": 0, "docs_limit": 0, "cvs_used": 0, "cvs_limit": 0, "signers_limit": 0, "resets_at": None}
    lim, (_, end) = limits_for(sub), await period_window(sub)
    return {"plan": sub["plan_id"], "docs_used": await usage(user["user_id"], "docs", sub), "docs_limit": lim["docs"],
            "cvs_used": 0, "cvs_limit": 0,
            "signers_limit": lim["signers"], "resets_at": end}


@router.post("/docs")
async def create_doc(body: DocIn, user=Depends(require_member)):
    uid = user["user_id"]
    sub = await require_plan(uid, "assinatura_docs")
    lim = limits_for(sub)
    if len(body.signers) > lim["signers"]:
        raise HTTPException(403, f"Seu plano permite até {lim['signers']} signatários por documento")
    await consume(uid, "docs", sub, lim["docs"], "documentos")
    d = {"id": "doc_" + uuid.uuid4().hex[:12], "user_id": uid, "title": body.title, "content": body.content,
         "signers": [s.model_dump() | {"signed_at": None, "placement": None} for s in body.signers],
         "file_id": None, "file_name": "", "stage": "rascunho", "folder": "Meus Documentos",
         "protocol": f"XES-{now().year}-{secrets.token_hex(4).upper()}", "hash": "", "base_hash": "",
         "expires_at": now() + timedelta(days=body.expires_days), "created_at": now(), "updated_at": now(),
         "signed_at": None, "final_file_id": None}
    await db.sign_docs.insert_one(d)
    return view(d)


class LegacyDocIn(BaseModel):
    title: str = Field(min_length=1, max_length=160)
    content: str = Field("", max_length=200_000)
    signers: list[SignerIn] = Field(default_factory=list, max_length=50)


@router.post("/docs/import-legacy")
async def import_legacy(body: list[LegacyDocIn] = Body(max_length=30), user=Depends(require_member)):
    """One-time import of documents saved in the browser before server storage. Allowed once per
    account (server flag), so it can't be used to bypass the creation limit."""
    uid = user["user_id"]
    await require_plan(uid, "assinatura_docs")
    try:
        await db.legacy_imports.insert_one({"_id": f"docs:{uid}", "at": now(), "count": len(body)})
    except DuplicateKeyError:
        raise HTTPException(409, "Os documentos antigos já foram importados")
    out = []
    for b in body:
        d = {"id": "doc_" + uuid.uuid4().hex[:12], "user_id": uid, "title": b.title, "content": b.content,
             "signers": [s.model_dump() | {"signed_at": None, "placement": None} for s in b.signers],
             "file_id": None, "file_name": "", "stage": "rascunho", "folder": "Meus Documentos",
             "protocol": f"XES-{now().year}-{secrets.token_hex(4).upper()}", "hash": "", "base_hash": "",
             "expires_at": now() + timedelta(days=15), "created_at": now(), "updated_at": now(),
             "signed_at": None, "final_file_id": None, "imported": True}
        await db.sign_docs.insert_one(d)
        out.append(view(d))
    return out


def editable(d: dict) -> None:
    if any(s.get("signed_at") for s in d["signers"]):
        raise HTTPException(409, "Documento com assinatura não pode ter o conteúdo alterado. Duplique-o para criar uma nova versão.")


@router.put("/docs/{did}")
async def update_doc(did: str, body: DocIn, user=Depends(require_member)):
    d = await own_doc(user["user_id"], did)
    sub = await require_plan(user["user_id"], "assinatura_docs")
    editable(d)
    if len(body.signers) > limits_for(sub)["signers"]:
        raise HTTPException(403, f"Seu plano permite até {limits_for(sub)['signers']} signatários por documento")
    await db.sign_docs.update_one({"id": did}, {"$set": {
        "title": body.title, "content": body.content, "updated_at": now(),
        "signers": [s.model_dump() | {"signed_at": None, "placement": None} for s in body.signers],
        "expires_at": now() + timedelta(days=body.expires_days)}})
    return view(await own_doc(user["user_id"], did))


@router.post("/docs/{did}/file")
async def upload_file(did: str, file: UploadFile = File(...), user=Depends(require_member)):
    d = await own_doc(user["user_id"], did)
    editable(d)
    data = await file.read(pdfsign.MAX_FILE + 1)
    try:
        pdf = pdfsign.file_to_pdf(data, file.content_type or "")
    except ValueError as e:
        raise HTTPException(422, str(e))
    fid = await put_file(pdf, (file.filename or "documento")[:120], user["user_id"], "application/pdf")
    await delete_file(d.get("file_id"))
    await db.sign_docs.update_one({"id": did}, {"$set": {"file_id": fid, "file_name": file.filename, "updated_at": now()}})
    return view(await own_doc(user["user_id"], did))


async def owner_name(uid: str) -> str:
    prof = await db.profiles.find_one({"user_id": uid}, {"name": 1, "company": 1})
    return (prof or {}).get("company") or (prof or {}).get("name") or "Um usuário da xesma"


async def invite(d: dict, signer: dict, origin: str, sender: str) -> dict:
    """Give the signer a fresh personal link (old ones stop working) and email it."""
    raw, h = new_token()
    status, error = "enviado", ""
    try:
        if not origin:
            raise HTTPException(503, "Endereço do aplicativo não configurado")
        await send_invite(to=signer["email"], signer_name=signer["name"], owner_name=sender, title=d["title"],
                          link=f"{origin}/assinar/{raw}", expires=d["expires_at"], idem=f"invite-{d['id']}-{signer['id']}-{h[:12]}")
    except HTTPException as e:
        status, error = "falhou", str(e.detail)
    await db.sign_docs.update_one({"id": d["id"], "signers.id": signer["id"]},
                                  {"$set": {"signers.$.token_hash": h, "signers.$.invited_at": now(),
                                            "signers.$.invite_status": status, "signers.$.invite_error": error}})
    return {"signer_id": signer["id"], "status": status, "error": error}


@router.post("/docs/{did}/send", dependencies=[Depends(rate_limit(10, 600))])
async def send_for_signature(did: str, request: Request, user=Depends(require_member)):
    uid = user["user_id"]
    d = await own_doc(uid, did)
    if d["stage"] != "rascunho":
        raise HTTPException(409, "Este documento já foi enviado")
    if not d["signers"] or any(not s["name"].strip() or not s["email"].strip() for s in d["signers"]):
        raise HTTPException(422, "Preencha nome e e-mail de todos os signatários")
    if not d.get("file_id") and not d.get("content", "").strip():
        raise HTTPException(422, "Adicione conteúdo ou envie um arquivo")
    await db.sign_docs.update_one({"id": did}, {"$set": {"stage": "aguardando", "base_hash": pdfsign.sha256(await base_pdf(d)),
                                                         "updated_at": now()}})
    me, origin, sender = await user_email(uid), app_origin(request), await owner_name(uid)
    d = await own_doc(uid, did)
    results = []
    for s in d["signers"]:
        if s["email"].strip().lower() == me:
            results.append({"signer_id": s["id"], "status": "voce", "error": ""})  # the owner signs in the app
        else:
            results.append(await invite(d, s, origin, sender))
    return view(await own_doc(uid, did)) | {"invites": results}


@router.post("/docs/{did}/signers/{sid}/resend", dependencies=[Depends(rate_limit(5, 300))])
async def resend_invite(did: str, sid: str, request: Request, user=Depends(require_member)):
    d = await own_doc(user["user_id"], did)
    if d["stage"] != "aguardando" or view(d)["stage"] == "expirado":
        raise HTTPException(409, "O documento não está aguardando assinatura")
    s = next((x for x in d["signers"] if x["id"] == sid), None)
    if not s:
        raise HTTPException(404, "Signatário não encontrado")
    if s.get("signed_at"):
        raise HTTPException(409, "Este signatário já assinou")
    res = await invite(d, s, app_origin(request), await owner_name(user["user_id"]))
    if res["status"] != "enviado":
        raise HTTPException(502, f"Convite não enviado: {res['error']}")
    return view(await own_doc(user["user_id"], did))


@router.get("/docs/{did}/pages")
async def pages(did: str, user=Depends(require_member)):
    d = await own_doc(user["user_id"], did)
    return {"count": pdfsign.page_count(await current_pdf(d))}


@router.get("/docs/{did}/page/{n}")
async def page_png(did: str, n: int, user=Depends(require_member)):
    d = await own_doc(user["user_id"], did)
    try:
        png = pdfsign.render_page(await current_pdf(d), n)
    except IndexError:
        raise HTTPException(404, "Página inexistente")
    return Response(png, media_type="image/png", headers={"Cache-Control": "no-store"})


class SignIn(BaseModel):
    signer_id: str
    image: str = Field(min_length=100, max_length=600_000)  # PNG data URL
    placement: Placement
    agree: bool


@router.post("/docs/{did}/sign")
async def sign(did: str, body: SignIn, request: Request, user=Depends(require_member)):
    """The owner signs in the app only as the signer that uses their own account e-mail;
    every other signer signs through their personal emailed link."""
    d = await own_doc(user["user_id"], did)
    signer = next((s for s in d["signers"] if s["id"] == body.signer_id), None)
    if not signer:
        raise HTTPException(404, "Signatário não encontrado")
    if signer["email"].strip().lower() != await user_email(user["user_id"]):
        raise HTTPException(403, "Cada signatário assina pelo próprio link enviado por e-mail")
    await apply_signature(d, body.signer_id, body.image, body.placement, body.agree, client_ip(request), app_origin(request))
    return view(await own_doc(user["user_id"], did))


@router.get("/docs/{did}/download")
async def download(did: str, user=Depends(require_member)):
    d = await own_doc(user["user_id"], did)
    pdf = await current_pdf(d)
    name = "".join(c for c in d["title"] if c.isalnum() or c in " -_")[:80] or "documento"
    suffix = "-assinado" if d.get("final_file_id") else ""
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{name}{suffix}.pdf"', "Cache-Control": "no-store"})


class TitleIn(BaseModel):
    title: str = Field(min_length=1, max_length=160)


@router.patch("/docs/{did}")
async def rename(did: str, body: TitleIn, user=Depends(require_member)):
    await own_doc(user["user_id"], did)
    await db.sign_docs.update_one({"id": did}, {"$set": {"title": body.title, "updated_at": now()}})
    return view(await own_doc(user["user_id"], did))


@router.post("/docs/{did}/duplicate")
async def duplicate(did: str, user=Depends(require_member)):
    d = await own_doc(user["user_id"], did)
    body = DocIn(title=f"{d['title']} (cópia)"[:160], content=d.get("content", ""),
                 signers=[SignerIn(id=uuid.uuid4().hex[:8], name=s["name"], email=s["email"], doc_id=s.get("doc_id", ""))
                          for s in d["signers"]])
    new = await create_doc(body, user)
    if d.get("file_id"):
        fid = await put_file(await get_file(d["file_id"]), d.get("file_name") or "documento.pdf", user["user_id"], "application/pdf")
        await db.sign_docs.update_one({"id": new["id"]}, {"$set": {"file_id": fid, "file_name": d.get("file_name")}})
    return view(await own_doc(user["user_id"], new["id"]))


@router.delete("/docs/{did}")
async def delete_doc(did: str, user=Depends(require_member)):
    d = await own_doc(user["user_id"], did)
    await delete_file(d.get("file_id"))
    await delete_file(d.get("final_file_id"))
    await db.sign_docs.delete_one({"id": did, "user_id": user["user_id"]})
    return {"ok": True}


# ---------------- Meus Currículos ----------------
class CvIn(BaseModel):
    label: str = Field(min_length=1, max_length=80)
    data: dict


def cv_view(c: dict) -> dict:
    return {k: v for k, v in c.items() if k not in ("_id", "user_id")}


@router.get("/cvs")
async def list_cvs(user=Depends(require_member)):
    return [cv_view(c) async for c in db.cvs.find({"user_id": user["user_id"]}).sort("updated_at", -1)]


CV_PLAN_MSG = "Assine o Plano RH Mensal por R$ 199/mês para criar e gerenciar currículos."


async def _create_cv(uid: str, body: CvIn) -> dict:
    sub = await require_plan(uid, "rh", CV_PLAN_MSG)
    if len(str(body.data)) > 1_500_000:
        raise HTTPException(413, "Currículo grande demais (reduza a foto)")
    cv_limit = RH_LIMITS.get(sub["plan_id"], {"cvs": 0})["cvs"]
    await consume(uid, "cvs", sub, cv_limit, "currículos")
    c = {"id": "cv_" + uuid.uuid4().hex[:12], "user_id": uid, "label": body.label, "data": body.data,
         "created_at": now(), "updated_at": now()}
    await db.cvs.insert_one(c)
    return cv_view(c)


@router.post("/cvs")
async def create_cv(body: CvIn, user=Depends(require_member)):
    return await _create_cv(user["user_id"], body)


@router.put("/cvs/{cid}")
async def update_cv(cid: str, body: CvIn, user=Depends(require_member)):
    await require_plan(user["user_id"], "rh", CV_PLAN_MSG)
    if len(str(body.data)) > 1_500_000:
        raise HTTPException(413, "Currículo grande demais (reduza a foto)")
    res = await db.cvs.update_one({"id": cid, "user_id": user["user_id"]},
                                  {"$set": {"label": body.label, "data": body.data, "updated_at": now()}})
    if not res.matched_count:
        raise HTTPException(404, "Currículo não encontrado")
    return cv_view(await db.cvs.find_one({"id": cid}))


@router.post("/cvs/{cid}/duplicate")
async def duplicate_cv(cid: str, user=Depends(require_member)):
    c = await db.cvs.find_one({"id": cid, "user_id": user["user_id"]})
    if not c:
        raise HTTPException(404, "Currículo não encontrado")
    return await _create_cv(user["user_id"], CvIn(label=f"{c['label']} (cópia)"[:80], data=c["data"]))


@router.delete("/cvs/{cid}")
async def delete_cv(cid: str, user=Depends(require_member)):
    res = await db.cvs.delete_one({"id": cid, "user_id": user["user_id"]})
    if not res.deleted_count:
        raise HTTPException(404, "Currículo não encontrado")
    return {"ok": True}


_ = datetime
