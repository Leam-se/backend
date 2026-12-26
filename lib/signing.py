"""Signature engine shared by the owner's in-app signing and the signer's personal link:
validates the input, burns the PNG into the PDF, and produces the final file + audit page."""
import base64
import hashlib
import secrets

from fastapi import HTTPException
from pydantic import BaseModel, Field

from lib import pdfsign
from lib.db import db
from lib.email_service import now
from lib.files import get_file, put_file


class Placement(BaseModel):
    page: int = Field(ge=0)
    x: float = Field(ge=0, le=1)
    y: float = Field(ge=0, le=1)
    w: float = Field(gt=0.02, le=1)
    h: float = Field(gt=0.01, le=1)


def new_token() -> tuple[str, str]:
    raw = secrets.token_urlsafe(32)
    return raw, token_hash(raw)


def token_hash(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


async def base_pdf(d: dict) -> bytes:
    if d.get("file_id"):
        return await get_file(d["file_id"])
    return pdfsign.text_to_pdf(d["title"], d.get("content", ""))


async def current_pdf(d: dict) -> bytes:
    if d.get("final_file_id"):
        return await get_file(d["final_file_id"])
    return pdfsign.stamp(await base_pdf(d), d["signers"])


def is_expired(d: dict) -> bool:
    exp = d.get("expires_at")
    return d["stage"] != "assinado" and bool(exp) and exp.replace(tzinfo=exp.tzinfo or __import__("datetime").timezone.utc) < now()


async def apply_signature(d: dict, signer_id: str, image: str, pl: Placement, agree: bool, ip: str, origin: str) -> None:
    """Sign as exactly one signer; when the last one signs, store the final PDF in Documentos Assinados."""
    if is_expired(d):
        raise HTTPException(409, "Documento expirado")
    if d["stage"] != "aguardando":
        raise HTTPException(409, "Este documento não está aguardando assinatura")
    if not agree:
        raise HTTPException(422, "É preciso concordar com o conteúdo")
    if not image.startswith("data:image/png;base64,"):
        raise HTTPException(422, "Assinatura deve ser uma imagem PNG")
    try:
        base64.b64decode(image.split(",", 1)[1], validate=True)
    except Exception:
        raise HTTPException(422, "Imagem de assinatura inválida")
    base = await base_pdf(d)
    if pl.x + pl.w > 1.001 or pl.y + pl.h > 1.001 or pl.page >= pdfsign.page_count(base):
        raise HTTPException(422, "Posição da assinatura fora da página")
    signer = next((s for s in d["signers"] if s["id"] == signer_id), None)
    if not signer:
        raise HTTPException(404, "Signatário não encontrado")
    if signer.get("signed_at"):
        raise HTTPException(409, "Este signatário já assinou")
    signer.update({"signature_png": image, "placement": pl.model_dump(), "signed_at": now(), "ip": ip,
                   "token_hash": None})
    upd: dict = {"signers": d["signers"], "updated_at": now()}
    if all(s.get("signed_at") for s in d["signers"]):
        stamped = pdfsign.stamp(base, d["signers"])
        final = pdfsign.audit_page(stamped, {
            "title": d["title"], "protocol": d["protocol"], "completed_at": now(), "base_hash": d.get("base_hash") or "-",
            "verify_url": f"{origin}/verificar/{d['protocol']}" if origin else "",
            "signers": [s | {"doc_masked": (s.get("doc_id") or "")[-4:].rjust(len(s.get("doc_id") or ""), "•")}
                        for s in d["signers"]]})
        upd.update({"final_file_id": await put_file(final, f"{d['title']}-assinado.pdf", d["user_id"], "application/pdf"),
                    "hash": pdfsign.sha256(final), "stage": "assinado", "signed_at": now(), "folder": "Documentos Assinados"})
    # Only this signer's slot changes; the stage guard prevents a concurrent double finalisation.
    res = await db.sign_docs.update_one({"id": d["id"], "stage": "aguardando",
                                         "signers": {"$elemMatch": {"id": signer_id, "signed_at": None}}}, {"$set": upd})
    if not res.modified_count:
        raise HTTPException(409, "Este signatário já assinou")
