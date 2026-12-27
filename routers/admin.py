"""Platform owner (admin): overview, users/companies, create accounts with password, suspend, grant/revoke plans."""
import hashlib
import html
import os
import secrets
import smtplib
from datetime import timedelta
from typing import Literal
from urllib.parse import quote, urlparse

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, EmailStr, Field
from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError
from starlette.concurrency import run_in_threadpool

from emailer import send_email
from session_auth import require_user
from lib.passwords import hash_password, password_problem
from routers.auth import new_user, norm
from lib.authz import (ADMIN_PERMISSIONS, admin_emails, admin_access, audit, is_admin, require_admin,
                       require_admin_permission, require_platform_owner, user_email)
from lib.app_origin import frontend_origin
from lib.catalog import currency_for, find_plan
from lib.db import db
from lib.transactional_mail import queue_welcome_email
from lib.documents import doc_hash, mask, validate_document
from lib.email_provider import ProviderError, get_email_api_provider
from lib.email_service import now, prepare_postal_domain
from lib.smtp import (SMTP_PLATFORM_ACCOUNT, SmtpIn, require_smtp_encryption_key, smtp_encrypt, smtp_message,
                      smtp_send)
from lib import google_oauth, instagram_oauth
from routers.account import grant

router = APIRouter(prefix="/admin")
PRODUCTS = ["link_bio", "chatbot", "marketing", "assinatura_docs"]
PERMISSION_LABELS = {
    "overview": "Visão geral",
    "users": "Gerenciar usuários",
    "billing": "Faturamento",
    "platform_settings": "Configurações da plataforma",
}


@router.get("/check")
async def check(user=Depends(require_user)):
    access = await admin_access(user["user_id"])
    return {
        "is_admin": access is not None,
        "is_owner": access is not None and access["role"] == "owner",
        "role": access["role"] if access else None,
        "permissions": access["permissions"] if access else [],
    }


@router.get("/me")
async def admin_profile(admin=Depends(require_admin)):
    account = await db.users.find_one({"id": admin["user_id"]}, {"_id": 0, "name": 1, "email": 1, "picture": 1,
                                                                  "email_verified": 1, "created_at": 1})
    profile = await db.profiles.find_one({"user_id": admin["user_id"]}, {"_id": 0, "full_name": 1, "company_name": 1})
    return {
        "user_id": admin["user_id"],
        "name": (profile or {}).get("full_name") or (account or {}).get("name", ""),
        "email": (account or {}).get("email", ""),
        "picture": (account or {}).get("picture", ""),
        "email_verified": bool((account or {}).get("email_verified")),
        "company_name": (profile or {}).get("company_name", ""),
        "role": admin["admin_role"],
        "permissions": admin["admin_permissions"],
        "is_owner": admin["admin_role"] == "owner",
        "created_at": (account or {}).get("created_at"),
    }


class AdminProfileIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)


class TestModeIn(BaseModel):
    enabled: bool


@router.get("/test-mode")
async def test_mode_status(_=Depends(require_platform_owner)):
    settings = await db.platform_settings.find_one({"_id": "global"}, {"test_mode_enabled": 1})
    return {"enabled": settings.get("test_mode_enabled", True) if settings else True}


@router.put("/test-mode")
async def update_test_mode(body: TestModeIn, admin=Depends(require_platform_owner)):
    await db.platform_settings.update_one(
        {"_id": "global"},
        {"$set": {"test_mode_enabled": body.enabled, "updated_at": now(), "updated_by": admin["user_id"]}},
        upsert=True,
    )
    await audit(admin["user_id"], "platform.test_mode.update", "global", {"enabled": body.enabled})
    return {"enabled": body.enabled}


@router.put("/me")
async def update_admin_profile(body: AdminProfileIn, admin=Depends(require_admin)):
    name = body.name.strip()
    if len(name) < 2:
        raise HTTPException(422, "Informe um nome de pelo menos 2 caracteres")
    await db.users.update_one({"id": admin["user_id"]}, {"$set": {"name": name}})
    await db.profiles.update_one({"user_id": admin["user_id"]}, {"$set": {"full_name": name}})
    await audit(admin["user_id"], "admin.profile.update", admin["user_id"])
    return {"ok": True, "name": name}


class AdminAccessIn(BaseModel):
    role: Literal["full", "limited"]
    permissions: list[Literal["overview", "users", "billing", "platform_settings"]] = Field(
        default_factory=lambda: ["overview", "users"], min_length=1
    )


class AdminInviteIn(AdminAccessIn):
    email: EmailStr


class AcceptAdminInvitationIn(BaseModel):
    token: str = Field(min_length=20, max_length=200)


@router.get("/admins")
async def list_admins(_=Depends(require_platform_owner)):
    records = await db.admin_accounts.find({"status": "active"}, {"_id": 0}).sort("created_at", -1).to_list(500)
    pending = await db.admin_invites.find(
        {"status": {"$in": ["pending", "accepting"]}, "expires_at": {"$gt": now()}},
        {"_id": 0, "id": 1, "email": 1, "role": 1, "permissions": 1, "created_at": 1, "expires_at": 1},
    ).sort("created_at", -1).to_list(500)
    user_ids = [record["user_id"] for record in records]
    users_by_id = {
        user["id"]: user
        for user in await db.users.find(
            {"id": {"$in": user_ids}},
            {"_id": 0, "id": 1, "email": 1, "name": 1},
        ).to_list(len(user_ids))
    } if user_ids else {}
    profiles_by_id = {
        profile["user_id"]: profile
        for profile in await db.profiles.find(
            {"user_id": {"$in": user_ids}},
            {"_id": 0, "user_id": 1, "full_name": 1},
        ).to_list(len(user_ids))
    } if user_ids else {}
    return {
        "admins": [
            {
                "user_id": record["user_id"],
                "email": users_by_id.get(record["user_id"], {}).get("email", record.get("email", "")),
                "name": profiles_by_id.get(record["user_id"], {}).get("full_name")
                        or users_by_id.get(record["user_id"], {}).get("name", ""),
                "role": record["role"],
                "permissions": record.get("permissions", []),
                "created_at": record.get("created_at"),
            }
            for record in records
        ],
        "invitations": pending,
        "permission_labels": PERMISSION_LABELS,
    }


@router.post("/admins/invitations")
async def invite_admin(body: AdminInviteIn, admin=Depends(require_platform_owner)):
    email = norm(str(body.email))
    if email in admin_emails():
        raise HTTPException(409, "Este e-mail já pertence a um dono da plataforma")
    user = await db.users.find_one({"email": email}, {"id": 1})
    if user and await db.admin_accounts.find_one({"user_id": user["id"], "status": "active"}):
        raise HTTPException(409, "Este usuário já possui acesso de administrador")
    if await db.admin_invites.find_one({
        "email": email, "status": {"$in": ["pending", "accepting"]}, "expires_at": {"$gt": now()}
    }):
        raise HTTPException(409, "Já existe um convite pendente para este e-mail")

    token = secrets.token_urlsafe(32)
    invite_id = "ainv_" + secrets.token_hex(12)
    permissions = list(ADMIN_PERMISSIONS) if body.role == "full" else sorted(set(body.permissions))
    row = {
        "id": invite_id,
        "email": email,
        "role": body.role,
        "permissions": permissions,
        "token_hash": hashlib.sha256(token.encode()).hexdigest(),
        "status": "pending",
        "created_by": admin["user_id"],
        "created_at": now(),
        "expires_at": now() + timedelta(days=7),
    }
    await db.admin_invites.insert_one(row)
    accept_url = f"{frontend_origin()}/admin/accept?token={quote(token, safe='')}"
    scope = "todas as áreas do painel" if body.role == "full" else ", ".join(
        PERMISSION_LABELS[permission] for permission in permissions
    )
    try:
        await send_email(
            to=[email],
            subject="Convite para administrar a Xesma",
            html=(
                "<p>Você recebeu um convite para administrar a plataforma Xesma.</p>"
                f"<p>Nível de acesso: <strong>{html.escape(scope)}</strong>.</p>"
                f'<p><a href="{html.escape(accept_url, quote=True)}">Aceitar convite</a></p>'
                "<p>O convite expira em 7 dias. Entre ou crie uma conta com este mesmo e-mail para aceitar.</p>"
            ),
            idempotency_key=invite_id,
        )
    except HTTPException:
        await db.admin_invites.delete_one({"id": invite_id})
        raise
    await audit(admin["user_id"], "admin.invite", email, {"role": body.role, "permissions": permissions})
    return {"id": invite_id, "email": email, "role": body.role, "permissions": permissions, "expires_at": row["expires_at"]}


@router.post("/admins/invitations/accept")
async def accept_admin_invitation(body: AcceptAdminInvitationIn, user=Depends(require_user)):
    account = await db.users.find_one({"id": user["user_id"]}, {"email": 1, "email_verified": 1})
    if not account or not account.get("email_verified"):
        raise HTTPException(403, "Confirme o e-mail da sua conta antes de aceitar o convite")
    token_hash = hashlib.sha256(body.token.encode()).hexdigest()
    email = (account.get("email") or "").strip().lower()
    invite = await db.admin_invites.find_one_and_update({
        "token_hash": token_hash,
        "email": email,
        "status": "pending",
        "expires_at": {"$gt": now()},
    }, {"$set": {"status": "accepting", "accepting_by": user["user_id"], "accepting_at": now()}},
        return_document=ReturnDocument.AFTER)
    if not invite:
        accepted = await db.admin_invites.find_one({
            "token_hash": token_hash,
            "email": email,
            "status": "accepted",
            "accepted_by": user["user_id"],
        })
        if accepted:
            await db.admin_accounts.update_one(
                {"user_id": user["user_id"], "invite_id": accepted["id"], "status": "provisioning"},
                {"$set": {"status": "active", "activated_at": now()}},
            )
            if await db.admin_accounts.find_one({"user_id": user["user_id"], "invite_id": accepted["id"], "status": "active"}):
                return {"ok": True, "role": accepted["role"], "permissions": accepted.get("permissions", [])}
        raise HTTPException(404, "Convite inválido, expirado ou destinado a outro e-mail")
    if await db.admin_accounts.find_one({"user_id": user["user_id"], "status": "active"}):
        await db.admin_invites.update_one(
            {"id": invite["id"], "status": "accepting", "accepting_by": user["user_id"]},
            {"$set": {"status": "pending"}, "$unset": {"accepting_by": "", "accepting_at": ""}},
        )
        raise HTTPException(409, "Esta conta já possui acesso de administrador")
    await db.admin_accounts.update_one(
        {"user_id": user["user_id"]},
        {"$set": {
            "user_id": user["user_id"],
            "email": email,
            "role": invite["role"],
            "permissions": invite.get("permissions", []),
            "status": "provisioning",
            "created_by": invite["created_by"],
            "invite_id": invite["id"],
            "created_at": now(),
        }},
        upsert=True,
    )
    result = await db.admin_invites.update_one(
        {"id": invite["id"], "status": "accepting", "accepting_by": user["user_id"]},
        {"$set": {"status": "accepted", "accepted_by": user["user_id"], "accepted_at": now()},
         "$unset": {"accepting_by": "", "accepting_at": ""}},
    )
    if not result.matched_count:
        await db.admin_accounts.delete_one({"user_id": user["user_id"], "invite_id": invite["id"]})
        raise HTTPException(409, "O convite foi cancelado antes de ser aceito")
    activated = await db.admin_accounts.update_one(
        {"user_id": user["user_id"], "invite_id": invite["id"], "status": "provisioning"},
        {"$set": {"status": "active", "activated_at": now()}},
    )
    if not activated.matched_count:
        raise HTTPException(409, "Não foi possível ativar o acesso. Tente aceitar o convite novamente.")
    await audit(user["user_id"], "admin.invite.accept", invite["id"])
    return {"ok": True, "role": invite["role"], "permissions": invite.get("permissions", [])}


@router.put("/admins/{uid}")
async def update_admin(uid: str, body: AdminAccessIn, admin=Depends(require_platform_owner)):
    account = await db.users.find_one({"id": uid}, {"email": 1})
    if not account:
        raise HTTPException(404, "Administrador não encontrado")
    email = (account.get("email") or "").strip().lower()
    if email in admin_emails():
        raise HTTPException(403, "O acesso do dono da plataforma não pode ser alterado")
    permissions = list(ADMIN_PERMISSIONS) if body.role == "full" else sorted(set(body.permissions))
    result = await db.admin_accounts.update_one(
        {"user_id": uid, "status": "active"},
        {"$set": {"email": email, "role": body.role, "permissions": permissions, "updated_at": now(),
                  "updated_by": admin["user_id"]}},
    )
    if not result.matched_count:
        raise HTTPException(404, "Administrador não encontrado")
    await audit(admin["user_id"], "admin.update", uid, {"role": body.role, "permissions": permissions})
    return {"ok": True, "role": body.role, "permissions": permissions}


@router.delete("/admins/{uid}")
async def revoke_admin(uid: str, admin=Depends(require_platform_owner)):
    account = await db.users.find_one({"id": uid}, {"email": 1})
    if account and (account.get("email") or "").strip().lower() in admin_emails():
        raise HTTPException(403, "O acesso do dono da plataforma não pode ser removido")
    result = await db.admin_accounts.update_one(
        {"user_id": uid, "status": "active"},
        {"$set": {"status": "revoked", "revoked_by": admin["user_id"], "revoked_at": now()}},
    )
    if not result.matched_count:
        raise HTTPException(404, "Administrador não encontrado")
    await audit(admin["user_id"], "admin.revoke", uid)
    return {"ok": True}


@router.delete("/admins/invitations/{invite_id}")
async def revoke_admin_invitation(invite_id: str, admin=Depends(require_platform_owner)):
    invite = await db.admin_invites.find_one_and_update(
        {"id": invite_id, "status": {"$in": ["pending", "accepting"]}},
        {"$set": {"status": "revoked", "revoked_by": admin["user_id"], "revoked_at": now()}},
        return_document=ReturnDocument.AFTER,
    )
    if not invite:
        raise HTTPException(404, "Convite pendente não encontrado")
    await db.admin_accounts.delete_one({"invite_id": invite_id, "status": "provisioning"})
    await audit(admin["user_id"], "admin.invite.revoke", invite_id)
    return {"ok": True}


class GoogleOAuthConfigIn(BaseModel):
    client_id: str = Field(min_length=10, max_length=500)
    client_secret: str | None = Field(default=None, min_length=10, max_length=500)


class InstagramOAuthConfigIn(BaseModel):
    app_id: str = Field(min_length=1, max_length=100)
    config_id: str = Field(min_length=1, max_length=100)
    app_secret: str | None = Field(default=None, min_length=10, max_length=500)


@router.get("/instagram-oauth")
async def instagram_oauth_status(
    _=Depends(require_admin_permission("platform_settings")),
):
    settings = await db.instagram_oauth_config.find_one(
        {"_id": "instagram"}, {"app_id": 1, "config_id": 1}
    )
    env_app_id = os.environ.get("INSTAGRAM_APP_ID", "").strip()
    env_config_id = os.environ.get("INSTAGRAM_CONFIG_ID", "").strip()
    return {
        "configured": await instagram_oauth.configured(),
        "app_id": (settings or {}).get("app_id") or env_app_id,
        "config_id": (settings or {}).get("config_id") or env_config_id,
        "source": (
            "database" if settings else ("environment" if env_app_id else None)
        ),
        "redirect_uri": instagram_oauth.redirect_uri(),
    }


@router.put("/instagram-oauth")
async def save_instagram_oauth(
    body: InstagramOAuthConfigIn,
    admin=Depends(require_admin_permission("platform_settings")),
):
    app_id = body.app_id.strip()
    config_id = body.config_id.strip()
    if not app_id.isdigit() or not config_id.isdigit():
        raise HTTPException(
            422, "O App ID e o ID da configuração devem conter apenas números"
        )
    app_secret = body.app_secret.strip() if body.app_secret else None
    await instagram_oauth.save_credentials(app_id, config_id, app_secret)
    await audit(admin["user_id"], "instagram_oauth.configure", "instagram")
    return {"ok": True, "configured": await instagram_oauth.configured()}


@router.get("/google-oauth")
async def google_oauth_status(
    request: Request, _=Depends(require_admin_permission("platform_settings"))
):
    settings = await db.google_oauth_config.find_one(
        {"_id": "google"}, {"client_id": 1}
    )
    env_client_id = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
    forwarded_host = (
        (
            request.headers.get("x-forwarded-host")
            or request.headers.get("host")
            or ""
        )
        .split(",")[0]
        .strip()
    )
    callback = (os.environ.get("GOOGLE_REDIRECT_URI") or "").strip()
    if not callback and forwarded_host:
        callback = f"https://{forwarded_host}/api/auth/google/callback"
    return {
        "configured": await google_oauth.configured(),
        "client_id": (settings or {}).get("client_id") or env_client_id,
        "source": (
            "database" if settings else ("environment" if env_client_id else None)
        ),
        "redirect_uri": callback,
    }


@router.put("/google-oauth")
async def save_google_oauth(body: GoogleOAuthConfigIn, admin=Depends(require_admin_permission("platform_settings"))):
    client_id = body.client_id.strip()
    client_secret = body.client_secret.strip() if body.client_secret else None
    await google_oauth.save_credentials(client_id, client_secret)
    await audit(admin["user_id"], "google_oauth.configure", "google")
    return {"ok": True, "configured": await google_oauth.configured()}


def platform_smtp_public(row: dict | None) -> dict:
    if not row:
        return {"configured": False, "password_configured": False}
    return {
        "configured": True,
        "password_configured": bool(row.get("password")),
        **{key: row.get(key) for key in ("host", "port", "tls", "ssl", "username", "sender", "domain")},
    }


@router.get("/platform-smtp")
async def platform_smtp_status(_=Depends(require_platform_owner)):
    row = await db.smtp_settings.find_one({"account": SMTP_PLATFORM_ACCOUNT}, {"_id": 0})
    return platform_smtp_public(row)


@router.put("/platform-smtp")
async def save_platform_smtp(body: SmtpIn, admin=Depends(require_platform_owner)):
    previous = await db.smtp_settings.find_one({"account": SMTP_PLATFORM_ACCOUNT}, {"password": 1})
    if body.password or (previous or {}).get("password"):
        require_smtp_encryption_key()
    row = {"account": SMTP_PLATFORM_ACCOUNT, **body.model_dump(exclude={"password"}), "updated_at": now()}
    if body.password:
        row["password"] = smtp_encrypt(body.password)
    else:
        row["password"] = (previous or {}).get("password", "")
    await db.smtp_settings.update_one({"account": SMTP_PLATFORM_ACCOUNT}, {"$set": row}, upsert=True)
    await audit(admin["user_id"], "platform_smtp.configure", SMTP_PLATFORM_ACCOUNT)
    return platform_smtp_public(row)


@router.post("/platform-smtp/test")
async def test_platform_smtp(admin=Depends(require_platform_owner)):
    row = await db.smtp_settings.find_one({"account": SMTP_PLATFORM_ACCOUNT})
    if not row:
        raise HTTPException(409, "Salve o SMTP central antes de enviar o teste")
    message = smtp_message(
        sender=row["sender"],
        to=[row["sender"]],
        subject="Teste SMTP central Xesma",
        text="Conexao SMTP central da Xesma configurada com sucesso.",
        html="<p>Conexao SMTP central da Xesma configurada com sucesso.</p>",
    )
    try:
        await run_in_threadpool(smtp_send, row, message)
    except HTTPException:
        raise
    except (smtplib.SMTPException, OSError) as exc:
        raise HTTPException(502, f"Falha no SMTP central: {type(exc).__name__}") from exc
    await audit(admin["user_id"], "platform_smtp.test", SMTP_PLATFORM_ACCOUNT)
    return {"ok": True, "message": "E-mail de teste enviado ao remetente configurado"}


@router.delete("/platform-smtp")
async def delete_platform_smtp(admin=Depends(require_platform_owner)):
    await db.smtp_settings.delete_one({"account": SMTP_PLATFORM_ACCOUNT})
    await audit(admin["user_id"], "platform_smtp.remove", SMTP_PLATFORM_ACCOUNT)
    return {"ok": True}


async def active_products(uid: str) -> list[dict]:
    out = []
    async for s in db.subscriptions.find({"user_id": uid, "status": "active"}, {"_id": 0}):
        exp = s.get("expires_at")
        if exp and exp.replace(tzinfo=None) < now().replace(tzinfo=None):
            continue
        out.append({"product": s["product"], "plan_id": s["plan_id"], "interval": s["interval"], "source": s.get("source"),
                    "expires_at": exp})
    return out


async def delegated_admin_ids() -> list[str]:
    return await db.admin_accounts.distinct("user_id", {"status": "active"})


@router.get("/overview")
async def overview(_=Depends(require_admin_permission("overview"))):
    live = {"legacy": {"$ne": True}, "email": {"$nin": list(admin_emails())}}
    live["user_id"] = {"$nin": await delegated_admin_ids()}
    total = await db.profiles.count_documents(live)
    blocked = await db.profiles.count_documents({**live, "blocked": True})
    by_product = {p: await db.subscriptions.count_documents({"product": p, "status": "active"}) for p in PRODUCTS}
    paying = len(await db.subscriptions.distinct("user_id", {"status": "active", "source": "stripe"}))
    return {"users": total, "active": total - blocked, "blocked": blocked, "paying": paying, "by_product": by_product,
            "email_domains": await db.email_domains.count_documents({}),
            "emails_month": await db.emails.count_documents({"created_at": {"$gte": now().replace(day=1, hour=0, minute=0, second=0)}})}


@router.get("/users")
async def users(_=Depends(require_admin_permission("users")), q: str = "", status: str = ""):
    f: dict = {"legacy": {"$ne": True}, "email": {"$nin": list(admin_emails())}}
    f["user_id"] = {"$nin": await delegated_admin_ids()}
    if status == "blocked":
        f["blocked"] = True
    elif status == "active":
        f["blocked"] = {"$ne": True}
    if q:
        import re
        rx = {"$regex": re.escape(q), "$options": "i"}
        f["$or"] = [{"full_name": rx}, {"company_name": rx}, {"email": rx}]
    out = []
    async for p in db.profiles.find(f, {"_id": 0, "doc_hash": 0}).sort("created_at", -1).limit(500):
        if not p.get("email"):
            p["email"] = await user_email(p["user_id"])
            if p["email"]:
                await db.profiles.update_one({"user_id": p["user_id"]}, {"$set": {"email": p["email"]}})
        p["products"] = await active_products(p["user_id"])
        p["blocked"] = bool(p.get("blocked"))
        out.append(p)
    return out


def billing_status(tx: dict) -> str:
    if tx.get("payment_status") in ("failed", "requires_payment_method") or tx.get("status") == "failed":
        return "failed"
    if (
        tx.get("subscription_status") in ("canceled", "unpaid", "incomplete_expired")
        or tx.get("status") in ("canceled", "expired")
    ):
        return "canceled"
    if tx.get("status") in ("refunded", "partially_refunded"):
        return tx["status"]
    if tx.get("payment_status") == "paid":
        return "paid"
    return "pending"


@router.get("/billing/summary")
async def billing_summary(_=Depends(require_admin_permission("billing"))):
    revenue = await db.payment_transactions.aggregate([
        {"$match": {"payment_status": "paid"}},
        {"$group": {
            "_id": {"$toUpper": {"$ifNull": ["$currency", ""]}},
            "amount_cents": {"$sum": "$amount_cents"},
            "transactions": {"$sum": 1},
        }},
        {"$sort": {"_id": 1}},
    ]).to_list(None)
    return {
        "paid": await db.payment_transactions.count_documents({"payment_status": "paid"}),
        "pending": await db.payment_transactions.count_documents({"payment_status": "pending"}),
        "failed": await db.payment_transactions.count_documents({
            "$or": [
                {"payment_status": {"$in": ["failed", "requires_payment_method"]}},
                {"status": "failed"},
            ],
        }),
        "canceled_subscriptions": await db.subscriptions.count_documents({"status": "canceled"}),
        "revenue": [
            {
                "currency": item["_id"],
                "amount_cents": item["amount_cents"],
                "transactions": item["transactions"],
            }
            for item in revenue
        ],
    }


@router.get("/billing/transactions")
async def billing_transactions(
    status: str = Query(default="all", pattern="^(all|paid|pending|canceled|failed)$"),
    _=Depends(require_admin_permission("billing")),
):
    filters = {
        "paid": {"payment_status": "paid"},
        "pending": {"payment_status": "pending"},
        "failed": {"$or": [
            {"payment_status": {"$in": ["failed", "requires_payment_method"]}},
            {"status": "failed"},
        ]},
        "canceled": {"$or": [
            {"subscription_status": {"$in": ["canceled", "unpaid", "incomplete_expired"]}},
            {"status": {"$in": ["canceled", "expired"]}},
        ]},
    }
    query = filters.get(status, {})
    transactions = await db.payment_transactions.find(query, {"_id": 0}).sort("created_at", -1).limit(200).to_list(200)
    user_ids = list({tx.get("user_id") for tx in transactions if tx.get("user_id")})
    user_rows = await db.profiles.find(
        {"user_id": {"$in": user_ids}},
        {"_id": 0, "user_id": 1, "email": 1, "full_name": 1},
    ).to_list(len(user_ids)) if user_ids else []
    users_by_id = {user["user_id"]: user for user in user_rows}
    return [
        {
            "session_id": tx["session_id"],
            "user_email": users_by_id.get(tx.get("user_id"), {}).get("email", ""),
            "user_name": users_by_id.get(tx.get("user_id"), {}).get("full_name", ""),
            "product": tx.get("product", ""),
            "plan_id": tx.get("plan_id", ""),
            "interval": tx.get("interval", ""),
            "status": billing_status(tx),
            "amount_cents": tx.get("amount_cents", 0),
            "currency": (tx.get("currency") or "").upper(),
            "created_at": tx.get("created_at"),
            "updated_at": tx.get("updated_at"),
        }
        for tx in transactions
    ]


class CreateUserIn(BaseModel):
    email: str = Field(max_length=320)
    password: str = Field(min_length=8, max_length=72)
    full_name: str = Field(min_length=2, max_length=120)
    company_name: str = Field(min_length=1, max_length=120)
    country: str = Field(pattern="^(BR|AO|PT|US|OTHER)$")
    doc_type: str = Field(max_length=20)
    doc_number: str = Field(min_length=4, max_length=40)
    passport_country: str = Field("", max_length=60)


@router.post("/users")
async def create_user(body: CreateUserIn, admin=Depends(require_admin_permission("users"))):
    normalized, err = validate_document(body.country, body.doc_type, body.doc_number)
    if err:
        raise HTTPException(400, err)
    h = doc_hash(body.doc_type, normalized + (f":{body.passport_country}" if body.doc_type == "PASSPORT" else ""))
    if await db.profiles.find_one({"doc_hash": h}):
        raise HTTPException(409, "Este documento já está vinculado a outra conta")
    if p := password_problem(body.password):
        raise HTTPException(422, p)
    email = norm(body.email)
    if email in admin_emails():
        raise HTTPException(422, "Este e-mail é reservado ao administrador")
    if await db.users.find_one({"email": email}):
        raise HTTPException(409, "Já existe uma conta com este e-mail")
    # The admin vouches for the address; the person can change the password later via "Esqueci minha senha".
    uid = (await new_user(email, body.full_name, password_hash=hash_password(body.password), email_verified=True,
                          created_by_admin=True))["id"]
    prof = {"user_id": uid, "full_name": body.full_name.strip(), "company_name": body.company_name.strip(), "segment": "Geral",
            "country": body.country, "currency": currency_for(body.country), "doc_type": body.doc_type,
            "doc_masked": mask(normalized), "created_at": now(), "email": body.email.strip().lower(),
            "doc_hash": h, "accepted_terms_at": None, "created_by_admin": True}
    try:
        await db.profiles.insert_one(prof)
    except DuplicateKeyError:
        await db.users.update_one({"id": uid}, {"$set": {"status": "disabled", "orphaned": True}})
        raise HTTPException(409, "Este documento já está vinculado a outra conta")
    await audit(admin["user_id"], "user.create", uid, {"email": prof["email"]})
    await queue_welcome_email({"id": uid, "email": prof["email"], "name": prof["full_name"]})
    return {"user_id": uid, "email": prof["email"]}


class StatusIn(BaseModel):
    active: bool


@router.post("/users/{uid}/status")
async def set_status(uid: str, body: StatusIn, admin=Depends(require_admin_permission("users"))):
    if await is_admin(uid):
        raise HTTPException(403, "Gerencie o acesso deste administrador na seção Administradores")
    if not await db.profiles.find_one({"user_id": uid}):
        raise HTTPException(404, "Usuário não encontrado")
    # Suspension also ends every open session (session_version bump).
    await db.users.update_one({"id": uid}, {"$set": {"status": "active" if body.active else "disabled"},
                                            **({} if body.active else {"$inc": {"session_version": 1}})})
    await db.profiles.update_one({"user_id": uid}, {"$set": {"blocked": not body.active, "status_changed_at": now()}})
    await audit(admin["user_id"], "user.activate" if body.active else "user.suspend", uid)
    return {"ok": True}


class GrantIn(BaseModel):
    product: str
    plan_id: str
    interval: str = Field(pattern="^(week|month|year)$")


@router.post("/users/{uid}/grant")
async def grant_plan(uid: str, body: GrantIn, admin=Depends(require_admin_permission("users"))):
    if await is_admin(uid):
        raise HTTPException(403, "Planos de contas administradoras não podem ser alterados por esta área")
    if not await db.profiles.find_one({"user_id": uid}):
        raise HTTPException(404, "Usuário não encontrado")
    if not find_plan(body.product, body.plan_id):
        raise HTTPException(400, "Plano inválido para este produto")
    await grant(uid, body.product, body.plan_id, body.interval, "admin")
    await audit(admin["user_id"], "plan.grant", uid, body.model_dump())
    return {"ok": True}


class RevokeIn(BaseModel):
    product: str


@router.post("/users/{uid}/revoke")
async def revoke_plan(uid: str, body: RevokeIn, admin=Depends(require_admin_permission("users"))):
    if await is_admin(uid):
        raise HTTPException(403, "Planos de contas administradoras não podem ser alterados por esta área")
    sub = await db.subscriptions.find_one({"user_id": uid, "product": body.product, "status": "active"})
    if not sub:
        raise HTTPException(404, "Plano ativo não encontrado")
    if sub.get("stripe_subscription_id"):
        import payments
        await payments.cancel_stripe_subscription(sub["stripe_subscription_id"])
    await db.subscriptions.update_one({"_id": sub["_id"]}, {"$set": {"status": "canceled"}})
    await audit(admin["user_id"], "plan.revoke", uid, body.model_dump())
    return {"ok": True}


@router.get("/audit")
async def audit_log(_=Depends(require_admin_permission("platform_settings"))):
    return await db.audit_log.find({}, {"_id": 0}).sort("at", -1).to_list(100)


class PostalConfigIn(BaseModel):
    base_url: str = Field(min_length=8, max_length=300)
    api_key: str = Field(default="", max_length=512)
    test_from: EmailStr


class PostalDnsRecordIn(BaseModel):
    record: str = Field(min_length=1, max_length=80)
    type: Literal["TXT", "CNAME", "MX", "A", "AAAA"]
    name: str = Field(min_length=1, max_length=253)
    value: str = Field(min_length=1, max_length=2048)
    priority: int | None = Field(default=None, ge=0, le=65535)


class PostalDnsRecordsIn(BaseModel):
    records: list[PostalDnsRecordIn] = Field(min_length=1, max_length=20)


def postal_config_public(config: dict | None) -> dict:
    return {
        "configured": bool(config and config.get("base_url") and config.get("api_key")),
        "base_url": (config or {}).get("base_url", ""),
        "test_from": (config or {}).get("test_from", ""),
        "tested_at": (config or {}).get("last_test_at"),
        "webhook_configured": bool((config or {}).get("webhook_token_hash")),
    }


@router.get("/email-provider")
async def postal_config(_=Depends(require_platform_owner)):
    return postal_config_public(await db.provider_config.find_one({"_id": "postal"}))


@router.put("/email-provider")
async def save_postal_config(body: PostalConfigIn, admin=Depends(require_platform_owner)):
    base_url = body.base_url.strip().rstrip("/")
    parsed = urlparse(base_url)
    local_http = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
    if (parsed.scheme != "https" and not (parsed.scheme == "http" and local_http)) or not parsed.hostname:
        raise HTTPException(422, "Use a URL HTTPS para o Postal (HTTP só é permitido em localhost)")
    if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        raise HTTPException(422, "Informe apenas a URL base do servidor Postal, sem credenciais, caminho ou parâmetros")

    previous = await db.provider_config.find_one({"_id": "postal"}) or {}
    submitted_key = body.api_key.strip()
    if submitted_key:
        require_smtp_encryption_key()
        encrypted_key = smtp_encrypt(submitted_key)
    else:
        encrypted_key = previous.get("api_key")
    if not encrypted_key:
        raise HTTPException(422, "Informe a chave de API do servidor Postal")

    update = {
        "base_url": base_url,
        "api_key": encrypted_key,
        "test_from": str(body.test_from),
        "updated_at": now(),
    }
    await db.provider_config.update_one(
        {"_id": "postal"},
        {"$set": update, "$unset": {"last_test_at": ""}},
        upsert=True,
    )
    await audit(admin["user_id"], "email_provider.postal.configure", "postal", {"base_url": base_url})
    return postal_config_public({**previous, **update})


@router.post("/email-provider/test")
async def test_postal_config(admin=Depends(require_platform_owner)):
    config = await db.provider_config.find_one({"_id": "postal"})
    if not config or not config.get("test_from"):
        raise HTTPException(409, "Salve a URL, a chave e o remetente de teste do Postal primeiro")
    recipient = await user_email(admin["user_id"])
    if not recipient:
        raise HTTPException(409, "Não foi possível localizar o e-mail do administrador")
    try:
        message_id = await (await get_email_api_provider()).send({
            "from": config["test_from"],
            "to": [recipient],
            "subject": "Teste de envio Postal da Xesma",
            "text": "O servidor Postal da Xesma aceitou o envio de teste.",
            "tags": [],
        }, "admin-test-" + secrets.token_hex(16))
    except ProviderError as exc:
        raise HTTPException(502, exc.message) from exc

    await db.provider_config.update_one({"_id": "postal"}, {"$set": {"last_test_at": now()}})
    await audit(admin["user_id"], "email_provider.postal.test", "postal", {"message_id": message_id})
    return {"ok": True, "message": f"Postal aceitou o teste; mensagem {message_id}"}


@router.post("/email-provider/webhook")
async def setup_postal_webhook(request: Request, admin=Depends(require_platform_owner)):
    if not await db.provider_config.find_one({"_id": "postal", "api_key": {"$exists": True}}):
        raise HTTPException(409, "Configure o servidor Postal antes de gerar o webhook")
    token = secrets.token_urlsafe(32)
    webhook_url = f"{str(request.base_url).rstrip('/')}/api/email-provider/webhook/{quote(token, safe='')}"
    await db.provider_config.update_one(
        {"_id": "postal"},
        {"$set": {"webhook_token_hash": hashlib.sha256(token.encode()).hexdigest(),
                  "webhook_created_at": now()}},
    )
    await audit(admin["user_id"], "email_provider.postal.webhook", "postal")
    return {"url": webhook_url}


@router.delete("/email-provider")
async def remove_postal_config(admin=Depends(require_platform_owner)):
    await db.provider_config.delete_one({"_id": "postal"})
    await audit(admin["user_id"], "email_provider.postal.remove", "postal")
    return {"ok": True}


@router.get("/email-domains")
async def postal_domains(admin=Depends(require_platform_owner)):
    domains = await db.email_domains.find({}, {"_id": 0}).sort("created_at", -1).to_list(200)
    domains = [await prepare_postal_domain(domain) for domain in domains]
    account_ids = list({domain["account"] for domain in domains})
    users = await db.users.find({"id": {"$in": account_ids}}, {"_id": 0, "id": 1, "email": 1}).to_list(len(account_ids)) if account_ids else []
    email_by_account = {user["id"]: user.get("email", "") for user in users}
    return [{**domain, "user_email": email_by_account.get(domain["account"], "")} for domain in domains]


@router.put("/email-domains/{did}/dns")
async def configure_postal_domain_dns(did: str, body: PostalDnsRecordsIn, admin=Depends(require_platform_owner)):
    domain = await db.email_domains.find_one({"id": did, "provider": "postal"}, {"_id": 0})
    if not domain:
        raise HTTPException(404, "Domínio Postal não encontrado")
    records = []
    for record in body.records:
        name = record.name.strip().rstrip(".").lower()
        domain_name = domain["name"].lower()
        if name not in ("@", domain_name) and not name.endswith("." + domain_name):
            name = f"{name}.{domain_name}"
        if any(character.isspace() for character in record.value):
            value = " ".join(record.value.split())
        else:
            value = record.value.strip()
        records.append({**record.model_dump(), "name": name, "value": value, "status": "pending"})
    await db.email_domains.update_one(
        {"id": did},
        {"$set": {"records": records, "status": "pending_dns", "verified_at": None, "records_updated_at": now()}},
    )
    await audit(admin["user_id"], "email_provider.postal.domain_dns", did, {"records": len(records)})
    return {"ok": True, "records": records}
