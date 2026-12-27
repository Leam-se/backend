"""Authorization helpers for platform owners, scoped admins, suspended accounts, and optional sign-in."""
import os

from fastapi import Depends, HTTPException

from lib.db import db
from session_auth import optional_user_id, require_user  # noqa: F401  (re-exported)

# Owner e-mails. Override with ADMIN_EMAILS (comma separated) in the environment.
DEFAULT_ADMINS = "adminleamse@gmail.com"
ADMIN_PERMISSIONS = ("overview", "users", "billing", "platform_settings")


def admin_emails() -> set[str]:
    raw = os.environ.get("ADMIN_EMAILS") or DEFAULT_ADMINS
    return {e.strip().lower() for e in raw.split(",") if e.strip()}


async def user_email(user_id: str) -> str:
    u = await db.users.find_one({"id": user_id}, {"email": 1})
    return (u or {}).get("email", "")


async def admin_access(user_id: str) -> dict | None:
    u = await db.users.find_one({"id": user_id}, {"email": 1, "email_verified": 1})
    if not u or not u.get("email_verified"):
        return None
    email = (u.get("email") or "").strip().lower()
    if email in admin_emails():
        return {"role": "owner", "permissions": list(ADMIN_PERMISSIONS)}
    record = await db.admin_accounts.find_one({"user_id": user_id, "status": "active"})
    if not record or (record.get("email") or "").strip().lower() != email:
        return None
    role = record.get("role")
    if role == "full":
        return {"role": "full", "permissions": list(ADMIN_PERMISSIONS)}
    if role == "limited":
        permissions = [p for p in record.get("permissions", []) if p in ADMIN_PERMISSIONS]
        return {"role": "limited", "permissions": permissions}
    return None


async def is_admin(user_id: str) -> bool:
    """Only verified owners and explicitly assigned, active admins can access the admin panel."""
    return await admin_access(user_id) is not None


async def require_admin(user=Depends(require_user)) -> dict:
    access = await admin_access(user["user_id"])
    if not access:
        raise HTTPException(403, "Acesso restrito ao administrador")
    return {**user, "admin_role": access["role"], "admin_permissions": access["permissions"]}


def require_admin_permission(permission: str):
    if permission not in ADMIN_PERMISSIONS:
        raise ValueError(f"Unknown admin permission: {permission}")

    async def dependency(user=Depends(require_admin)) -> dict:
        if user["admin_role"] not in ("owner", "full") and permission not in user["admin_permissions"]:
            raise HTTPException(403, "Seu perfil de administrador não tem acesso a esta área")
        return user

    return dependency


async def require_platform_owner(user=Depends(require_admin)) -> dict:
    if user["admin_role"] != "owner":
        raise HTTPException(403, "Esta ação é exclusiva do dono da plataforma")
    return user


async def require_member(user=Depends(require_user)) -> dict:
    """Signed-in customer whose account is not suspended by the admin."""
    prof = await db.profiles.find_one({"user_id": user["user_id"]}, {"blocked": 1})
    if prof and prof.get("blocked"):
        raise HTTPException(403, "Conta suspensa. Fale com o suporte.")
    return user


async def audit(actor: str, action: str, target: str = "", detail: dict | None = None) -> None:
    from datetime import datetime, timezone
    await db.audit_log.insert_one({"actor": actor, "action": action, "target": target,
                                   "detail": detail or {}, "at": datetime.now(timezone.utc)})
