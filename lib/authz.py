"""Authorization helpers: platform admin (owner of the software), suspended accounts, optional sign-in."""
import os

from fastapi import Depends, HTTPException

from lib.db import db
from session_auth import optional_user_id, require_user  # noqa: F401  (re-exported)

# Owner e-mails. Override with ADMIN_EMAILS (comma separated) in the environment.
DEFAULT_ADMINS = "adminleamse@gmail.com"


def admin_emails() -> set[str]:
    raw = os.environ.get("ADMIN_EMAILS") or DEFAULT_ADMINS
    return {e.strip().lower() for e in raw.split(",") if e.strip()}


async def user_email(user_id: str) -> str:
    u = await db.users.find_one({"id": user_id}, {"email": 1})
    return (u or {}).get("email", "")


async def is_admin(user_id: str) -> bool:
    """Admin = a verified account (Google, or e-mail confirmed by code) whose e-mail is an owner e-mail."""
    u = await db.users.find_one({"id": user_id}, {"email": 1, "email_verified": 1})
    return bool(u and u.get("email_verified") and u["email"] in admin_emails())


async def require_admin(user=Depends(require_user)) -> dict:
    if not await is_admin(user["user_id"]):
        raise HTTPException(403, "Acesso restrito ao administrador")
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
