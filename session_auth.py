"""Request authentication for every protected route: reads the xesma session cookie, checks the user still
exists, is active and the session version matches, and rejects cross-site state-changing requests."""
from fastapi import HTTPException, Request

from lib.app_origin import _allowed
from lib.db import db
from lib.sessions import COOKIE, decode

UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}


def _same_site(request: Request) -> bool:
    origin = (request.headers.get("origin") or "").rstrip("/")
    if not origin:
        return True  # non-browser clients; SameSite=Lax already keeps the cookie off cross-site POSTs
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or ""
    return _allowed(origin) or origin.endswith("://" + host) or origin.startswith("http://localhost")


async def session_user(request: Request) -> dict | None:
    token = request.cookies.get(COOKIE)
    if not token:
        return None
    claims = await decode(token)
    if not claims:
        return None
    u = await db.users.find_one({"id": claims["sub"]}, {"_id": 0, "password_hash": 0})
    if not u or u.get("status") == "disabled" or u.get("session_version", 0) != claims.get("sv", 0):
        return None
    return u


async def require_user(request: Request) -> dict:
    if request.method in UNSAFE and not _same_site(request):
        raise HTTPException(403, "Origem não permitida")
    u = await session_user(request)
    if not u:
        raise HTTPException(401, "Faça login para continuar")
    if not u.get("email_verified"):
        raise HTTPException(403, "Confirme seu e-mail para continuar")
    return {"user_id": u["id"], "email": u["email"], "name": u.get("name", ""), "user": u}


async def optional_user_id(request: Request) -> str | None:
    u = await session_user(request)
    return u["id"] if u and u.get("email_verified") else None
