"""xesma's own sign-in: e-mail + password (verified by a code sent by e-mail, reset by one-time link) and
Google with the owner's OAuth client. Sessions are HttpOnly cookies (lib/sessions)."""
import hashlib
import hmac
import logging
import re
import secrets
import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field

from lib import google_oauth, sessions
from lib.app_origin import app_origin, frontend_origin
from lib.auth_mail import send_reset, send_verification
from lib.db import db
from lib.email_service import now
from lib.passwords import check_password, hash_password, password_problem
from lib.security import rate_limit
from lib.transactional_mail import queue_welcome_email
from session_auth import session_user

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/auth")
EMAIL_RX = re.compile(r"^[^@\s]+@[^@\s]+\.[a-z]{2,}$", re.I)
CODE_TTL, RESET_TTL, MAX_TRIES = timedelta(minutes=15), timedelta(minutes=30), 5


def norm(email: str) -> str:
    e = email.strip().lower()
    if not EMAIL_RX.match(e) or len(e) > 320:
        raise HTTPException(422, "E-mail inválido")
    return e


def h(v: str) -> str:
    return hashlib.sha256(v.encode()).hexdigest()


def public(u: dict) -> dict:
    return {"id": u["id"], "email": u["email"], "name": u.get("name", ""), "picture": u.get("picture", ""),
            "email_verified": bool(u.get("email_verified")), "has_password": bool(u.get("password_hash")),
            "google": bool(u.get("google_sub"))}


async def new_user(email: str, name: str, **extra) -> dict:
    u = {"id": "usr_" + uuid.uuid4().hex[:20], "email": email, "name": name.strip()[:120], "status": "active",
         "email_verified": False, "session_version": 0, "created_at": now(), **extra}
    await db.users.insert_one(u)
    return u


async def send_code(u: dict) -> None:
    code = f"{secrets.randbelow(10**6):06d}"
    await db.users.update_one({"id": u["id"]}, {"$set": {"verify": {"hash": h(code), "exp": now() + CODE_TTL, "tries": 0}}})
    await send_verification(u["email"], u.get("name") or u["email"], code)


# ---------- e-mail + password ----------

class RegisterIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    email: str = Field(max_length=320)
    password: str = Field(max_length=200)
    accept_terms: bool


@router.post("/register", dependencies=[Depends(rate_limit(5, 600))])
async def register(body: RegisterIn):
    if not body.accept_terms:
        raise HTTPException(422, "É preciso aceitar os Termos e a Política de Privacidade")
    if p := password_problem(body.password):
        raise HTTPException(422, p)
    email = norm(body.email)
    existing = await db.users.find_one({"email": email})
    if existing and existing.get("email_verified"):
        raise HTTPException(409, "Já existe uma conta com este e-mail. Entre ou redefina a senha.")
    if existing:  # unverified: whoever proves the inbox owns it; the old password is replaced
        await db.users.update_one({"id": existing["id"]}, {"$set": {"password_hash": hash_password(body.password),
                                                                    "name": body.name.strip()}})
        u = {**existing, "name": body.name.strip()}
    else:
        u = await new_user(email, body.name, password_hash=hash_password(body.password), accepted_terms_at=now())
    await send_code(u)
    return {"needs_verification": True, "email": email}


class VerifyIn(BaseModel):
    email: str = Field(max_length=320)
    code: str = Field(min_length=6, max_length=6)


@router.post("/verify-email", dependencies=[Depends(rate_limit(10, 600))])
async def verify_email(body: VerifyIn, response: Response):
    u = await db.users.find_one({"email": norm(body.email)})
    v = (u or {}).get("verify") or {}
    if not u or not v or v["exp"].replace(tzinfo=None) < now().replace(tzinfo=None) or v.get("tries", 0) >= MAX_TRIES:
        raise HTTPException(400, "Código expirado. Peça um novo código.")
    if not hmac.compare_digest(v["hash"], h(body.code.strip())):
        await db.users.update_one({"id": u["id"]}, {"$inc": {"verify.tries": 1}})
        raise HTTPException(400, "Código incorreto")
    await queue_welcome_email(u)
    await db.users.update_one({"id": u["id"]}, {"$set": {"email_verified": True, "verified_at": now()}, "$unset": {"verify": ""}})
    u["email_verified"] = True
    await sessions.issue(response, u)
    return public(u)


class EmailIn(BaseModel):
    email: str = Field(max_length=320)


@router.post("/resend-code", dependencies=[Depends(rate_limit(3, 300))])
async def resend_code(body: EmailIn):
    u = await db.users.find_one({"email": norm(body.email)})
    if u and not u.get("email_verified"):
        await send_code(u)
    return {"ok": True}  # same answer either way: no account enumeration


class LoginIn(BaseModel):
    email: str = Field(max_length=320)
    password: str = Field(max_length=200)


@router.post("/login", dependencies=[Depends(rate_limit(10, 300))])
async def login(body: LoginIn, response: Response):
    email = body.email.strip().lower()
    u = await db.users.find_one({"email": email})
    if not check_password(body.password, (u or {}).get("password_hash")):
        raise HTTPException(401, "E-mail ou senha incorretos")
    if u.get("status") == "disabled":
        raise HTTPException(403, "Conta suspensa. Fale com o suporte.")
    if not u.get("email_verified"):
        try:
            await send_code(u)
        except HTTPException:
            pass
        raise HTTPException(403, {"message": "Confirme seu e-mail: enviamos um novo código.", "needs_verification": True, "email": email})
    await db.users.update_one({"id": u["id"]}, {"$set": {"last_login_at": now()}})
    await sessions.issue(response, u)
    return public(u)


@router.post("/forgot", dependencies=[Depends(rate_limit(3, 600))])
async def forgot(body: EmailIn, request: Request):
    u = await db.users.find_one({"email": norm(body.email)})
    if u and u.get("status") != "disabled":
        raw = secrets.token_urlsafe(32)
        await db.users.update_one({"id": u["id"]}, {"$set": {"reset": {"hash": h(raw), "exp": now() + RESET_TTL}}})
        try:
            await send_reset(u["email"], u.get("name") or u["email"], f"{app_origin(request)}/redefinir-senha?token={raw}")
        except HTTPException as e:
            logger.warning("reset email failed: %s", e.detail)
    return {"ok": True}


class ResetIn(BaseModel):
    token: str = Field(min_length=20, max_length=100)
    password: str = Field(max_length=200)


@router.post("/reset", dependencies=[Depends(rate_limit(10, 600))])
async def reset(body: ResetIn):
    if p := password_problem(body.password):
        raise HTTPException(422, p)
    u = await db.users.find_one({"reset.hash": h(body.token)})
    if not u or u["reset"]["exp"].replace(tzinfo=None) < now().replace(tzinfo=None):
        raise HTTPException(400, "Link expirado ou já usado. Peça um novo.")
    # The reset proves inbox ownership, so it also verifies the e-mail; every old session ends.
    await db.users.update_one({"id": u["id"]}, {"$set": {"password_hash": hash_password(body.password), "email_verified": True},
                                                "$unset": {"reset": ""}, "$inc": {"session_version": 1}})
    return {"ok": True}


@router.get("/me")
async def me(request: Request):
    """The signed-in account, or null for visitors (200 either way: no console noise on public pages)."""
    u = await session_user(request)
    return public(u) if u else None


@router.post("/logout")
async def logout(response: Response):
    sessions.clear(response)
    return {"ok": True}


@router.get("/config")
async def config():
    return {"google": await google_oauth.configured()}


# ---------- Google ----------

@router.get("/google/start", dependencies=[Depends(rate_limit(20, 300))])
async def google_start(request: Request):
    client_id, client_secret = await google_oauth.credentials()
    if not client_id or not client_secret:
        return RedirectResponse(f"{frontend_origin()}/login?erro=google-indisponivel", status_code=302)
    tx = google_oauth.new_transaction()
    forwarded_host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or "").split(",")[0].strip()
    origin = f"https://{forwarded_host}" if forwarded_host else app_origin(request)
    redirect = google_oauth.redirect_uri(origin)
    await db.oauth_tx.insert_one({"_id": h(tx["state"]), "nonce": tx["nonce"], "verifier": tx["verifier"],
                                  "redirect": redirect, "exp": now() + timedelta(minutes=10)})
    resp = RedirectResponse(google_oauth.authorize_url(tx, redirect, client_id), status_code=302)
    resp.set_cookie("xs_oauth", tx["state"], max_age=600, path="/api/auth/google", httponly=True, secure=True, samesite="lax")
    return resp


@router.get("/google/callback")
async def google_callback(request: Request, code: str = "", state: str = "", error: str = ""):
    web_origin = frontend_origin()
    fail = RedirectResponse(f"{web_origin}/login?erro=google", status_code=303)
    fail.delete_cookie("xs_oauth", path="/api/auth/google")
    cookie_state = request.cookies.get("xs_oauth", "")
    if error or not code or not state or not hmac.compare_digest(state, cookie_state):
        return fail
    tx = await db.oauth_tx.find_one_and_delete({"_id": h(state)})  # one-time use
    if not tx or tx["exp"].replace(tzinfo=None) < now().replace(tzinfo=None):
        return fail
    try:
        client_id, client_secret = await google_oauth.credentials()
        if not client_id or not client_secret:
            return fail
        info = await google_oauth.exchange(
            code, tx["verifier"], tx["redirect"], tx["nonce"], client_id, client_secret
        )
    except Exception as e:
        logger.warning("google sign-in failed: %s", type(e).__name__ + ": " + str(e)[:120])
        return fail
    email = info.get("email", "").lower()
    u = await db.users.find_one({"google_sub": info["sub"]}) or await db.users.find_one({"email": email})
    send_welcome = not u or not u.get("email_verified")
    if u:
        upd: dict = {"google_sub": info["sub"], "email_verified": True, "picture": info.get("picture", ""), "last_login_at": now()}
        if not u.get("email_verified"):  # an unverified password set by someone else must not survive
            upd["password_hash"] = None
        await db.users.update_one({"id": u["id"]}, {"$set": upd})
        u.update(upd)
    else:
        u = await new_user(email, info.get("name") or email.split("@")[0], google_sub=info["sub"], email_verified=True,
                           picture=info.get("picture", ""), accepted_terms_at=now())
    if send_welcome:
        await queue_welcome_email(u)
    if u.get("status") == "disabled":
        return RedirectResponse(f"{web_origin}/login?erro=suspensa", status_code=303)
    resp = RedirectResponse(f"{web_origin}/app", status_code=303)
    resp.delete_cookie("xs_oauth", path="/api/auth/google")
    await sessions.issue(resp, u)
    return resp
