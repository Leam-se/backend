"""xesma's own sessions: HS256 JWT in an HttpOnly cookie. The signing secret is generated once and kept
in the database (shared by every backend instance); `sv` (session version) lets a password reset or a
suspension end every open session."""
import os
import secrets
import time

import jwt
from fastapi import Response

from lib.db import db

COOKIE = "xs_session"
ISSUER = "xesma"
TTL = 60 * 60 * 24 * 7
_secret: str | None = None


async def _signing_secret() -> str:
    global _secret
    if _secret:
        return _secret
    env = (os.environ.get("SESSION_SECRET") or "").strip()
    if env:
        _secret = env
        return _secret
    await db.app_secrets.update_one({"_id": "session"}, {"$setOnInsert": {"value": secrets.token_hex(64)}}, upsert=True)
    _secret = (await db.app_secrets.find_one({"_id": "session"}))["value"]
    return _secret


async def issue(response: Response, user: dict) -> None:
    now = int(time.time())
    token = jwt.encode({"sub": user["id"], "sv": user.get("session_version", 0), "iat": now, "exp": now + TTL,
                        "iss": ISSUER, "aud": ISSUER}, await _signing_secret(), algorithm="HS256")
    response.set_cookie(COOKIE, token, max_age=TTL, path="/", httponly=True, secure=True, samesite="lax")


def clear(response: Response) -> None:
    response.delete_cookie(COOKIE, path="/", httponly=True, secure=True, samesite="lax")


async def decode(token: str) -> dict | None:
    try:
        return jwt.decode(token, await _signing_secret(), algorithms=["HS256"], issuer=ISSUER, audience=ISSUER,
                          options={"require": ["sub", "iat", "exp", "iss", "aud"]})
    except jwt.InvalidTokenError:
        return None
