"""OAuth connection and account status for Instagram Business Login."""

import hashlib
import hmac
import logging
import secrets
from datetime import timedelta

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse

from lib import instagram_oauth
from lib.app_origin import frontend_origin
from lib.authz import require_member
from lib.db import db
from lib.email_service import now
from lib.security import rate_limit

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/marketing")
STATE_COOKIE = "xs_ig_oauth"
STATE_TTL = 600


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _result_url(result: str) -> str:
    return f"{frontend_origin()}/app/marketing/redes?instagram={result}"


def _callback_response(result: str) -> RedirectResponse:
    response = RedirectResponse(_result_url(result), status_code=303)
    response.delete_cookie(STATE_COOKIE, path="/api/marketing/instagram")
    return response


@router.get("/accounts/instagram")
async def instagram_account(user=Depends(require_member)):
    account = await db.instagram_accounts.find_one(
        {"user_id": user["user_id"]},
        {"_id": 0, "username": 1, "expires_at": 1},
    )
    if not account:
        return {"connected": False, "handle": "", "expires_at": None}
    return {
        "connected": True,
        "handle": account["username"],
        "expires_at": account.get("expires_at"),
    }


@router.delete("/accounts/instagram")
async def disconnect_instagram(user=Depends(require_member)):
    await db.instagram_accounts.delete_one({"user_id": user["user_id"]})
    return {"ok": True}


@router.get("/instagram/start", dependencies=[Depends(rate_limit(10, 600))])
async def instagram_start(user=Depends(require_member)):
    if not await instagram_oauth.configured():
        return RedirectResponse(_result_url("not-configured"), status_code=303)
    state = secrets.token_urlsafe(32)
    await db.oauth_tx.insert_one(
        {
            "_id": _hash(state),
            "provider": "instagram",
            "user_id": user["user_id"],
            "exp": now() + timedelta(seconds=STATE_TTL),
        }
    )
    app_id, _, config_id = await instagram_oauth.credentials()
    response = RedirectResponse(
        instagram_oauth.authorize_url(state, app_id, config_id),
        status_code=302,
    )
    response.set_cookie(
        STATE_COOKIE,
        state,
        max_age=STATE_TTL,
        path="/api/marketing/instagram",
        httponly=True,
        secure=True,
        samesite="lax",
    )
    return response


@router.get("/instagram/callback")
async def instagram_callback(
    request: Request,
    code: str = "",
    state: str = "",
    error: str = "",
    error_reason: str = "",
):
    if error or error_reason or not code or not state:
        return _callback_response("error")
    cookie_state = request.cookies.get(STATE_COOKIE, "")
    if not cookie_state or not hmac.compare_digest(state, cookie_state):
        return _callback_response("error")

    transaction = await db.oauth_tx.find_one_and_delete(
        {
            "_id": _hash(state),
            "provider": "instagram",
        }
    )
    if not transaction or (
        transaction["exp"].replace(tzinfo=None) < now().replace(tzinfo=None)
    ):
        return _callback_response("error")

    try:
        client_id, client_secret, _ = await instagram_oauth.credentials()
        account = await instagram_oauth.exchange(
            code, client_id, client_secret
        )
    except (HTTPException, httpx.HTTPError, ValueError) as exc:
        logger.warning(
            "Instagram account connection failed: %s", type(exc).__name__
        )
        return _callback_response("error")
    await db.instagram_accounts.update_one(
        {"user_id": transaction["user_id"]},
        {
            "$set": {
                "user_id": transaction["user_id"],
                "instagram_user_id": account["instagram_user_id"],
                "business_id": account["business_id"],
                "username": account["username"],
                "access_token": await instagram_oauth.encrypt_token(
                    account["access_token"]
                ),
                "expires_at": None,
                "connected_at": now(),
            }
        },
        upsert=True,
    )
    return _callback_response("connected")
