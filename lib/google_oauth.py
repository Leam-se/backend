"""Google sign-in with the owner's own Google Cloud OAuth client: authorization-code flow with state, nonce
and PKCE (S256); the id_token is verified server-side. Google tokens never reach the browser."""
import asyncio
import base64
import hashlib
import os
import secrets
from urllib.parse import urlencode

import httpx
from cryptography.fernet import Fernet, InvalidToken
from google.auth.transport import requests as google_requests
from google.oauth2 import id_token
from fastapi import HTTPException

from lib.db import db

AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"


async def credentials() -> tuple[str, str]:
    settings = await db.google_oauth_config.find_one({"_id": "google"})
    if settings:
        return settings["client_id"], await _decrypt_secret(settings["client_secret"])
    return (
        os.environ.get("GOOGLE_CLIENT_ID", "").strip(),
        os.environ.get("GOOGLE_CLIENT_SECRET", "").strip(),
    )


async def save_credentials(client_id: str, client_secret: str | None = None) -> None:
    current = await db.google_oauth_config.find_one({"_id": "google"})
    if client_secret:
        secret = await _encrypt_secret(client_secret)
    elif current:
        secret = current["client_secret"]
    else:
        secret = os.environ.get("GOOGLE_CLIENT_SECRET", "").strip()
        if not secret:
            raise HTTPException(422, "Informe o Client Secret do Google")
        secret = await _encrypt_secret(secret)

    await db.google_oauth_config.update_one(
        {"_id": "google"},
        {"$set": {"client_id": client_id, "client_secret": secret}},
        upsert=True,
    )


async def clear_credentials() -> None:
    await db.google_oauth_config.delete_one({"_id": "google"})


async def _encryption_key() -> bytes:
    key_doc = await db.app_secrets.find_one({"_id": "google_oauth_encryption"})
    if key_doc:
        return key_doc["value"].encode()
    key = Fernet.generate_key().decode()
    await db.app_secrets.update_one(
        {"_id": "google_oauth_encryption"},
        {"$setOnInsert": {"value": key}},
        upsert=True,
    )
    key_doc = await db.app_secrets.find_one({"_id": "google_oauth_encryption"})
    return key_doc["value"].encode()


async def _encrypt_secret(value: str) -> str:
    return Fernet(await _encryption_key()).encrypt(value.encode()).decode()


async def _decrypt_secret(value: str) -> str:
    try:
        return Fernet(await _encryption_key()).decrypt(value.encode()).decode()
    except InvalidToken as exc:
        raise HTTPException(503, "Não foi possível descriptografar a configuração do Google") from exc


async def configured() -> bool:
    client_id, client_secret = await credentials()
    return bool(client_id and client_secret)


def redirect_uri(origin: str) -> str:
    return (os.environ.get("GOOGLE_REDIRECT_URI") or "").strip() or f"{origin}/api/auth/google/callback"


def new_transaction() -> dict:
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return {"state": secrets.token_urlsafe(32), "nonce": secrets.token_urlsafe(32), "verifier": verifier, "challenge": challenge}


def authorize_url(tx: dict, redirect: str, client_id: str) -> str:
    return AUTH_URL + "?" + urlencode({
        "client_id": client_id, "response_type": "code", "redirect_uri": redirect,
        "scope": "openid email profile", "state": tx["state"], "nonce": tx["nonce"],
        "code_challenge": tx["challenge"], "code_challenge_method": "S256", "prompt": "select_account"})


async def exchange(code: str, verifier: str, redirect: str, nonce: str,
                   client_id: str, client_secret: str) -> dict:
    """Returns verified claims (sub, email, name, picture) or raises ValueError."""
    async with httpx.AsyncClient(timeout=10) as c:
        r = await c.post(TOKEN_URL, data={"code": code, "client_id": client_id,
                                          "client_secret": client_secret, "redirect_uri": redirect,
                                          "grant_type": "authorization_code", "code_verifier": verifier})
    if r.status_code != 200:
        raise ValueError(f"token exchange failed ({r.status_code})")
    raw = r.json().get("id_token")
    if not raw:
        raise ValueError("no id_token")
    info = await asyncio.to_thread(id_token.verify_oauth2_token, raw, google_requests.Request(), client_id)
    if info.get("iss") not in ("accounts.google.com", "https://accounts.google.com"):
        raise ValueError("bad issuer")
    if info.get("nonce") != nonce or not info.get("sub"):
        raise ValueError("bad nonce")
    if info.get("email_verified") is not True:
        raise ValueError("email not verified")
    return info
