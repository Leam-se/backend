"""Google sign-in with the owner's own Google Cloud OAuth client: authorization-code flow with state, nonce
and PKCE (S256); the id_token is verified server-side. Google tokens never reach the browser."""
import asyncio
import base64
import hashlib
import os
import secrets
from urllib.parse import urlencode

import httpx
from google.auth.transport import requests as google_requests
from google.oauth2 import id_token

AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"


def configured() -> bool:
    return bool(os.environ.get("GOOGLE_CLIENT_ID") and os.environ.get("GOOGLE_CLIENT_SECRET"))


def redirect_uri(origin: str) -> str:
    return (os.environ.get("GOOGLE_REDIRECT_URI") or "").strip() or f"{origin}/api/auth/google/callback"


def new_transaction() -> dict:
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return {"state": secrets.token_urlsafe(32), "nonce": secrets.token_urlsafe(32), "verifier": verifier, "challenge": challenge}


def authorize_url(tx: dict, redirect: str) -> str:
    return AUTH_URL + "?" + urlencode({
        "client_id": os.environ["GOOGLE_CLIENT_ID"], "response_type": "code", "redirect_uri": redirect,
        "scope": "openid email profile", "state": tx["state"], "nonce": tx["nonce"],
        "code_challenge": tx["challenge"], "code_challenge_method": "S256", "prompt": "select_account"})


async def exchange(code: str, verifier: str, redirect: str, nonce: str) -> dict:
    """Returns verified claims (sub, email, name, picture) or raises ValueError."""
    async with httpx.AsyncClient(timeout=10) as c:
        r = await c.post(TOKEN_URL, data={"code": code, "client_id": os.environ["GOOGLE_CLIENT_ID"],
                                          "client_secret": os.environ["GOOGLE_CLIENT_SECRET"], "redirect_uri": redirect,
                                          "grant_type": "authorization_code", "code_verifier": verifier})
    if r.status_code != 200:
        raise ValueError(f"token exchange failed ({r.status_code})")
    raw = r.json().get("id_token")
    if not raw:
        raise ValueError("no id_token")
    info = await asyncio.to_thread(id_token.verify_oauth2_token, raw, google_requests.Request(), os.environ["GOOGLE_CLIENT_ID"])
    if info.get("iss") not in ("accounts.google.com", "https://accounts.google.com"):
        raise ValueError("bad issuer")
    if info.get("nonce") != nonce or not info.get("sub"):
        raise ValueError("bad nonce")
    if info.get("email_verified") is not True:
        raise ValueError("email not verified")
    return info
