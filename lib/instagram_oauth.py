"""Instagram assets through Facebook Login for Business."""

import os
from urllib.parse import urlencode

import httpx
from cryptography.fernet import Fernet, InvalidToken
from fastapi import HTTPException

from lib.db import db

GRAPH_VERSION = "v27.0"
AUTHORIZE_URL = f"https://www.facebook.com/{GRAPH_VERSION}/dialog/oauth"
GRAPH_URL = f"https://graph.facebook.com/{GRAPH_VERSION}"
CALLBACK_DEFAULT = "https://api.xesma.com/api/marketing/instagram/callback"


async def credentials() -> tuple[str, str, str]:
    settings = await db.instagram_oauth_config.find_one({"_id": "instagram"})
    if settings:
        return (
            settings["app_id"],
            await _decrypt_secret(settings["app_secret"]),
            settings["config_id"],
        )
    return (
        os.environ.get("INSTAGRAM_APP_ID", "").strip(),
        os.environ.get("INSTAGRAM_APP_SECRET", "").strip(),
        os.environ.get("INSTAGRAM_CONFIG_ID", "").strip(),
    )


async def save_credentials(
    app_id: str, config_id: str, app_secret: str | None = None
) -> None:
    current = await db.instagram_oauth_config.find_one({"_id": "instagram"})
    if app_secret:
        secret = await _encrypt_secret(app_secret)
    elif current:
        secret = current["app_secret"]
    else:
        secret = os.environ.get("INSTAGRAM_APP_SECRET", "").strip()
        if not secret:
            raise HTTPException(422, "Informe o Instagram App Secret")
        secret = await _encrypt_secret(secret)

    await db.instagram_oauth_config.update_one(
        {"_id": "instagram"},
        {
            "$set": {
                "app_id": app_id,
                "app_secret": secret,
                "config_id": config_id,
            }
        },
        upsert=True,
    )


async def _encryption_key() -> bytes:
    key_doc = await db.app_secrets.find_one(
        {"_id": "instagram_oauth_encryption"}
    )
    if key_doc:
        return key_doc["value"].encode()
    key = Fernet.generate_key().decode()
    await db.app_secrets.update_one(
        {"_id": "instagram_oauth_encryption"},
        {"$setOnInsert": {"value": key}},
        upsert=True,
    )
    key_doc = await db.app_secrets.find_one(
        {"_id": "instagram_oauth_encryption"}
    )
    return key_doc["value"].encode()


async def _encrypt_secret(value: str) -> str:
    return Fernet(await _encryption_key()).encrypt(value.encode()).decode()


async def _decrypt_secret(value: str) -> str:
    try:
        return Fernet(await _encryption_key()).decrypt(value.encode()).decode()
    except InvalidToken as exc:
        raise HTTPException(
            503, "Não foi possível descriptografar a configuração do Instagram"
        ) from exc


async def configured() -> bool:
    app_id, app_secret, config_id = await credentials()
    return bool(app_id and app_secret and config_id)


def redirect_uri() -> str:
    return (
        os.environ.get("INSTAGRAM_REDIRECT_URI") or ""
    ).strip() or CALLBACK_DEFAULT


def authorize_url(state: str, client_id: str, config_id: str) -> str:
    return (
        AUTHORIZE_URL
        + "?"
        + urlencode(
            {
                "client_id": client_id,
                "redirect_uri": redirect_uri(),
                "state": state,
                "config_id": config_id,
                "response_type": "code",
                "override_default_response_type": "true",
            }
        )
    )


async def exchange(code: str, client_id: str, client_secret: str) -> dict:
    async with httpx.AsyncClient(timeout=15) as client:
        token_response = await client.get(
            f"{GRAPH_URL}/oauth/access_token",
            params={
                "client_id": client_id,
                "client_secret": client_secret,
                "code": code,
                "redirect_uri": redirect_uri(),
            },
        )
        if token_response.status_code != 200:
            raise ValueError("Meta authorization-code exchange failed")
        token_data = token_response.json()
        access_token = token_data.get("access_token")
        if not access_token:
            raise ValueError("Meta returned no access token")

        business_response = await client.get(
            f"{GRAPH_URL}/me",
            params={
                "fields": "client_business_id",
                "access_token": access_token,
            },
        )
        if business_response.status_code != 200:
            raise ValueError("Meta business lookup failed")
        business_data = business_response.json()
        business_id = business_data.get("client_business_id")
        if not business_id:
            raise ValueError("Meta returned no client business")

        accounts_response = await client.get(
            f"{GRAPH_URL}/{business_id}/instagram_accounts",
            params={"fields": "id,username", "access_token": access_token},
        )
        if accounts_response.status_code != 200:
            raise ValueError("Meta Instagram asset lookup failed")
        accounts_data = accounts_response.json()
        accounts = accounts_data.get("data", [])
        if len(accounts) != 1:
            raise ValueError(
                "Meta must grant access to exactly one Instagram account"
            )
        profile = accounts[0]
        instagram_user_id = str(profile.get("id") or "")
        username = profile.get("username")
        if not instagram_user_id:
            raise ValueError("Meta returned no Instagram account ID")
        if not username:
            profile_response = await client.get(
                f"{GRAPH_URL}/{instagram_user_id}",
                params={"fields": "id,username", "access_token": access_token},
            )
            if profile_response.status_code != 200:
                raise ValueError("Meta Instagram profile lookup failed")
            profile = profile_response.json()
            username = profile.get("username")
        if not username:
            raise ValueError("Meta returned no Instagram account username")

    return {
        "instagram_user_id": instagram_user_id,
        "username": username,
        "access_token": access_token,
        "business_id": str(business_id),
    }


async def encrypt_token(token: str) -> str:
    return await _encrypt_secret(token)


async def decrypt_token(token: str) -> str:
    return await _decrypt_secret(token)
