import hashlib
import time
from collections import defaultdict, deque
from datetime import datetime, timezone

from fastapi import HTTPException, Request

from lib.authz import require_member
from lib.db import db
from session_auth import require_user

_key_hits: dict[str, deque[float]] = defaultdict(deque)


async def member_or_api_key(
    request: Request,
    *,
    collection: str,
    prefix: str,
    key_type: str | None = None,
) -> dict:
    authorization = request.headers.get("authorization", "")
    if not authorization:
        return await require_member(await require_user(request))

    scheme, _, raw = authorization.partition(" ")
    if scheme.lower() != "bearer" or not raw.strip().startswith(prefix):
        raise HTTPException(401, "API key ausente ou inválida")

    raw = raw.strip()
    key = await db[collection].find_one({"hash": hashlib.sha256(raw.encode()).hexdigest()})
    if not key or key.get("revoked"):
        raise HTTPException(401, "API key inválida ou revogada")
    if key_type and key.get("type") != key_type:
        raise HTTPException(403, "Esta operação exige uma chave secreta")

    profile = await db.profiles.find_one({"user_id": key["account"]}, {"blocked": 1})
    if profile and profile.get("blocked"):
        raise HTTPException(403, "Conta suspensa. Fale com o suporte.")

    hits = _key_hits[key["id"]]
    current_time = time.monotonic()
    while hits and current_time - hits[0] > 60:
        hits.popleft()
    if len(hits) >= 120:
        raise HTTPException(429, "Limite de 120 requisições por minuto por API key")
    hits.append(current_time)

    await db[collection].update_one(
        {"id": key["id"]},
        {"$set": {"last_used_at": datetime.now(timezone.utc)}},
    )
    return {
        "user_id": key["account"],
        "api_key_environment": key.get("environment"),
        "api_key_type": key.get("type"),
        "api_key_authenticated": True,
    }
