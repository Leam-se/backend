"""The app's own public origin, used in links we email (signing invites) and print (verification URL).
The browser's Origin is accepted only for this app's hosts so a caller can't plant a foreign link."""
import os
from urllib.parse import urlparse

from fastapi import Request

_PLATFORM_SUFFIXES = (".emergentagent.com", ".emergent.host", ".emergentcf.cloud")


def _configured() -> str:
    return (os.environ.get("APP_URL") or "").strip().rstrip("/")


def _allowed(origin: str) -> bool:
    u = urlparse(origin)
    if u.scheme != "https" or not u.hostname or u.path not in ("", "/") or u.username:
        return False
    conf = urlparse(_configured()).hostname
    return u.hostname == conf or u.hostname.endswith(_PLATFORM_SUFFIXES)


def app_origin(request: Request | None = None) -> str:
    if request is not None:
        origin = (request.headers.get("origin") or "").strip().rstrip("/")
        if origin and _allowed(origin):
            return origin
        host = request.headers.get("x-forwarded-host") or ""
        if host and _allowed(f"https://{host}"):
            return f"https://{host}"
    return _configured()
