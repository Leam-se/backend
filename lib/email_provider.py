"""Pluggable sending providers. Add a class with the same methods and register it in PROVIDERS to switch/add one."""
import os

import httpx


class ProviderError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message

    @property
    def retryable(self) -> bool:
        return self.status in (0, 408, 429) or self.status >= 500


class ResendProvider:
    name = "resend"
    base = "https://api.resend.com"

    async def _call(self, method: str, path: str, json: dict | None = None, headers: dict | None = None) -> dict:
        key = os.environ.get("RESEND_API_KEY", "")
        if not key:
            raise ProviderError(503, "Provedor de envio não configurado")
        try:
            async with httpx.AsyncClient(base_url=self.base, timeout=httpx.Timeout(15, connect=5)) as c:
                r = await c.request(method, path, json=json,
                                    headers={"Authorization": f"Bearer {key}", **(headers or {})})
        except httpx.HTTPError as e:
            raise ProviderError(0, f"Falha de rede com o provedor: {type(e).__name__}")
        if r.status_code >= 400:
            try:
                msg = r.json().get("message") or r.text
            except ValueError:
                msg = r.text
            raise ProviderError(r.status_code, str(msg)[:300])
        return r.json() if r.content else {}

    async def create_domain(self, name: str) -> dict:
        return await self._call("POST", "/domains", {"name": name})

    async def get_domain(self, pid: str) -> dict:
        return await self._call("GET", f"/domains/{pid}")

    async def verify_domain(self, pid: str) -> None:
        await self._call("POST", f"/domains/{pid}/verify", {})

    async def delete_domain(self, pid: str) -> None:
        await self._call("DELETE", f"/domains/{pid}")

    async def set_tracking(self, pid: str, opens: bool, clicks: bool) -> None:
        await self._call("PATCH", f"/domains/{pid}", {"open_tracking": opens, "click_tracking": clicks})

    async def send(self, payload: dict, idempotency_key: str) -> str:
        res = await self._call("POST", "/emails", payload, {"Idempotency-Key": idempotency_key[:256]})
        return res.get("id", "")

    async def create_webhook(self, url: str, events: list[str]) -> tuple[str, str]:
        res = await self._call("POST", "/webhooks", {"endpoint": url, "events": events})
        return res.get("id", ""), res.get("signing_secret", "")


PROVIDERS = {"resend": ResendProvider}


def get_provider():
    name = (os.environ.get("EMAIL_PROVIDER") or "resend").strip().lower()
    if name not in PROVIDERS:
        raise ProviderError(503, f"Provedor de e-mail '{name}' ainda não é suportado")
    return PROVIDERS[name]()


_status_cache: dict = {}


async def provider_status() -> dict:
    """Whether the sending provider is configured and its key is accepted (cached 60 s)."""
    import time
    hit = _status_cache.get("s")
    if hit and time.monotonic() - hit[1] < 60:
        return hit[0]
    try:
        p = get_provider()
        if not os.environ.get("RESEND_API_KEY"):
            out = {"provider": p.name, "configured": False, "valid": False, "message": "Chave do provedor ainda não adicionada"}
        else:
            await p._call("GET", "/domains")
            out = {"provider": p.name, "configured": True, "valid": True, "message": "Provedor conectado"}
    except ProviderError as e:
        bad_key = e.status in (401, 403) or "api key" in e.message.lower()
        out = {"provider": (os.environ.get("EMAIL_PROVIDER") or "resend"), "configured": True, "valid": False,
               "message": "A chave salva foi recusada pelo provedor" if bad_key else e.message}
    _status_cache["s"] = (out, time.monotonic())
    return out
