"""Pluggable sending providers. Add a class with the same methods and register it in PROVIDERS to switch/add one."""
import os

import httpx
from fastapi import HTTPException

from lib.db import db
from lib.smtp import smtp_decrypt


class ProviderError(Exception):
    def __init__(self, status: int, message: str, *, retryable: bool | None = None, ambiguous: bool = False):
        super().__init__(message)
        self.status, self.message = status, message
        self._retryable = retryable
        self.ambiguous = ambiguous

    @property
    def retryable(self) -> bool:
        if self.ambiguous:
            return False
        if self._retryable is not None:
            return self._retryable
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


class PostalProvider:
    name = "postal"

    def __init__(self, base_url: str, api_key: str, transport: httpx.AsyncBaseTransport | None = None):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.transport = transport

    async def send(self, payload: dict, idempotency_key: str) -> str:
        body = {
            "from": payload["from"],
            "to": payload["to"],
            "subject": payload["subject"],
            "tag": idempotency_key,
            "headers": {"X-Xesma-Email-ID": idempotency_key},
        }
        for source, target in (("html", "html_body"), ("text", "plain_body"), ("reply_to", "reply_to")):
            if payload.get(source):
                body[target] = payload[source]
        try:
            async with httpx.AsyncClient(
                base_url=self.base_url,
                timeout=httpx.Timeout(20, connect=5),
                transport=self.transport,
            ) as client:
                response = await client.post(
                    "/api/v1/send/message",
                    json=body,
                    headers={"X-Server-API-Key": self.api_key},
                )
        except httpx.HTTPError as exc:
            raise ProviderError(
                0,
                f"Resultado incerto ao enviar pelo Postal ({type(exc).__name__}); aguardando confirmação do webhook para evitar duplicação",
                ambiguous=True,
            ) from exc
        if response.status_code >= 400:
            raise ProviderError(
                response.status_code,
                f"Postal retornou HTTP {response.status_code}",
                ambiguous=response.status_code >= 500,
            )
        try:
            result = response.json()
        except ValueError as exc:
            raise ProviderError(502, "Resposta inválida do Postal; aguardando confirmação do webhook", ambiguous=True) from exc
        if not isinstance(result, dict):
            raise ProviderError(502, "Postal retornou uma resposta inválida")
        if result.get("status") != "success":
            data = result.get("data") or {}
            if not isinstance(data, dict):
                data = {}
            message = data.get("message") or data.get("error") or result.get("status") or "Erro de envio Postal"
            code = data.get("code", "")
            status = 401 if code == "AccessDenied" else 422
            raise ProviderError(status, str(message)[:300])
        message_id = (result.get("data") or {}).get("message_id")
        if not isinstance(message_id, str) or not message_id:
            raise ProviderError(502, "Postal não retornou o identificador; aguardando confirmação do webhook", ambiguous=True)
        return message_id


PROVIDERS = {"resend": ResendProvider}


def get_provider():
    name = (os.environ.get("EMAIL_PROVIDER") or "resend").strip().lower()
    if name not in PROVIDERS:
        raise ProviderError(503, f"Provedor de e-mail '{name}' ainda não é suportado")
    return PROVIDERS[name]()


async def get_email_api_provider() -> PostalProvider:
    config = await db.provider_config.find_one({"_id": "postal"})
    if not config or not config.get("base_url") or not config.get("api_key"):
        raise ProviderError(503, "Postal ainda não foi configurado pelo administrador")
    try:
        api_key = smtp_decrypt(config["api_key"])
    except HTTPException as exc:
        raise ProviderError(503, "Não foi possível descriptografar a chave do Postal") from exc
    return PostalProvider(config["base_url"], api_key)


async def provider_status() -> dict:
    """Reports the owner-configured self-hosted Postal transport status."""
    config = await db.provider_config.find_one({"_id": "postal"})
    configured = bool(config and config.get("base_url") and config.get("api_key"))
    valid = bool(config and config.get("last_test_at"))
    if not configured:
        message = "O administrador ainda não configurou o servidor Postal"
    elif not valid:
        message = "Postal configurado; o administrador ainda precisa concluir um teste de envio"
    else:
        message = "Envio ativo pelo Postal da Xesma"
    return {"provider": "postal", "configured": configured, "valid": valid, "message": message}
