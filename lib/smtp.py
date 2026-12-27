"""SMTP helpers shared by platform mail and the account SMTP settings screen."""
import base64
import hashlib
import os
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import make_msgid

from cryptography.fernet import Fernet, InvalidToken
from fastapi import HTTPException
from pydantic import BaseModel, Field

SMTP_PLATFORM_ACCOUNT = "__xesma_platform__"


class SmtpIn(BaseModel):
    host: str = Field(min_length=3, max_length=253)
    port: int = Field(ge=1, le=65535)
    tls: bool = True
    ssl: bool = False
    username: str = Field(default="", max_length=320)
    password: str = Field(default="", max_length=512)
    sender: str = Field(min_length=3, max_length=320)
    domain: str = Field(default="", max_length=253)


def smtp_password_key() -> bytes:
    secret = os.environ.get("SMTP_SETTINGS_KEY", os.environ.get("JWT_SECRET", "xesma-local-smtp-key"))
    return hashlib.sha256(secret.encode()).digest()


def require_smtp_encryption_key() -> None:
    if not os.environ.get("SMTP_SETTINGS_KEY") and not os.environ.get("JWT_SECRET"):
        raise HTTPException(503, "Configure SMTP_SETTINGS_KEY ou JWT_SECRET antes de salvar uma senha SMTP central")


def smtp_encrypt(value: str) -> str:
    key = base64.urlsafe_b64encode(smtp_password_key())
    return Fernet(key).encrypt(value.encode()).decode()


def smtp_decrypt(value: str) -> str:
    key = base64.urlsafe_b64encode(smtp_password_key())
    try:
        return Fernet(key).decrypt(value.encode()).decode()
    except InvalidToken as exc:
        raise HTTPException(503, "A chave configurada não pode descriptografar a senha SMTP") from exc


def smtp_message(*, sender: str, to: list[str], subject: str, html: str, text: str | None = None,
                 reply_to: str | None = None) -> EmailMessage:
    message = EmailMessage()
    message["From"] = sender
    message["To"] = ", ".join(to)
    message["Subject"] = subject
    message["Message-ID"] = make_msgid(domain="xesma.com")
    if reply_to:
        message["Reply-To"] = reply_to
    message.set_content(text or "Este e-mail contém conteúdo HTML.")
    message.add_alternative(html, subtype="html")
    return message


def smtp_send(settings: dict, message: EmailMessage) -> str:
    context = ssl.create_default_context()
    if settings.get("ssl"):
        server = smtplib.SMTP_SSL(settings["host"], settings["port"], context=context, timeout=15)
    else:
        server = smtplib.SMTP(settings["host"], settings["port"], timeout=15)
    try:
        if not settings.get("ssl") and settings.get("tls"):
            server.starttls(context=context)
        if settings.get("username"):
            password = smtp_decrypt(settings["password"]) if settings.get("password") else ""
            server.login(settings["username"], password)
        refused = server.send_message(message)
        if refused and len(refused) == len(message["To"].split(",")):
            raise smtplib.SMTPRecipientsRefused(refused)
        return message["Message-ID"]
    finally:
        try:
            server.quit()
        except (smtplib.SMTPException, OSError):
            server.close()
