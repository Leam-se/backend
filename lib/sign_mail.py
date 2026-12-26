"""Signing invitation email: server-side template, values escaped, link only to this app (G3/G4)."""
from datetime import datetime
from html import escape

from emailer import EMAIL_FROM_NAME, send_email


def invite_html(signer_name: str, owner_name: str, title: str, link: str, expires: datetime) -> str:
    return (
        '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#0b0f14;padding:24px 0">'
        '<tr><td align="center"><table role="presentation" width="560" cellpadding="0" cellspacing="0" '
        'style="background:#11161d;border:1px solid #1f2a36;border-radius:12px;font-family:Arial,sans-serif;color:#e6edf3">'
        '<tr><td style="padding:28px 32px">'
        f'<p style="margin:0 0 6px;font-size:13px;letter-spacing:2px;color:#22d3ee">{escape(EMAIL_FROM_NAME.upper())}</p>'
        f'<h1 style="margin:0 0 16px;font-size:20px;color:#ffffff">Documento aguardando sua assinatura</h1>'
        f'<p style="margin:0 0 12px;font-size:15px;line-height:22px">Olá, {escape(signer_name)}.</p>'
        f'<p style="margin:0 0 12px;font-size:15px;line-height:22px">{escape(owner_name)} enviou o documento '
        f'<strong>{escape(title)}</strong> para você assinar eletronicamente.</p>'
        f'<p style="margin:24px 0"><a href="{escape(link, quote=True)}" style="background:#22d3ee;color:#000000;'
        'text-decoration:none;padding:12px 22px;border-radius:8px;font-weight:bold;font-size:15px">Revisar e assinar</a></p>'
        f'<p style="margin:0 0 12px;font-size:13px;line-height:20px;color:#9aa7b4">O link é pessoal e vale até '
        f'{expires.strftime("%d/%m/%Y")}. Você assina apenas a sua parte; não é preciso criar conta.</p>'
        f'<p style="margin:20px 0 0;font-size:12px;line-height:18px;color:#6b7785">Enviado por {escape(EMAIL_FROM_NAME)}. '
        'Nunca pedimos sua senha ou dados de cartão por e-mail. Se você não esperava este documento, ignore esta mensagem.</p>'
        '</td></tr></table></td></tr></table>'
    )


async def send_invite(*, to: str, signer_name: str, owner_name: str, title: str, link: str,
                      expires: datetime, idem: str) -> str:
    return await send_email(to=[to], subject=f"Assine: {title[:80]}",
                            html=invite_html(signer_name, owner_name, title, link, expires), idempotency_key=idem)
