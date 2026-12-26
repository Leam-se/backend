"""Account e-mails (verification code, password reset): server-side templates, escaped values (G4)."""
from html import escape

from emailer import EMAIL_FROM_NAME, send_email


def _shell(title: str, body: str) -> str:
    return (
        '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#0b0f14;padding:24px 0">'
        '<tr><td align="center"><table role="presentation" width="520" cellpadding="0" cellspacing="0" '
        'style="background:#11161d;border:1px solid #1f2a36;border-radius:12px;font-family:Arial,sans-serif;color:#e6edf3">'
        '<tr><td style="padding:28px 32px">'
        f'<p style="margin:0 0 6px;font-size:13px;letter-spacing:2px;color:#22d3ee">{escape(EMAIL_FROM_NAME.upper())}</p>'
        f'<h1 style="margin:0 0 16px;font-size:20px;color:#ffffff">{escape(title)}</h1>{body}'
        f'<p style="margin:20px 0 0;font-size:12px;line-height:18px;color:#6b7785">Enviado por {escape(EMAIL_FROM_NAME)}. '
        'Nunca pedimos sua senha por e-mail. Se não foi você, ignore esta mensagem.</p>'
        '</td></tr></table></td></tr></table>')


async def send_verification(to: str, name: str, code: str) -> None:
    body = (f'<p style="margin:0 0 12px;font-size:15px;line-height:22px">Olá, {escape(name)}. Use o código abaixo para confirmar seu e-mail:</p>'
            f'<p style="margin:16px 0;font-size:32px;letter-spacing:8px;font-weight:bold;color:#22d3ee">{escape(code)}</p>'
            '<p style="margin:0;font-size:13px;color:#9aa7b4">O código vale por 15 minutos.</p>')
    await send_email(to=[to], subject=f"Seu código de confirmação: {code}", html=_shell("Confirme seu e-mail", body))


async def send_reset(to: str, name: str, link: str) -> None:
    body = (f'<p style="margin:0 0 12px;font-size:15px;line-height:22px">Olá, {escape(name)}. Recebemos um pedido para redefinir sua senha.</p>'
            f'<p style="margin:24px 0"><a href="{escape(link, quote=True)}" style="background:#22d3ee;color:#000000;text-decoration:none;'
            'padding:12px 22px;border-radius:8px;font-weight:bold;font-size:15px">Criar nova senha</a></p>'
            '<p style="margin:0;font-size:13px;color:#9aa7b4">O link vale por 30 minutos e só pode ser usado uma vez.</p>')
    await send_email(to=[to], subject="Redefinição de senha", html=_shell("Redefinir senha", body))
