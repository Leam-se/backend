"""PDF engine (PyMuPDF): build base PDFs, stamp signatures at their exact placement, audit page, page previews."""
import base64
import hashlib
import html
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

import fitz  # PyMuPDF

MAX_FILE = 10 * 1024 * 1024
ALLOWED = {"application/pdf": "pdf", "image/png": "png", "image/jpeg": "jpeg"}


def text_to_pdf(title: str, content: str) -> bytes:
    body = "".join(f"<p>{html.escape(line) or '&nbsp;'}</p>" for line in content.splitlines())
    story = fitz.Story(html=f"<h2 style='font-family:sans-serif'>{html.escape(title)}</h2>"
                            f"<div style='font-family:serif;font-size:11pt;line-height:1.45'>{body}</div>")
    buf = fitz.open()
    out = fitz.DocumentWriter(stream := __import__("io").BytesIO())
    page_rect = fitz.paper_rect("a4")
    where = page_rect + (56, 56, -56, -64)
    more = 1
    while more:
        dev = out.begin_page(page_rect)
        more, _ = story.place(where)
        story.draw(dev)
        out.end_page()
    out.close()
    buf.close()
    return stream.getvalue()


def file_to_pdf(data: bytes, mime: str) -> bytes:
    if len(data) > MAX_FILE:
        raise ValueError("Arquivo maior que 10 MB")
    kind = ALLOWED.get(mime)
    if not kind:
        raise ValueError("Formato não suportado. Envie PDF, PNG ou JPG.")
    try:
        doc = fitz.open(stream=data, filetype=kind)
    except Exception:
        raise ValueError("Arquivo inválido ou corrompido")
    if kind == "pdf":
        if doc.needs_pass:
            raise ValueError("PDF protegido por senha não é suportado")
        return doc.tobytes(garbage=3, deflate=True)
    pdf = fitz.open("pdf", doc.convert_to_pdf())
    return pdf.tobytes(deflate=True)


def _png(data_url: str) -> bytes:
    return base64.b64decode(data_url.split(",", 1)[1] if "," in data_url else data_url)


def display_datetime(value: datetime, seconds: bool = False) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    local = value.astimezone(ZoneInfo("America/Sao_Paulo"))
    fmt = "%d/%m/%Y %H:%M:%S" if seconds else "%d/%m/%Y %H:%M"
    return local.strftime(fmt)


def stamp(base_pdf: bytes, signers: list[dict]) -> bytes:
    """Embed every signed signer's image at its placement (fractions of the page) into the PDF."""
    doc = fitz.open("pdf", base_pdf)
    for s in signers:
        pl, sig = s.get("placement"), s.get("signature_png")
        if not (pl and sig) or pl["page"] >= doc.page_count:
            continue
        page = doc[pl["page"]]
        r = page.rect
        rect = fitz.Rect(r.x0 + pl["x"] * r.width, r.y0 + pl["y"] * r.height,
                         r.x0 + (pl["x"] + pl["w"]) * r.width, r.y0 + (pl["y"] + pl["h"]) * r.height)
        target = rect * page.derotation_matrix
        page.insert_image(target, stream=_png(sig), keep_proportion=True, overlay=True)
        when = display_datetime(s["signed_at"]) if isinstance(s.get("signed_at"), datetime) else ""
        caption = fitz.Point(rect.x0, min(rect.y1 + 8, r.y1 - 2)) * page.derotation_matrix
        page.insert_text(caption, f"{s['name']} · {when}", fontsize=6.5, color=(0.25, 0.25, 0.25))
    return doc.tobytes(deflate=True)


def audit_page(pdf: bytes, meta: dict) -> bytes:
    doc = fitz.open("pdf", pdf)
    page = doc.new_page(width=595, height=842)
    lines = ["CERTIFICADO DE ASSINATURA ELETRÔNICA — xesma", "",
             f"Documento: {meta['title']}", f"Protocolo: {meta['protocol']}",
             f"SHA-256 do conteúdo original: {meta['base_hash']}",
             f"Concluído em: {display_datetime(meta['completed_at'], seconds=True)}", "", "Signatários:"]
    for s in meta["signers"]:
        lines.append(f"• {s['name']} <{s['email']}> doc {s.get('doc_masked') or '-'} — "
                     f"{display_datetime(s['signed_at'], seconds=True)} — IP {s.get('ip') or '-'}")
    lines += ["", "Assinatura eletrônica simples (Lei 14.063/2020, art. 4º, I). Para validar a integridade,",
              "compare o SHA-256 deste arquivo com o registrado na plataforma."]
    if meta.get("verify_url"):
        lines += ["", f"Verifique a autenticidade em: {meta['verify_url']}"]
    page.insert_textbox(fitz.Rect(56, 56, 539, 800), "\n".join(lines), fontsize=9.5, fontname="helv")
    return doc.tobytes(deflate=True)


def render_page(pdf: bytes, n: int, zoom: float = 1.4) -> bytes:
    doc = fitz.open("pdf", pdf)
    if not 0 <= n < doc.page_count:
        raise IndexError
    return doc[n].get_pixmap(matrix=fitz.Matrix(zoom, zoom), alpha=False).tobytes("png")


def page_count(pdf: bytes) -> int:
    return fitz.open("pdf", pdf).page_count


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
