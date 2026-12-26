"""National document validation per country. Returns (normalized, error_message)."""

import hashlib
import re

# country -> allowed doc types
DOC_TYPES = {
    "BR": ["CPF", "CNPJ"],
    "AO": ["BI", "NIF"],
    "PT": ["NIF", "CC"],
    "US": ["SSN", "EIN"],
    "OTHER": ["PASSPORT"],
}


def _cpf_ok(d: str) -> bool:
    if len(d) != 11 or d == d[0] * 11:
        return False
    for n in (9, 10):
        s = sum(int(d[i]) * (n + 1 - i) for i in range(n))
        if (s * 10 % 11) % 10 != int(d[n]):
            return False
    return True


def _cnpj_ok(d: str) -> bool:
    if len(d) != 14 or d == d[0] * 14:
        return False
    for n, weights in ((12, [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]), (13, [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2])):
        s = sum(int(d[i]) * weights[i] for i in range(n))
        r = s % 11
        if (0 if r < 2 else 11 - r) != int(d[n]):
            return False
    return True


def _pt_nif_ok(d: str) -> bool:
    if not re.fullmatch(r"[125689]\d{8}", d):
        return False
    s = sum(int(d[i]) * (9 - i) for i in range(8))
    c = 11 - s % 11
    return (0 if c >= 10 else c) == int(d[8])


def _ssn_ok(d: str) -> bool:
    if len(d) != 9:
        return False
    area, group, serial = d[:3], d[3:5], d[5:]
    return area not in ("000", "666") and not area.startswith("9") and group != "00" and serial != "0000"


def validate_document(country: str, doc_type: str, raw: str) -> tuple[str, str | None]:
    country = country if country in DOC_TYPES else "OTHER"
    if doc_type not in DOC_TYPES[country]:
        return "", "Tipo de documento não aceito para este país"
    up = re.sub(r"[\s.\-/]", "", raw.upper())
    digits = re.sub(r"\D", "", raw)
    if doc_type == "CPF":
        return (digits, None) if _cpf_ok(digits) else ("", "CPF inválido")
    if doc_type == "CNPJ":
        return (digits, None) if _cnpj_ok(digits) else ("", "CNPJ inválido")
    if doc_type == "BI":
        return (up, None) if re.fullmatch(r"\d{9}[A-Z]{2}\d{3}", up) else ("", "BI inválido (formato 000000000LA000)")
    if doc_type == "NIF" and country == "AO":
        ok = re.fullmatch(r"\d{10}", up) or re.fullmatch(r"\d{9}[A-Z]{2}\d{3}", up)
        return (up, None) if ok else ("", "NIF de Angola inválido")
    if doc_type == "NIF":
        return (digits, None) if _pt_nif_ok(digits) else ("", "NIF de Portugal inválido")
    if doc_type == "CC":
        return (up, None) if re.fullmatch(r"\d{9}[A-Z]{2}\d", up) else ("", "Cartão de Cidadão inválido (formato 00000000 0 ZZ0)")
    if doc_type == "SSN":
        return (digits, None) if _ssn_ok(digits) else ("", "Invalid SSN")
    if doc_type == "EIN":
        return (digits, None) if re.fullmatch(r"\d{9}", digits) and digits[:2] != "00" else ("", "Invalid EIN")
    if doc_type == "PASSPORT":
        return (up, None) if re.fullmatch(r"[A-Z0-9]{6,9}", up) else ("", "Passaporte inválido (6 a 9 letras/números)")
    return "", "Documento inválido"


def doc_hash(doc_type: str, normalized: str) -> str:
    # Same document can't be reused across accounts; stored as a hash, never in clear.
    return hashlib.sha256(f"{doc_type}:{normalized}".encode()).hexdigest()


def mask(normalized: str) -> str:
    return "•" * max(0, len(normalized) - 4) + normalized[-4:]
