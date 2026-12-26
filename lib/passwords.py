"""Password hashing (bcrypt, per-password salt) and the strength rule shown on the sign-up form."""
import re

import bcrypt

MIN_LEN = 8
_DUMMY = bcrypt.hashpw(b"x", bcrypt.gensalt(rounds=12))


def password_problem(pw: str) -> str | None:
    if len(pw) < MIN_LEN:
        return f"A senha precisa ter pelo menos {MIN_LEN} caracteres"
    if len(pw.encode()) > 72:
        return "A senha pode ter no máximo 72 bytes"
    if not re.search(r"[A-Za-z]", pw) or not re.search(r"\d", pw):
        return "Use letras e números na senha"
    return None


def hash_password(pw: str) -> str:
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt(rounds=12)).decode()


def check_password(pw: str, hashed: str | None) -> bool:
    if not hashed:
        # Same cost as a real check so timing doesn't reveal which e-mails exist.
        bcrypt.checkpw(b"y", _DUMMY)
        return False
    try:
        return bcrypt.checkpw(pw.encode(), hashed.encode())
    except ValueError:
        return False
