import pytest
from fastapi import HTTPException

from lib.smtp import require_smtp_encryption_key, smtp_decrypt, smtp_encrypt


def test_smtp_password_is_encrypted_and_round_trips(monkeypatch):
    monkeypatch.setenv("SMTP_SETTINGS_KEY", "test-smtp-encryption-key")

    encrypted = smtp_encrypt("smtp-password")

    assert encrypted != "smtp-password"
    assert smtp_decrypt(encrypted) == "smtp-password"


def test_platform_smtp_password_requires_an_encryption_key(monkeypatch):
    monkeypatch.delenv("SMTP_SETTINGS_KEY", raising=False)
    monkeypatch.delenv("JWT_SECRET", raising=False)

    with pytest.raises(HTTPException) as exc:
        require_smtp_encryption_key()

    assert exc.value.status_code == 503
