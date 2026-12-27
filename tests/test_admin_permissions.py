import pytest
from fastapi import HTTPException

import lib.authz as authz


class FakeCollection:
    def __init__(self, rows):
        self.rows = rows

    async def find_one(self, query, projection=None):
        key = query.get("id", query.get("user_id"))
        return self.rows.get(key)


class FakeDatabase:
    def __init__(self, users, admins):
        self.users = FakeCollection(users)
        self.admin_accounts = FakeCollection(admins)


@pytest.mark.asyncio
async def test_owner_has_all_admin_permissions(monkeypatch):
    monkeypatch.setenv("ADMIN_EMAILS", "owner@example.com")
    monkeypatch.setattr(
        authz,
        "db",
        FakeDatabase({"owner": {"email": "owner@example.com", "email_verified": True}}, {}),
    )

    access = await authz.admin_access("owner")

    assert access == {"role": "owner", "permissions": list(authz.ADMIN_PERMISSIONS)}


@pytest.mark.asyncio
async def test_limited_admin_is_scoped_and_revoked_or_mismatched_accounts_are_denied(monkeypatch):
    monkeypatch.setenv("ADMIN_EMAILS", "owner@example.com")
    monkeypatch.setattr(
        authz,
        "db",
        FakeDatabase(
            {
                "limited": {"email": "limited@example.com", "email_verified": True},
                "revoked": {"email": "revoked@example.com", "email_verified": True},
                "changed": {"email": "changed@example.com", "email_verified": True},
            },
            {
                "limited": {
                    "email": "limited@example.com",
                    "role": "limited",
                    "permissions": ["overview", "not-a-permission"],
                    "status": "active",
                },
                "revoked": {
                    "email": "revoked@example.com",
                    "role": "full",
                    "status": "revoked",
                },
                "changed": {
                    "email": "old@example.com",
                    "role": "full",
                    "status": "active",
                },
            },
        ),
    )

    assert await authz.admin_access("limited") == {"role": "limited", "permissions": ["overview"]}
    assert await authz.admin_access("revoked") is None
    assert await authz.admin_access("changed") is None


@pytest.mark.asyncio
async def test_limited_admin_cannot_use_unassigned_permission(monkeypatch):
    monkeypatch.setenv("ADMIN_EMAILS", "owner@example.com")
    monkeypatch.setattr(
        authz,
        "db",
        FakeDatabase(
            {"limited": {"email": "limited@example.com", "email_verified": True}},
            {
                "limited": {
                    "email": "limited@example.com",
                    "role": "limited",
                    "permissions": ["overview"],
                    "status": "active",
                }
            },
        ),
    )
    require_billing = authz.require_admin_permission("billing")
    limited_admin = await authz.require_admin({"user_id": "limited"})

    with pytest.raises(HTTPException) as exc:
        await require_billing(limited_admin)

    assert exc.value.status_code == 403


@pytest.mark.asyncio
async def test_full_admin_has_panel_permissions_but_not_owner_controls(monkeypatch):
    monkeypatch.setenv("ADMIN_EMAILS", "owner@example.com")
    monkeypatch.setattr(
        authz,
        "db",
        FakeDatabase(
            {"full": {"email": "full@example.com", "email_verified": True}},
            {
                "full": {
                    "email": "full@example.com",
                    "role": "full",
                    "status": "active",
                }
            },
        ),
    )

    assert await authz.admin_access("full") == {"role": "full", "permissions": list(authz.ADMIN_PERMISSIONS)}

    with pytest.raises(HTTPException) as exc:
        await authz.require_platform_owner({"admin_role": "full"})

    assert exc.value.status_code == 403
