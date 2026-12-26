import hashlib

import pytest
from fastapi import HTTPException
from starlette.requests import Request

import lib.api_key_auth as api_key_auth
from routers.xsm import check_payment_environment


class FakeCollection:
    def __init__(self, row=None):
        self.row = row
        self.updates = []

    async def find_one(self, query, projection=None):
        if self.row and query.get("hash") == self.row.get("hash"):
            return self.row
        return None

    async def update_one(self, query, update):
        self.updates.append((query, update))


class FakeDatabase:
    def __init__(self, collection, profiles):
        self.collection = collection
        self.profiles = profiles

    def __getitem__(self, name):
        return self.collection


def api_request(token: str) -> Request:
    return Request({
        "type": "http",
        "method": "GET",
        "path": "/api/xsm/payments",
        "headers": [(b"authorization", f"Bearer {token}".encode())],
        "query_string": b"",
        "server": ("testserver", 80),
        "client": ("127.0.0.1", 12345),
        "scheme": "http",
    })


@pytest.mark.asyncio
async def test_secret_key_authenticates_and_updates_last_used(monkeypatch):
    raw_key = "xsm_sec_test_token"
    keys = FakeCollection({
        "id": "key_1",
        "account": "account_1",
        "environment": "test",
        "type": "secret",
        "hash": hashlib.sha256(raw_key.encode()).hexdigest(),
        "revoked": False,
    })
    profiles = FakeCollection()
    monkeypatch.setattr(api_key_auth, "db", FakeDatabase(keys, profiles))

    user = await api_key_auth.member_or_api_key(
        api_request(raw_key), collection="xsm_keys", prefix="xsm_sec_", key_type="secret",
    )

    assert user["user_id"] == "account_1"
    assert user["api_key_environment"] == "test"
    assert keys.updates[0][0] == {"id": "key_1"}
    assert "last_used_at" in keys.updates[0][1]["$set"]


@pytest.mark.asyncio
async def test_rejects_wrong_prefix_and_revoked_keys(monkeypatch):
    collection = FakeCollection()
    monkeypatch.setattr(api_key_auth, "db", FakeDatabase(collection, FakeCollection()))

    with pytest.raises(HTTPException) as wrong_prefix:
        await api_key_auth.member_or_api_key(
            api_request("xsm_pub_test_token"), collection="xsm_keys", prefix="xsm_sec_", key_type="secret",
        )
    assert wrong_prefix.value.status_code == 401

    raw_key = "mkt_live_revoked"
    collection.row = {
        "id": "key_2",
        "account": "account_1",
        "hash": hashlib.sha256(raw_key.encode()).hexdigest(),
        "revoked": True,
    }
    with pytest.raises(HTTPException) as revoked:
        await api_key_auth.member_or_api_key(
            api_request(raw_key), collection="mkt_keys", prefix="mkt_live_",
        )
    assert revoked.value.status_code == 401


def test_payment_key_cannot_access_another_environment():
    with pytest.raises(HTTPException) as mismatch:
        check_payment_environment(
            {"api_key_environment": "test", "api_key_authenticated": True},
            "live",
        )
    assert mismatch.value.status_code == 403

