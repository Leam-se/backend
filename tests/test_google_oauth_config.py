import pytest
from fastapi import HTTPException

import lib.google_oauth as google_oauth


class FakeCollection:
    def __init__(self):
        self.rows = {}

    async def find_one(self, query, projection=None):
        return self.rows.get(query["_id"])

    async def update_one(self, query, update, upsert=False):
        key = query["_id"]
        if key not in self.rows and upsert:
            self.rows[key] = dict(update.get("$setOnInsert", {}))
        if key not in self.rows:
            return
        self.rows[key].update(update.get("$set", {}))

    async def delete_one(self, query):
        self.rows.pop(query["_id"], None)


class FakeDatabase:
    def __init__(self):
        self.google_oauth_config = FakeCollection()
        self.app_secrets = FakeCollection()


@pytest.mark.asyncio
async def test_google_client_secret_is_encrypted_and_can_be_loaded(monkeypatch):
    database = FakeDatabase()
    monkeypatch.setattr(google_oauth, "db", database)
    monkeypatch.delenv("GOOGLE_CLIENT_ID", raising=False)
    monkeypatch.delenv("GOOGLE_CLIENT_SECRET", raising=False)

    await google_oauth.save_credentials(
        "client-id.apps.googleusercontent.com", "secret-value-123"
    )

    stored = database.google_oauth_config.rows["google"]
    assert stored["client_secret"] != "secret-value-123"
    assert await google_oauth.credentials() == (
        "client-id.apps.googleusercontent.com",
        "secret-value-123",
    )
    assert await google_oauth.configured()


@pytest.mark.asyncio
async def test_google_secret_can_be_preserved_when_updating_client_id(monkeypatch):
    database = FakeDatabase()
    monkeypatch.setattr(google_oauth, "db", database)
    monkeypatch.delenv("GOOGLE_CLIENT_ID", raising=False)
    monkeypatch.delenv("GOOGLE_CLIENT_SECRET", raising=False)
    await google_oauth.save_credentials(
        "old.apps.googleusercontent.com", "secret-value-123"
    )
    previous_secret = database.google_oauth_config.rows["google"]["client_secret"]

    await google_oauth.save_credentials("new.apps.googleusercontent.com")

    assert (
        database.google_oauth_config.rows["google"]["client_secret"] == previous_secret
    )
    assert await google_oauth.credentials() == (
        "new.apps.googleusercontent.com",
        "secret-value-123",
    )


@pytest.mark.asyncio
async def test_google_secret_encryption_corruption_fails_explicitly(monkeypatch):
    database = FakeDatabase()
    monkeypatch.setattr(google_oauth, "db", database)
    database.google_oauth_config.rows["google"] = {
        "client_id": "client-id.apps.googleusercontent.com",
        "client_secret": "not-a-fernet-token",
    }

    with pytest.raises(HTTPException) as exc:
        await google_oauth.credentials()

    assert exc.value.status_code == 503
