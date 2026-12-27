from urllib.parse import parse_qs, urlparse

import pytest
from fastapi import HTTPException

import lib.instagram_oauth as instagram_oauth


class FakeCollection:
    def __init__(self):
        self.rows = {}

    async def find_one(self, query, projection=None):
        return self.rows.get(query["_id"])

    async def update_one(self, query, update, upsert=False):
        key = query["_id"]
        if key not in self.rows and upsert:
            self.rows[key] = dict(update.get("$setOnInsert", {}))
        if key in self.rows:
            self.rows[key].update(update.get("$set", {}))


class FakeDatabase:
    def __init__(self):
        self.instagram_oauth_config = FakeCollection()
        self.app_secrets = FakeCollection()


@pytest.mark.asyncio
async def test_meta_app_secret_is_encrypted_and_configuration_can_be_loaded(
    monkeypatch,
):
    database = FakeDatabase()
    monkeypatch.setattr(instagram_oauth, "db", database)
    monkeypatch.delenv("INSTAGRAM_APP_ID", raising=False)
    monkeypatch.delenv("INSTAGRAM_APP_SECRET", raising=False)
    monkeypatch.delenv("INSTAGRAM_CONFIG_ID", raising=False)

    await instagram_oauth.save_credentials(
        "123456789", "987654321", "meta-secret-123"
    )

    stored = database.instagram_oauth_config.rows["instagram"]
    assert stored["app_secret"] != "meta-secret-123"
    assert await instagram_oauth.credentials() == (
        "123456789",
        "meta-secret-123",
        "987654321",
    )
    assert await instagram_oauth.configured()


@pytest.mark.asyncio
async def test_meta_secret_is_preserved_when_app_and_configuration_ids_change(
    monkeypatch,
):
    database = FakeDatabase()
    monkeypatch.setattr(instagram_oauth, "db", database)
    monkeypatch.delenv("INSTAGRAM_APP_SECRET", raising=False)
    await instagram_oauth.save_credentials(
        "123456789", "987654321", "meta-secret-123"
    )
    previous_secret = database.instagram_oauth_config.rows["instagram"][
        "app_secret"
    ]

    await instagram_oauth.save_credentials("987654321", "123456789")

    assert (
        database.instagram_oauth_config.rows["instagram"]["app_secret"]
        == previous_secret
    )
    assert await instagram_oauth.credentials() == (
        "987654321",
        "meta-secret-123",
        "123456789",
    )


def test_business_login_url_uses_configuration_id_and_server_callback(
    monkeypatch,
):
    monkeypatch.setenv(
        "INSTAGRAM_REDIRECT_URI",
        "https://api.xesma.com/api/marketing/instagram/callback",
    )

    url = instagram_oauth.authorize_url("csrf-state", "123456789", "987654321")
    query = parse_qs(urlparse(url).query)

    assert url.startswith("https://www.facebook.com/v27.0/dialog/oauth?")
    assert query["client_id"] == ["123456789"]
    assert query["config_id"] == ["987654321"]
    assert query["redirect_uri"] == [
        "https://api.xesma.com/api/marketing/instagram/callback"
    ]
    assert query["state"] == ["csrf-state"]
    assert query["response_type"] == ["code"]
    assert query["override_default_response_type"] == ["true"]
    assert "scope" not in query


@pytest.mark.asyncio
async def test_corrupted_meta_secret_fails_explicitly(monkeypatch):
    database = FakeDatabase()
    database.instagram_oauth_config.rows["instagram"] = {
        "app_id": "123456789",
        "config_id": "987654321",
        "app_secret": "not-encrypted",
    }
    monkeypatch.setattr(instagram_oauth, "db", database)

    with pytest.raises(HTTPException) as exc:
        await instagram_oauth.credentials()

    assert exc.value.status_code == 503


@pytest.mark.asyncio
async def test_exchange_returns_the_instagram_asset_granted_by_business_login(
    monkeypatch,
):
    class Response:
        status_code = 200

        def __init__(self, payload):
            self.payload = payload

        def json(self):
            return self.payload

    class Client:
        def __init__(self, timeout):
            self.responses = [
                Response({"access_token": "business-token"}),
                Response({"client_business_id": "business-1"}),
                Response(
                    {"data": [{"id": "instagram-1", "username": "xesma"}]}
                ),
            ]
            self.calls = []

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return None

        async def get(self, url, params):
            self.calls.append((url, params))
            return self.responses.pop(0)

    fake_client = Client(timeout=15)
    monkeypatch.setattr(
        instagram_oauth.httpx,
        "AsyncClient",
        lambda timeout: fake_client,
    )

    result = await instagram_oauth.exchange(
        "auth-code", "app-id", "app-secret"
    )

    assert result == {
        "instagram_user_id": "instagram-1",
        "username": "xesma",
        "access_token": "business-token",
        "business_id": "business-1",
    }
    assert fake_client.calls[0][1] == {
        "client_id": "app-id",
        "client_secret": "app-secret",
        "code": "auth-code",
        "redirect_uri": instagram_oauth.redirect_uri(),
    }
    assert fake_client.calls[1][1]["fields"] == "client_business_id"
    assert fake_client.calls[2][1]["fields"] == "id,username"
