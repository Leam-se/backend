import pytest
from fastapi import HTTPException

import lib.platform_settings as platform_settings
import routers.account as account
from models.account import ActivateIn


class SettingsCollection:
    def __init__(self, settings=None):
        self.settings = settings

    async def find_one(self, query, projection=None):
        assert query == {"_id": "global"}
        return self.settings


class FakeDatabase:
    def __init__(self, settings=None):
        self.platform_settings = SettingsCollection(settings)


@pytest.mark.asyncio
async def test_test_mode_defaults_to_enabled_for_existing_installations(monkeypatch):
    monkeypatch.setattr(platform_settings, "db", FakeDatabase())

    assert await platform_settings.test_mode_enabled() is True


@pytest.mark.asyncio
@pytest.mark.parametrize("enabled", [True, False])
async def test_test_mode_reads_admin_setting(monkeypatch, enabled):
    monkeypatch.setattr(platform_settings, "db", FakeDatabase({"test_mode_enabled": enabled}))

    assert await platform_settings.test_mode_enabled() is enabled


@pytest.mark.asyncio
async def test_plan_activation_is_rejected_when_test_mode_is_disabled(monkeypatch):
    async def disabled():
        return False

    monkeypatch.setattr(account, "test_mode_enabled", disabled)

    with pytest.raises(HTTPException) as error:
        await account.activate_test(
            ActivateIn(product="marketing", plan_id="pro", interval="month"),
            {"user_id": "customer"},
        )

    assert error.value.status_code == 403
