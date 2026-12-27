from lib.db import db


async def test_mode_enabled() -> bool:
    settings = await db.platform_settings.find_one({"_id": "global"}, {"test_mode_enabled": 1})
    return settings.get("test_mode_enabled", True) if settings else True
