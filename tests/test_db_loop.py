import asyncio

import pytest
from motor.motor_asyncio import AsyncIOMotorClient

import lib.db as db_module
import lib.files as files_module


@pytest.mark.asyncio
async def test_motor_client_binds_to_current_server_loop(monkeypatch):
    test_client = AsyncIOMotorClient("mongodb://localhost:27017")
    stale_loop = asyncio.new_event_loop()
    test_client._io_loop = stale_loop
    monkeypatch.setattr(db_module, "client", test_client)
    try:
        db_module.bind_client_to_running_loop()
        assert test_client.io_loop is asyncio.get_running_loop()
    finally:
        test_client.close()
        stale_loop.close()


@pytest.mark.asyncio
async def test_gridfs_bucket_uses_loop_bound_after_module_import(monkeypatch):
    test_client = AsyncIOMotorClient("mongodb://localhost:27017")
    stale_loop = asyncio.new_event_loop()
    test_client._io_loop = stale_loop
    test_db = test_client["test"]
    monkeypatch.setattr(db_module, "client", test_client)
    monkeypatch.setattr(db_module, "db", test_db)
    monkeypatch.setattr(files_module, "db", test_db)
    try:
        db_module.bind_client_to_running_loop()
        bucket = files_module._gridfs_bucket()
        assert bucket.io_loop is asyncio.get_running_loop()
    finally:
        test_client.close()
        stale_loop.close()
