"""Binary file storage in MongoDB GridFS (documents, signed PDFs)."""
from bson import ObjectId
from motor.motor_asyncio import AsyncIOMotorGridFSBucket

from lib.db import db

_bucket = AsyncIOMotorGridFSBucket(db, bucket_name="doc_files")


async def put_file(data: bytes, filename: str, owner: str, mime: str) -> str:
    fid = await _bucket.upload_from_stream(filename, data, metadata={"owner": owner, "mime": mime})
    return str(fid)


async def get_file(fid: str) -> bytes:
    stream = await _bucket.open_download_stream(ObjectId(fid))
    return await stream.read()


async def delete_file(fid: str | None) -> None:
    if not fid:
        return
    try:
        await _bucket.delete(ObjectId(fid))
    except Exception:
        pass
