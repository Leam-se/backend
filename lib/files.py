"""Binary file storage in MongoDB GridFS (documents, signed PDFs)."""
from bson import ObjectId
from motor.motor_asyncio import AsyncIOMotorGridFSBucket

from lib.db import db


def _gridfs_bucket() -> AsyncIOMotorGridFSBucket:
    return AsyncIOMotorGridFSBucket(db, bucket_name="doc_files")


async def put_file(data: bytes, filename: str, owner: str, mime: str) -> str:
    fid = await _gridfs_bucket().upload_from_stream(filename, data, metadata={"owner": owner, "mime": mime})
    return str(fid)


async def get_file(fid: str) -> bytes:
    stream = await _gridfs_bucket().open_download_stream(ObjectId(fid))
    return await stream.read()


async def delete_file(fid: str | None) -> None:
    if not fid:
        return
    try:
        await _gridfs_bucket().delete(ObjectId(fid))
    except Exception:
        pass
