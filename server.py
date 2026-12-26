import asyncio
from contextlib import asynccontextmanager, suppress
from fastapi import FastAPI, APIRouter
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
import os
import logging
from pathlib import Path


ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

from lib.db import archive_legacy_accounts, client, ensure_indexes  # noqa: E402
import payments  # noqa: E402
from routers import account, admin, auth, bio, crm, docs, email_api, email_public, sign_public, hr, xsm, marketplace  # noqa: E402
from lib.email_service import worker_loop  # noqa: E402
from lib.security import SecurityHeadersMiddleware  # noqa: E402


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.index_task = asyncio.create_task(ensure_indexes())
    app.state.legacy_task = asyncio.create_task(archive_legacy_accounts())
    app.state.stripe_task = asyncio.create_task(payments.sync_catalog_on_startup())
    app.state.email_worker = asyncio.create_task(worker_loop())
    yield
    for t in (app.state.index_task, app.state.stripe_task):
        t.cancel()
        with suppress(asyncio.CancelledError, Exception):
            await t
    client.close()


app = FastAPI(lifespan=lifespan, title="xesma API (api.xesma.com)")
api_router = APIRouter(prefix="/api")


@api_router.get("/")
async def root():
    return {"message": "xesma API", "host": "api.xesma.com"}


api_router.include_router(account.router)
api_router.include_router(payments.router)
for r in (auth, admin, bio, crm, docs, email_api, email_api.smtp_router, email_public, sign_public, hr, hr.public_router, xsm, marketplace):
    api_router.include_router(r if hasattr(r, "routes") else r.router)

app.include_router(api_router)

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)
