import asyncio
from contextlib import asynccontextmanager
from fastapi import FastAPI, APIRouter
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
import os
import logging
from pathlib import Path


ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

from lib.db import archive_legacy_accounts, bind_client_to_running_loop, client, ensure_indexes  # noqa: E402
import payments  # noqa: E402
from routers import account, admin, auth, bio, crm, docs, email_api, email_public, sign_public, hr, xsm, marketplace, marketing_social  # noqa: E402
from lib.email_service import worker_loop  # noqa: E402
from lib.transactional_mail import transactional_email_worker  # noqa: E402
from lib.security import SecurityHeadersMiddleware  # noqa: E402


@asynccontextmanager
async def lifespan(app: FastAPI):
    bind_client_to_running_loop()
    background_tasks = {
        "indexes": asyncio.create_task(ensure_indexes()),
        "legacy_accounts": asyncio.create_task(archive_legacy_accounts()),
        "stripe_catalog": asyncio.create_task(payments.sync_catalog_on_startup()),
        "email_worker": asyncio.create_task(worker_loop()),
        "transactional_email_worker": asyncio.create_task(transactional_email_worker()),
    }
    try:
        yield
    finally:
        for task in background_tasks.values():
            task.cancel()
        results = await asyncio.gather(*background_tasks.values(), return_exceptions=True)
        for (name, _), result in zip(background_tasks.items(), results):
            if isinstance(result, Exception):
                logger.error(
                    "Background task %s failed during shutdown",
                    name,
                    exc_info=(type(result), result, result.__traceback__),
                )
        client.close()


app = FastAPI(lifespan=lifespan, title="xesma API (api.xesma.com)")


@app.get("/")
async def health():
    return {"status": "ok", "service": "xesma API"}


api_router = APIRouter(prefix="/api")


@api_router.get("/")
async def root():
    return {"message": "xesma API", "host": "api.xesma.com"}


api_router.include_router(account.router)
api_router.include_router(payments.router)
for r in (auth, admin, bio, crm, docs, email_api, email_api.smtp_router, email_public, sign_public, hr, hr.public_router, xsm, marketplace, marketing_social):
    api_router.include_router(r if hasattr(r, "routes") else r.router)

app.include_router(api_router)

app.add_middleware(SecurityHeadersMiddleware)
app = CORSMiddleware(
    app=app,
    allow_credentials=True,
    allow_origins=[origin.strip() for origin in os.environ.get('CORS_ORIGINS', '*').split(',') if origin.strip()],
    allow_methods=["*"],
    allow_headers=["*"],
)

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)
