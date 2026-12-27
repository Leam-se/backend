"""Shared Mongo handle — import `client`/`db` from here (server.py, routers, seed.py)."""

import asyncio
import logging
import os
from pathlib import Path

from dotenv import load_dotenv
from motor.motor_asyncio import AsyncIOMotorClient
from pymongo import ASCENDING, DESCENDING, IndexModel

load_dotenv(Path(__file__).parent.parent / ".env")

mongo_url = os.environ["MONGO_URL"]
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ["DB_NAME"]]

logger = logging.getLogger(__name__)


def bind_client_to_running_loop() -> None:
    """Bind Motor's lazily initialized loop to the ASGI server's active loop."""
    client._io_loop = asyncio.get_running_loop()


# One entry per collection: every field a route filters, sorts, or dedupes on. Applied by ensure_indexes() at startup.
INDEXES: dict[str, list[IndexModel]] = {
    "bio_pages": [IndexModel([("id", ASCENDING)], unique=True, name="id_u"), IndexModel([("slug", ASCENDING)], unique=True, name="slug_u"), IndexModel([("user_id", ASCENDING)], name="owner")],
    "bio_hits": [IndexModel([("key", ASCENDING)], unique=True, name="key_u"), IndexModel([("at", ASCENDING)], expireAfterSeconds=86400, name="ttl")],
    "bio_leads": [IndexModel([("owner", ASCENDING), ("at", DESCENDING)], name="owner_at")],
    "bio_orders": [IndexModel([("owner", ASCENDING), ("at", DESCENDING)], name="owner_at")],
    "sign_docs": [IndexModel([("id", ASCENDING)], unique=True, name="id_u"), IndexModel([("user_id", ASCENDING), ("updated_at", DESCENDING)], name="owner"),
                  IndexModel([("signers.token_hash", ASCENDING)], name="signer_token", sparse=True), IndexModel([("protocol", ASCENDING)], name="protocol")],
    "cvs": [IndexModel([("id", ASCENDING)], unique=True, name="id_u"), IndexModel([("user_id", ASCENDING)], name="owner")],
    "usage_counters": [IndexModel([("key", ASCENDING)], unique=True, name="key_u"), IndexModel([("expires", ASCENDING)], expireAfterSeconds=86400 * 40, name="ttl")],
    "email_domains": [IndexModel([("name", ASCENDING)], unique=True, name="name_u"), IndexModel([("account", ASCENDING)], name="acc")],
    "email_api_keys": [IndexModel([("hash", ASCENDING)], unique=True, name="hash_u"), IndexModel([("account", ASCENDING)], name="acc")],
    "emails": [IndexModel([("id", ASCENDING)], unique=True, name="id_u"), IndexModel([("account", ASCENDING), ("created_at", DESCENDING)], name="acc_at"),
               IndexModel([("status", ASCENDING), ("next_attempt_at", ASCENDING)], name="queue"), IndexModel([("provider_id", ASCENDING)], name="pid")],
    "email_usage": [IndexModel([("account", ASCENDING), ("domain_id", ASCENDING), ("month", ASCENDING)], unique=True, name="acc_dom_month")],
    "email_invoices": [IndexModel([("account", ASCENDING), ("month", ASCENDING)], unique=True, name="acc_month")],
    "email_suppressions": [IndexModel([("account", ASCENDING), ("email", ASCENDING)], unique=True, name="acc_email")],
    "webhook_deliveries": [IndexModel([("status", ASCENDING), ("next_at", ASCENDING)], name="queue"), IndexModel([("webhook_id", ASCENDING)], name="wh")],
    "automation_runs": [IndexModel([("status", ASCENDING), ("next_at", ASCENDING)], name="queue"), IndexModel([("automation_id", ASCENDING)], name="auto")],
    "audit_log": [IndexModel([("at", DESCENDING)], name="at")],
    "users": [IndexModel([("id", ASCENDING)], name="id", unique=True),
              IndexModel([("email", ASCENDING)], name="email", unique=True),
              IndexModel([("google_sub", ASCENDING)], name="google_sub", unique=True,
                         partialFilterExpression={"google_sub": {"$type": "string"}}),
              IndexModel([("reset.hash", ASCENDING)], name="reset", sparse=True)],
    "crm_deals": [IndexModel([("account", ASCENDING), ("pipeline_id", ASCENDING), ("deleted_at", ASCENDING)], name="acc_pipe"),
                  IndexModel([("id", ASCENDING)], name="id", unique=True)],
    "crm_contacts": [IndexModel([("account", ASCENDING), ("created_at", DESCENDING)], name="acc"), IndexModel([("id", ASCENDING)], name="id", unique=True)],
    "crm_companies": [IndexModel([("account", ASCENDING)], name="acc"), IndexModel([("id", ASCENDING)], name="id", unique=True)],
    "crm_activities": [IndexModel([("account", ASCENDING), ("deal_id", ASCENDING)], name="acc_deal"),
                       IndexModel([("account", ASCENDING), ("type", ASCENDING), ("done", ASCENDING)], name="tasks")],
    "crm_pipelines": [IndexModel([("account", ASCENDING)], name="acc"), IndexModel([("id", ASCENDING)], name="id", unique=True)],
    "oauth_tx": [IndexModel([("exp", ASCENDING)], name="ttl", expireAfterSeconds=0)],
    "instagram_accounts": [IndexModel([("user_id", ASCENDING)], unique=True, name="user_id_u")],
    "profiles": [IndexModel([("user_id", ASCENDING)], name="user_id", unique=True),
                 IndexModel([("doc_hash", ASCENDING)], name="doc_hash", unique=True)],
    "subscriptions": [IndexModel([("user_id", ASCENDING), ("product", ASCENDING)], name="user_product", unique=True),
                      IndexModel([("stripe_subscription_id", ASCENDING)], name="stripe_sub")],
    "subscription_events": [IndexModel([("user_id", ASCENDING), ("at", DESCENDING)], name="user_at")],
    "admin_accounts": [IndexModel([("user_id", ASCENDING)], unique=True, name="admin_user_id"),
                       IndexModel([("email", ASCENDING)], name="admin_email")],
    "admin_invites": [IndexModel([("id", ASCENDING)], unique=True, name="id_u"),
                      IndexModel([("token_hash", ASCENDING)], unique=True, name="token_hash"),
                      IndexModel([("email", ASCENDING), ("status", ASCENDING)], name="email_status")],
    "smtp_settings": [IndexModel([("account", ASCENDING)], unique=True, name="account_u")],
    "payment_transactions": [IndexModel([("session_id", ASCENDING)], name="session_id", unique=True),
                             IndexModel([("stripe_subscription_id", ASCENDING)], name="stripe_sub"),
                             IndexModel([("stripe_payment_intent_id", ASCENDING)], name="pi")],
    "transactional_emails": [IndexModel([("id", ASCENDING)], unique=True, name="id_u"),
                             IndexModel([("status", ASCENDING), ("next_attempt_at", ASCENDING)], name="queue")],
    "waitlist": [IndexModel([("product", ASCENDING), ("email", ASCENDING)], name="product_email", unique=True)],
    "hr_vagas": [IndexModel([("id", ASCENDING)], unique=True, name="id_u"), IndexModel([("slug", ASCENDING)], unique=True, name="slug_u"), IndexModel([("account", ASCENDING)], name="acc")],
    "hr_candidates": [IndexModel([("id", ASCENDING)], unique=True, name="id_u"), IndexModel([("account", ASCENDING)], name="acc")],
    "hr_employees": [IndexModel([("id", ASCENDING)], unique=True, name="id_u"), IndexModel([("account", ASCENDING)], name="acc")],
    "hr_ponto": [IndexModel([("id", ASCENDING)], unique=True, name="id_u"), IndexModel([("account", ASCENDING), ("day", ASCENDING)], name="acc_day")],
    "hr_vacations": [IndexModel([("id", ASCENDING)], unique=True, name="id_u"), IndexModel([("account", ASCENDING)], name="acc")],
    "hr_payroll": [IndexModel([("account", ASCENDING), ("period", ASCENDING)], unique=True, name="acc_period")],
    "hr_reviews": [IndexModel([("id", ASCENDING)], unique=True, name="id_u"), IndexModel([("account", ASCENDING)], name="acc")],
    "hr_onboarding": [IndexModel([("candidate_id", ASCENDING)], unique=True, name="candidate")],
    "xsm_keys": [IndexModel([("id", ASCENDING)], unique=True, name="id_u"), IndexModel([("hash", ASCENDING)], unique=True, name="hash_u")],
    "xsm_connect_accounts": [IndexModel([("account", ASCENDING)], unique=True, name="account_u"),
                             IndexModel([("stripe_account_id", ASCENDING)], unique=True, name="stripe_account_u")],
    "xsm_payments": [IndexModel([("id", ASCENDING)], unique=True, name="id_u"),
                     IndexModel([("account", ASCENDING), ("environment", ASCENDING)], name="acc_env"),
                     IndexModel([("account", ASCENDING), ("environment", ASCENDING), ("idempotency_key_hash", ASCENDING)],
                                unique=True, partialFilterExpression={"idempotency_key_hash": {"$type": "string"}}, name="account_env_idem"),
                     IndexModel([("stripe_session_id", ASCENDING)], unique=True, sparse=True, name="stripe_session_u")],
    "xsm_ledger": [IndexModel([("id", ASCENDING)], unique=True, name="id_u"), IndexModel([("account", ASCENDING), ("environment", ASCENDING)], name="acc_env")],
    "xsm_webhooks": [IndexModel([("id", ASCENDING)], unique=True, name="id_u"), IndexModel([("account", ASCENDING)], name="acc")],
    "mkt_sellers": [IndexModel([("id", ASCENDING)], unique=True, name="id_u"), IndexModel([("account", ASCENDING)], name="acc")],
    "mkt_products": [IndexModel([("id", ASCENDING)], unique=True, name="id_u"), IndexModel([("account", ASCENDING)], name="acc")],
    "mkt_orders": [IndexModel([("id", ASCENDING)], unique=True, name="id_u"), IndexModel([("account", ASCENDING)], name="acc")],
    "mkt_keys": [IndexModel([("id", ASCENDING)], unique=True, name="id_u"), IndexModel([("hash", ASCENDING)], unique=True, name="hash_u")],
}


async def ensure_indexes() -> None:
    for collection, models in INDEXES.items():
        for model in models:  # one at a time so a bad spec skips only itself
            try:
                await db[collection].create_indexes([model])
            except Exception as exc:  # never block boot on an index; the log line names what to fix
                logger.error("ensure_indexes(%s.%s): %s", collection, model.document["name"], exc)


async def archive_legacy_accounts() -> None:
    """Fresh start after leaving Clerk (owner's choice): accounts created under Clerk ('user_…' ids) are
    archived, never deleted. Their document number is freed so the person can register again."""
    try:
        await db.profiles.update_many(
            {"user_id": {"$regex": "^user_"}, "legacy": {"$ne": True}},
            [{"$set": {"legacy": True, "doc_hash": {"$concat": ["legacy:", {"$ifNull": ["$doc_hash", "$user_id"]}]}}}])
    except Exception as exc:
        logger.error("archive_legacy_accounts: %s", exc)
