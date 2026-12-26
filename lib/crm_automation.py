"""CRM automations: stage triggers, round-robin lead distribution, and stale-deal detection.
Runs inside the request that caused the event, so results are visible immediately."""
import uuid
from datetime import timedelta

from lib.db import db
from lib.email_service import now

NO_ID = {"_id": 0}


async def log_activity(account: str, type_: str, text: str, deal_id: str | None = None, contact_id: str | None = None,
                       due_at=None, author: str = "sistema") -> dict:
    a = {"id": "act_" + uuid.uuid4().hex[:14], "account": account, "type": type_, "text": text, "deal_id": deal_id,
         "contact_id": contact_id, "due_at": due_at, "done": False if type_ == "task" else True, "author": author,
         "created_at": now()}
    await db.crm_activities.insert_one(a)
    a.pop("_id", None)
    if deal_id:
        await db.crm_deals.update_one({"id": deal_id}, {"$set": {"last_activity_at": now()}})
    return a


async def next_seller(account: str) -> str | None:
    """Round robin: the active seller who received a lead longest ago."""
    s = await db.crm_sellers.find_one_and_update(
        {"account": account, "active": True, "deleted_at": None}, {"$set": {"last_assigned_at": now()}},
        sort=[("last_assigned_at", 1)], projection=NO_ID)
    return s["id"] if s else None


async def run(account: str, trigger: str, *, deal: dict | None = None, contact: dict | None = None,
              stage_id: str | None = None) -> list[str]:
    """Apply every active automation for this event; returns human-readable results for the UI."""
    done: list[str] = []
    q = {"account": account, "trigger": trigger, "active": True, "deleted_at": None}
    async for rule in db.crm_automations.find(q, NO_ID):
        if trigger == "stage_entered" and rule.get("stage_id") != stage_id:
            continue
        target_coll, target = ("crm_deals", deal) if deal else ("crm_contacts", contact)
        if not target:
            continue
        act = rule["action"]
        if act == "create_task":
            await log_activity(account, "task", rule["task_text"] or f"Follow-up: {target.get('title') or target.get('name')}",
                               deal_id=deal["id"] if deal else None, contact_id=None if deal else target["id"],
                               due_at=now() + timedelta(days=rule["due_in_days"]), author=f"automação: {rule['name']}")
            done.append(f"Tarefa criada ({rule['name']})")
        elif act == "add_tag" and rule["tag"]:
            await db[target_coll].update_one({"id": target["id"]}, {"$addToSet": {"tags": rule["tag"]}})
            done.append(f"Tag “{rule['tag']}” adicionada")
        elif act == "assign_round_robin" and not target.get("owner_id"):
            sid = await next_seller(account)
            if sid:
                await db[target_coll].update_one({"id": target["id"]}, {"$set": {"owner_id": sid}})
                target["owner_id"] = sid
                done.append("Responsável atribuído automaticamente")
        await db.crm_automations.update_one({"id": rule["id"]}, {"$inc": {"runs": 1}, "$set": {"last_run_at": now()}})
    return done


async def stale_days(account: str) -> int:
    s = await db.crm_settings.find_one({"account": account})
    return (s or {}).get("stale_days", 7)


async def stale_filter(account: str) -> dict:
    cutoff = now() - timedelta(days=await stale_days(account))
    return {"account": account, "status": "open", "deleted_at": None, "last_activity_at": {"$lt": cutoff}}
