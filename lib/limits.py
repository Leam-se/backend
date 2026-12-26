"""Plan lookups and per-period creation quotas, enforced atomically on the server."""
import calendar
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException
from pymongo.errors import DuplicateKeyError

from lib.db import db


# Assinatura de Documentos: limits per plan (per renewal period)
DOC_LIMITS = {"semanal": {"docs": 3, "signers": 2},
              "mensal": {"docs": 20, "signers": 5},
              "pro": {"docs": 10**9, "signers": 10**9}}

RH_LIMITS = {"diario": {"cvs": 3}, "mensal": {"cvs": 10**9}}


def _aware(dt: datetime | None) -> datetime | None:
    if dt and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


async def active_sub(user_id: str, product: str) -> dict | None:
    sub = await db.subscriptions.find_one({"user_id": user_id, "product": product, "status": "active"})
    if not sub:
        return None
    exp = _aware(sub.get("expires_at"))
    if exp and exp < datetime.now(timezone.utc):
        return None
    return sub


async def require_plan(user_id: str, product: str, message: str = "Assine um plano deste produto para usar este recurso") -> dict:
    sub = await active_sub(user_id, product)
    if not sub:
        raise HTTPException(402, message)
    return sub


def add_months(dt: datetime, n: int) -> datetime:
    """Same day-of-month n months later (Jan 31 + 1 month = Feb 28/29), like billing renewals."""
    m = dt.month - 1 + n
    y, m = dt.year + m // 12, m % 12 + 1
    return dt.replace(year=y, month=m, day=min(dt.day, calendar.monthrange(y, m)[1]))


async def period_window(sub: dict) -> tuple[datetime, datetime]:
    """Current quota window anchored on renewal: daily/weekly intervals and calendar-month windows."""
    anchor = _aware(sub.get("period_anchor") or sub["started_at"])
    now = datetime.now(timezone.utc)
    interval_days = {"day": 1, "week": 7}.get(sub.get("interval"))
    if interval_days:
        n = max(0, int((now - anchor) / timedelta(days=interval_days)))
        start = anchor + timedelta(days=interval_days * n)
        return start, start + timedelta(days=interval_days)
    n = max(0, (now.year - anchor.year) * 12 + now.month - anchor.month)
    while n > 0 and add_months(anchor, n) > now:
        n -= 1
    return add_months(anchor, n), add_months(anchor, n + 1)


async def usage(user_id: str, kind: str, sub: dict) -> int:
    start, _ = await period_window(sub)
    doc = await db.usage_counters.find_one({"key": f"{user_id}:{kind}:{start.isoformat()}"})
    return doc["count"] if doc else 0


async def consume(user_id: str, kind: str, sub: dict, limit: int, label: str) -> None:
    """Atomically count one creation in the current period, or raise 403 when the plan limit is reached."""
    start, end = await period_window(sub)
    key = f"{user_id}:{kind}:{start.isoformat()}"
    try:
        res = await db.usage_counters.find_one_and_update(
            {"key": key, "count": {"$lt": limit}}, {"$inc": {"count": 1}, "$setOnInsert": {"expires": end}}, upsert=True)
    except DuplicateKeyError:
        res = None
        exists = True
    else:
        exists = False
    if exists:
        raise HTTPException(403, f"Limite de {limit} {label} do seu plano atingido neste período. "
                                 f"Aguarde a renovação em {end.strftime('%d/%m/%Y')} ou mude de plano.")
    _ = res
