from lib.catalog import PLANS
from lib.limits import RH_LIMITS
from models.account import ActivateIn


def test_rh_offers_daily_and_full_monthly_plans():
    plans = {plan["plan_id"]: plan for plan in PLANS if plan["product"] == "rh"}

    assert plans["diario"]["prices"] == [("day", 5)]
    assert plans["mensal"]["prices"] == [("month", 199)]
    assert ActivateIn(product="rh", plan_id="diario", interval="day")


def test_daily_rh_plan_limits_cvs_and_documents_plans_exclude_them():
    assert RH_LIMITS["diario"]["cvs"] == 3
    assert RH_LIMITS["mensal"]["cvs"] > RH_LIMITS["diario"]["cvs"]
    docs_plans = [plan for plan in PLANS if plan["product"] == "assinatura_docs"]
    assert all(
        "currículo" not in f"{plan['tagline']} {' '.join(plan['features'])}".lower()
        for plan in docs_plans
    )
