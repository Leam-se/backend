from calendar import monthrange
import uuid
from datetime import date, datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from lib.db import db
from lib.authz import require_member
from lib.limits import RH_LIMITS, active_sub, usage, period_window


router = APIRouter(prefix="/hr")
public_router = APIRouter(prefix="/public/vagas")


def now():
    return datetime.now(timezone.utc)


@router.get("/usage")
async def rh_usage(user=Depends(require_member)):
    sub = await active_sub(user["user_id"], "rh")
    if not sub:
        return {"plan": None, "cvs_used": 0, "cvs_limit": 0, "resets_at": None}
    _, end = await period_window(sub)
    return {"plan": sub["plan_id"], "cvs_used": await usage(user["user_id"], "cvs", sub),
            "cvs_limit": RH_LIMITS.get(sub["plan_id"], {"cvs": 0})["cvs"], "resets_at": end}


async def require_full_rh(user=Depends(require_member)):
    sub = await active_sub(user["user_id"], "rh")
    if not sub or sub.get("plan_id") != "mensal":
        raise HTTPException(402, "Este recurso exige o Plano RH Completo de R$ 199/mês")
    return user


async def own(collection: str, account: str, item_id: str):
    item = await db[collection].find_one({"id": item_id, "account": account}, {"_id": 0})
    if not item:
        raise HTTPException(404, "Registro não encontrado")
    return item


class VagaIn(BaseModel):
    titulo: str = Field(min_length=2)
    descricao: str = ""
    palavras_chave: list[str] = []
    status: str = "aberta"


@router.post("/vagas")
async def create_vaga(body: VagaIn, user=Depends(require_full_rh)):
    slug = body.titulo.lower().replace(" ", "-") + "-" + uuid.uuid4().hex[:6]
    vaga = {"id": "vaga_" + uuid.uuid4().hex[:12], "account": user["user_id"], "slug": slug,
            **body.model_dump(), "created_at": now()}
    await db.hr_vagas.insert_one(vaga)
    vaga.pop("_id", None)
    return vaga


@router.get("/vagas")
async def vagas(user=Depends(require_full_rh)):
    return await db.hr_vagas.find({"account": user["user_id"]}, {"_id": 0}).to_list(500)


@router.get("/public/vagas/{slug}")
async def public_vaga(slug: str):
    vaga = await db.hr_vagas.find_one({"slug": slug}, {"_id": 0})
    if not vaga:
        raise HTTPException(404, "Vaga não encontrada")
    return vaga


class CandidateIn(BaseModel):
    name: str = Field(min_length=2)
    email: str
    phone: str = ""
    resume: str = ""


@public_router.get("/{slug}")
async def public_vaga_external(slug: str):
    vaga = await db.hr_vagas.find_one({"slug": slug}, {"_id": 0})
    if not vaga:
        raise HTTPException(404, "Vaga não encontrada")
    return vaga


@public_router.post("/{slug}/applications")
async def public_apply_external(slug: str, body: CandidateIn):
    vaga = await db.hr_vagas.find_one({"slug": slug, "status": "aberta"}, {"_id": 0})
    if not vaga:
        raise HTTPException(409, "Esta vaga está fechada")
    text = ((body.resume + " " + " ".join(vaga.get("palavras_chave", []))).lower())
    score = sum(1 for word in vaga.get("palavras_chave", []) if word.lower() in text)
    candidate = {"id": "cand_" + uuid.uuid4().hex[:12], "account": vaga["account"], "vaga_id": vaga["id"],
                 "slug": slug, **body.model_dump(), "score": score, "stage": "Triagem",
                 "schedule": None, "created_at": now()}
    await db.hr_candidates.insert_one(candidate)
    candidate.pop("_id", None)
    return candidate


@router.post("/public/vagas/{slug}/applications")
async def apply(slug: str, body: CandidateIn):
    vaga = await db.hr_vagas.find_one({"slug": slug, "status": "aberta"}, {"_id": 0})
    if not vaga:
        raise HTTPException(409, "Esta vaga está fechada")
    text = (body.resume + " " + " ".join(vaga.get("palavras_chave", []))).lower()
    score = sum(1 for word in vaga.get("palavras_chave", []) if word.lower() in text)
    candidate = {"id": "cand_" + uuid.uuid4().hex[:12], "account": vaga["account"], "vaga_id": vaga["id"],
                 "slug": slug, **body.model_dump(), "score": score, "stage": "Triagem",
                 "schedule": None, "created_at": now()}
    await db.hr_candidates.insert_one(candidate)
    candidate.pop("_id", None)
    return candidate


@router.get("/candidates")
async def candidates(vaga_id: str = "", user=Depends(require_full_rh)):
    query = {"account": user["user_id"]}
    if vaga_id:
        query["vaga_id"] = vaga_id
    return await db.hr_candidates.find(query, {"_id": 0}).sort("score", -1).to_list(500)


class StageIn(BaseModel):
    stage: str
    schedule: str | None = None


@router.patch("/candidates/{item_id}")
async def candidate_stage(item_id: str, body: StageIn, user=Depends(require_full_rh)):
    candidate = await own("hr_candidates", user["user_id"], item_id)
    allowed = {"Triagem", "Entrevista", "Proposta", "Contratado"}
    if body.stage not in allowed:
        raise HTTPException(400, "Etapa inválida")
    await db.hr_candidates.update_one({"id": item_id}, {"$set": {"stage": body.stage, "schedule": body.schedule}})
    if body.stage == "Contratado" and not await db.hr_onboarding.find_one({"candidate_id": item_id}):
        checklist = ["Dados pessoais", "Documentos", "Banco", "Exames admissionais"]
        await db.hr_onboarding.insert_one({"id": "onb_" + uuid.uuid4().hex[:12], "account": user["user_id"],
                                           "candidate_id": item_id, "items": checklist, "created_at": now()})
        await db.sign_docs.insert_one({"id": "doc_" + uuid.uuid4().hex[:12], "user_id": user["user_id"],
                                       "title": f"Contrato de {candidate['name']}", "content": "Contrato de admissão",
                                       "stage": "rascunho", "candidate_id": item_id, "created_at": now(), "updated_at": now(),
                                       "signers": [], "protocol": "RH-" + uuid.uuid4().hex[:8].upper()})
    return {**candidate, "stage": body.stage, "schedule": body.schedule}


class EmployeeIn(BaseModel):
    name: str = Field(min_length=2)
    email: str
    cargo: str
    departamento: str
    salario: float = Field(ge=0)
    status: str = "Ativo"
    documents: list[str] = []


@router.post("/employees")
async def employee_create(body: EmployeeIn, user=Depends(require_full_rh)):
    item = {"id": "emp_" + uuid.uuid4().hex[:12], "account": user["user_id"], **body.model_dump(),
            "history": [], "created_at": now()}
    await db.hr_employees.insert_one(item)
    item.pop("_id", None)
    return item


@router.get("/employees")
async def employee_list(user=Depends(require_full_rh)):
    return await db.hr_employees.find({"account": user["user_id"]}, {"_id": 0}).to_list(500)


@router.put("/employees/{item_id}")
async def employee_update(item_id: str, body: EmployeeIn, user=Depends(require_full_rh)):
    item = await own("hr_employees", user["user_id"], item_id)
    history = list(item.get("history", []))
    if item.get("status") != body.status:
        history.append({"status": body.status, "at": now()})
    await db.hr_employees.update_one({"id": item_id}, {"$set": {**body.model_dump(), "history": history}})
    return {**item, **body.model_dump(), "history": history}


@router.delete("/employees/{item_id}")
async def employee_delete(item_id: str, user=Depends(require_full_rh)):
    await own("hr_employees", user["user_id"], item_id)
    await db.hr_employees.delete_one({"id": item_id})
    return {"ok": True}


class PontoIn(BaseModel):
    employee_id: str
    day: str
    entry: str
    exit: str
    break_minutes: int = 0


def minutes(value: str) -> int:
    h, m = value.split(":")
    return int(h) * 60 + int(m)


@router.post("/ponto")
async def ponto_create(body: PontoIn, user=Depends(require_full_rh)):
    await own("hr_employees", user["user_id"], body.employee_id)
    entry, exit = minutes(body.entry), minutes(body.exit)
    if exit < entry:
        raise HTTPException(400, "A saída não pode ser anterior à entrada")
    worked = max(0, exit - entry - body.break_minutes)
    employee = await own("hr_employees", user["user_id"], body.employee_id)
    overtime = max(0, worked - 480)
    record = {"id": "ponto_" + uuid.uuid4().hex[:12], "account": user["user_id"], **body.model_dump(),
              "worked_minutes": worked, "overtime_minutes": overtime, "created_at": now()}
    await db.hr_ponto.insert_one(record)
    record["_employee_name"] = employee["name"]
    record.pop("_id", None)
    return record


@router.get("/ponto")
async def ponto_list(user=Depends(require_full_rh)):
    records = await db.hr_ponto.find({"account": user["user_id"]}, {"_id": 0}).to_list(1000)
    employees = {e["id"]: e["name"] for e in await db.hr_employees.find({"account": user["user_id"]}, {"id": 1, "name": 1, "_id": 0}).to_list(500)}
    return [{**r, "employee_name": employees.get(r["employee_id"])} for r in records]


class VacationIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    employee_id: str
    start: str
    end: str


@router.post("/vacations")
async def vacation_create(body: VacationIn, user=Depends(require_full_rh)):
    await own("hr_employees", user["user_id"], body.employee_id)
    start, end = date.fromisoformat(body.start), date.fromisoformat(body.end)
    if end < start:
        raise HTTPException(400, "O fim das férias é anterior ao início")
    conflict = await db.hr_vacations.find_one({"account": user["user_id"], "employee_id": body.employee_id,
                                               "status": "Aprovada", "start": {"$lte": body.end},
                                               "end": {"$gte": body.start}})
    if conflict:
        raise HTTPException(409, "Período conflitante com férias já aprovadas")
    days = (end - start).days + 1
    used = await db.hr_vacations.count_documents({"account": user["user_id"], "employee_id": body.employee_id, "status": "Aprovada"})
    if used + days > 30:
        raise HTTPException(409, "Saldo insuficiente de férias")
    item = {"id": "vac_" + uuid.uuid4().hex[:12], "account": user["user_id"], **body.model_dump(),
            "status": "Pendente",
            "days": days, "created_at": now()}
    await db.hr_vacations.insert_one(item)
    item.pop("_id", None)
    return item


@router.get("/vacations")
async def vacation_list(user=Depends(require_full_rh)):
    return await db.hr_vacations.find({"account": user["user_id"]}, {"_id": 0}).to_list(500)


class VacationStatus(BaseModel):
    status: str


@router.patch("/vacations/{item_id}")
async def vacation_status(item_id: str, body: VacationStatus, user=Depends(require_full_rh)):
    item = await own("hr_vacations", user["user_id"], item_id)
    if body.status not in {"Aprovada", "Rejeitada"}:
        raise HTTPException(400, "Status inválido")
    await db.hr_vacations.update_one({"id": item_id}, {"$set": {"status": body.status}})
    return {**item, "status": body.status}


class PayrollIn(BaseModel):
    period: str = Field(pattern=r"^\d{4}-(0[1-9]|1[0-2])$")
    discounts: float = 0
    benefits: float = 0


@router.post("/payroll")
async def payroll_run(body: PayrollIn, user=Depends(require_full_rh)):
    existing = await db.hr_payroll.find_one({"account": user["user_id"], "period": body.period})
    if existing:
        raise HTTPException(409, "Folha já calculada para este período")
    try:
        period_start = date.fromisoformat(f"{body.period}-01")
    except ValueError as exc:
        raise HTTPException(422, "Período inválido; use AAAA-MM") from exc
    period_end = period_start.replace(day=monthrange(period_start.year, period_start.month)[1])
    employees = await db.hr_employees.find({"account": user["user_id"], "status": {"$ne": "Desligado"}}, {"_id": 0}).to_list(500)
    lines = []
    for employee in employees:
        ponto_query = {"account": user["user_id"], "employee_id": employee["id"],
                       "day": {"$gte": period_start.isoformat(), "$lte": period_end.isoformat()}}
        overtime = sum(r.get("overtime_minutes", 0) for r in await db.hr_ponto.find(ponto_query).to_list(1000))
        overtime_pay = round((employee["salario"] / 160) * (overtime / 60) * 1.5, 2)
        net = round(employee["salario"] + body.benefits + overtime_pay - body.discounts, 2)
        lines.append({"employee_id": employee["id"], "employee_name": employee["name"], "base": employee["salario"],
                      "benefits": body.benefits, "overtime_pay": overtime_pay, "discounts": body.discounts, "net": net})
    run = {"id": "pay_" + uuid.uuid4().hex[:12], "account": user["user_id"], "period": body.period,
           "lines": lines, "created_at": now()}
    await db.hr_payroll.insert_one(run)
    run.pop("_id", None)
    return run


@router.get("/payroll")
async def payroll_list(user=Depends(require_full_rh)):
    return await db.hr_payroll.find({"account": user["user_id"]}, {"_id": 0}).sort("created_at", -1).to_list(500)


class ReviewIn(BaseModel):
    cycle: str
    employee_id: str
    goal: str
    target: float = Field(ge=0, le=100)
    progress: float = Field(ge=0, le=100)
    feedback: str = ""


@router.post("/reviews")
async def review_create(body: ReviewIn, user=Depends(require_full_rh)):
    await own("hr_employees", user["user_id"], body.employee_id)
    item = {"id": "rev_" + uuid.uuid4().hex[:12], "account": user["user_id"], **body.model_dump(), "created_at": now()}
    await db.hr_reviews.insert_one(item)
    item.pop("_id", None)
    return item


@router.get("/reviews")
async def review_list(user=Depends(require_full_rh)):
    return await db.hr_reviews.find({"account": user["user_id"]}, {"_id": 0}).to_list(500)
