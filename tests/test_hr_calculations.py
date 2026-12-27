import pytest
from pydantic import ValidationError

import routers.hr as hr


class FakeCursor:
    def __init__(self, rows):
        self.rows = rows

    async def to_list(self, length):
        return self.rows[:length]


class FakeCollection:
    def __init__(self, rows=None):
        self.rows = list(rows or [])

    @staticmethod
    def matches(row, query):
        for key, expected in query.items():
            actual = row.get(key)
            if isinstance(expected, dict):
                for operator, value in expected.items():
                    if operator == "$ne" and actual == value:
                        return False
                    if operator == "$gte" and actual < value:
                        return False
                    if operator == "$lte" and actual > value:
                        return False
            elif actual != expected:
                return False
        return True

    async def find_one(self, query, projection=None):
        return next((row for row in self.rows if self.matches(row, query)), None)

    async def count_documents(self, query):
        return sum(self.matches(row, query) for row in self.rows)

    def find(self, query, projection=None):
        return FakeCursor([row for row in self.rows if self.matches(row, query)])

    async def insert_one(self, row):
        self.rows.append(row.copy())


class FakeDatabase:
    def __init__(self, **collections):
        self.__dict__.update(collections)

    def __getitem__(self, name):
        return getattr(self, name)


@pytest.mark.asyncio
async def test_payroll_only_includes_overtime_from_requested_month(monkeypatch):
    monkeypatch.setattr(
        hr,
        "db",
        FakeDatabase(
            hr_payroll=FakeCollection(),
            hr_employees=FakeCollection(
                [
                    {
                        "id": "emp_1",
                        "account": "acct_1",
                        "name": "Ana",
                        "salario": 1600,
                        "status": "Ativo",
                    }
                ]
            ),
            hr_ponto=FakeCollection(
                [
                    {
                        "account": "acct_1",
                        "employee_id": "emp_1",
                        "day": "2026-05-12",
                        "overtime_minutes": 120,
                    },
                    {
                        "account": "acct_1",
                        "employee_id": "emp_1",
                        "day": "2026-06-01",
                        "overtime_minutes": 480,
                    },
                ]
            ),
        ),
    )

    result = await hr.payroll_run(hr.PayrollIn(period="2026-05"), {"user_id": "acct_1"})

    assert result["lines"][0]["overtime_pay"] == 30
    assert result["lines"][0]["net"] == 1630


def test_payroll_rejects_invalid_month():
    with pytest.raises(ValidationError):
        hr.PayrollIn(period="2026-13")


@pytest.mark.asyncio
async def test_vacation_request_is_pending_and_cannot_set_its_own_status(monkeypatch):
    vacations = FakeCollection()
    monkeypatch.setattr(
        hr,
        "db",
        FakeDatabase(
            hr_employees=FakeCollection([{"id": "emp_1", "account": "acct_1"}]),
            hr_vacations=vacations,
        ),
    )

    request = hr.VacationIn(employee_id="emp_1", start="2026-08-01", end="2026-08-05")
    result = await hr.vacation_create(request, {"user_id": "acct_1"})

    assert result["status"] == "Pendente"
    with pytest.raises(ValidationError):
        hr.VacationIn(
            employee_id="emp_1", start="2026-08-01", end="2026-08-05", status="Aprovada"
        )
