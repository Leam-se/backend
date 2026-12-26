"""CRM de Vendas — request/response models. Mirrored by frontend/src/products/crm/types.ts."""
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

StageKind = Literal["open", "won", "lost"]
ActivityType = Literal["note", "email", "call", "task", "meeting"]


class StageIn(BaseModel):
    id: str = Field("", max_length=40)
    name: str = Field(min_length=1, max_length=60)
    kind: StageKind = "open"
    probability: int = Field(50, ge=0, le=100)


class PipelineIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    stages: list[StageIn] = Field(min_length=2, max_length=15)


class CompanyIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    domain: str = Field("", max_length=120)
    industry: str = Field("", max_length=80)
    size: str = Field("", max_length=40)
    notes: str = Field("", max_length=2000)


class ContactIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    email: str = Field("", max_length=320)
    phone: str = Field("", max_length=40)
    company_id: str | None = None
    role: str = Field("", max_length=80)
    tags: list[str] = Field(default_factory=list, max_length=20)
    source: str = Field("", max_length=60)
    owner_id: str | None = None


class DealIn(BaseModel):
    title: str = Field(min_length=1, max_length=160)
    pipeline_id: str
    stage_id: str
    value_cents: int = Field(0, ge=0, le=10**13)
    contact_id: str | None = None
    company_id: str | None = None
    owner_id: str | None = None
    expected_close: datetime | None = None
    tags: list[str] = Field(default_factory=list, max_length=20)
    source: str = Field("", max_length=60)


class MoveIn(BaseModel):
    stage_id: str
    lost_reason: str = Field("", max_length=200)


class ActivityIn(BaseModel):
    type: ActivityType
    text: str = Field(min_length=1, max_length=4000)
    deal_id: str | None = None
    contact_id: str | None = None
    due_at: datetime | None = None


class SellerIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    email: str = Field("", max_length=320)
    active: bool = True


class AutomationIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    trigger: Literal["stage_entered", "deal_created", "contact_created"]
    stage_id: str | None = None  # for stage_entered
    action: Literal["create_task", "add_tag", "assign_round_robin", "set_probability_note"]
    task_text: str = Field("", max_length=300)
    due_in_days: int = Field(1, ge=0, le=365)
    tag: str = Field("", max_length=40)
    active: bool = True


class SettingsIn(BaseModel):
    stale_days: int = Field(7, ge=1, le=180)
