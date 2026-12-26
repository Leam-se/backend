from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, EmailStr, Field


class OnboardRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=120)
    company_name: str = Field(min_length=1, max_length=120)
    segment: str = Field(default="Geral", max_length=60)
    country: str = Field(min_length=2, max_length=5)  # BR, AO, PT, US, OTHER
    passport_country: Optional[str] = Field(default=None, max_length=60)
    doc_type: str
    doc_number: str = Field(min_length=4, max_length=40)
    accepted_terms: bool = False


class Profile(BaseModel):
    user_id: str
    full_name: str
    company_name: str
    segment: str
    country: str
    currency: str
    doc_type: str
    doc_masked: str
    created_at: datetime


class ProfileUpdate(BaseModel):
    full_name: str = Field(min_length=2, max_length=120)
    company_name: str = Field(min_length=1, max_length=120)
    segment: str = Field(min_length=1, max_length=60)


class GeoOut(BaseModel):
    country: Optional[str] = None
    currency: str


class WaitlistIn(BaseModel):
    product: str = Field(min_length=2, max_length=40)
    email: EmailStr


class OkOut(BaseModel):
    ok: bool = True
    message: str = ""


Interval = Literal["day", "week", "month", "year"]


class Subscription(BaseModel):
    product: str
    plan_id: str
    interval: Interval
    status: Literal["active", "expired", "canceled"]
    source: Literal["stripe", "teste"]
    started_at: datetime
    expires_at: Optional[datetime] = None


class SubscriptionEvent(BaseModel):
    id: str
    product: str
    action: str  # ativado_teste, pago_stripe, cancelado
    plan_id: str
    interval: str
    amount_cents: int = 0
    currency: str = ""
    at: datetime


class SubscriptionsOut(BaseModel):
    items: list[Subscription]
    history: list[SubscriptionEvent]


class ActivateIn(BaseModel):
    product: str
    plan_id: str
    interval: Interval


class CancelIn(BaseModel):
    product: str


class PriceOut(BaseModel):
    interval: Interval
    currency: str
    amount_cents: int
    lookup_key: str


class PlanOut(BaseModel):
    product: str
    plan_id: str
    name: str
    tagline: str
    features: list[str]
    highlight: bool = False
    prices: list[PriceOut]


class CheckoutIn(BaseModel):
    lookup_key: str
    origin_url: str


class CheckoutOut(BaseModel):
    checkout_url: str
    session_id: str


class PaymentStatusOut(BaseModel):
    session_id: str
    status: str
    payment_status: str
    product: str = ""
