from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, EmailStr, Field


class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=64)


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=64)


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserOut(BaseModel):
    id: int
    email: str


class VaultIn(BaseModel):
    site: str = Field(min_length=1, max_length=100)
    username: str = Field(min_length=1, max_length=150)
    password: str = Field(min_length=1, max_length=256)
    notes: Optional[str] = Field(default=None, max_length=1000)


class VaultUpdate(BaseModel):
    site: Optional[str] = Field(default=None, min_length=1, max_length=100)
    username: Optional[str] = Field(default=None, min_length=1, max_length=150)
    password: Optional[str] = Field(default=None, min_length=1, max_length=256)
    notes: Optional[str] = Field(default=None, max_length=1000)


class VaultItemOut(BaseModel):
    id: int
    site: str
    username: str
    strength: str
    reused: bool
    old: bool
    breach_count: Optional[int]
    last_breach_check: Optional[datetime]
    password_changed_at: datetime
    created_at: datetime
    updated_at: datetime


class RevealOut(BaseModel):
    password: str
    notes: Optional[str]


class AttentionItem(BaseModel):
    id: int
    site: str
    reasons: List[str]


class SummaryOut(BaseModel):
    score: int
    total_items: int
    weak: int
    reused: int
    old: int
    breached: int
    needs_attention: List[AttentionItem]


class BreachOut(BaseModel):
    item_id: int
    found: bool
    count: int


class ActivityOut(BaseModel):
    id: int
    event_type: str
    ip_address: Optional[str]
    device: Optional[str]
    suspicious: bool
    created_at: datetime
