
from typing import Optional

from pydantic import BaseModel, EmailStr


class RegisterRequest(BaseModel):
    email: EmailStr
    full_name: str
    password: str


class LoginRequest(BaseModel):
    email: EmailStr
    password: str
    device_id: str = "unknown"
    country: str = "unknown"


class RiskResult(BaseModel):
    risk_score: int
    risk_label: str
    decision: str
    reason: str


class LoginResponse(BaseModel):
    success: bool
    message: str
    access_token: Optional[str] = None
    token_type: Optional[str] = None
    risk: RiskResult