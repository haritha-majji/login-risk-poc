from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import LoginEvent, User
from app.schemas import LoginRequest, LoginResponse, RegisterRequest
from app.security import create_access_token, hash_password, verify_password
from app.services.risk_service import evaluate_login_risk

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/register")
def register(payload: RegisterRequest, db: Session = Depends(get_db)) -> dict:
    existing_user = db.query(User).filter(User.email == payload.email).first()
    if existing_user:
        raise HTTPException(status_code=400, detail="Email already exists")

    user = User(
        email=payload.email,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    return {"message": "User created", "user_id": user.id}


@router.post("/login", response_model=LoginResponse)
def login(
    payload: LoginRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> LoginResponse:
    user = db.query(User).filter(User.email == payload.email).first()
    password_ok = bool(user and verify_password(payload.password, user.password_hash))

    event = LoginEvent(
        event_id=f"evt_{uuid4().hex}",
        request_id=f"req_{uuid4().hex}",
        user_id=user.id if user else None,
        email_entered=payload.email,
        ip_address=request.client.host if request.client else "unknown",
        device_id=payload.device_id,
        country=payload.country,
        user_agent=request.headers.get("user-agent", ""),
        login_status="success" if password_ok else "failed",
    )
    db.add(event)
    db.commit()
    db.refresh(event)

    risk = evaluate_login_risk(db, user, event)

    if not password_ok:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "message": "Invalid credentials",
                "risk": risk.model_dump(),
            },
        )

    if risk.decision == "block_and_alert_team":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "message": "Login blocked due to high risk",
                "risk": risk.model_dump(),
            },
        )

    access_token = create_access_token(payload.email)

    return LoginResponse(
        success=True,
        message="Login successful",
        access_token=access_token,
        token_type="bearer",
        risk=risk,
    )
