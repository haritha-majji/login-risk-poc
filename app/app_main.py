import logging

from fastapi import FastAPI
from sqlalchemy.orm import Session

from app.config import settings
from app.db import Base, SessionLocal, engine
from app.logger import setup_logging
from app.models import User
from app.routes.auth import router as auth_router
from app.security import hash_password

setup_logging()
logger = logging.getLogger("startup")

app = FastAPI(title=settings.app_name)
app.include_router(auth_router)


def seed_demo_user(db: Session) -> None:
    existing_user = db.query(User).filter(User.email == "demo@example.com").first()
    if existing_user:
        return

    db.add(
        User(
            email="demo@example.com",
            full_name="Demo User",
            password_hash=hash_password("Password@123"),
        )
    )
    db.commit()


@app.on_event("startup")
def on_startup() -> None:
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_demo_user(db)
    finally:
        db.close()
    logger.info("application_started")

