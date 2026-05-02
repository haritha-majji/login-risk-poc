from datetime import datetime, timedelta
from typing import Optional

from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.models import Incident, LoginEvent


def get_known_devices(db: Session, user_id: int) -> list[str]:
    rows = (
        db.query(LoginEvent.device_id)
        .filter(
            LoginEvent.user_id == user_id,
            LoginEvent.login_status == "success",
        )
        .distinct()
        .all()
    )
    return [row[0] for row in rows if row[0] and row[0] != "unknown"]


def get_ip_failure_stats(db: Session, ip_address: str, window_minutes: int = 15) -> dict:
    cutoff = datetime.utcnow() - timedelta(minutes=window_minutes)
    rows = (
        db.query(LoginEvent)
        .filter(
            LoginEvent.ip_address == ip_address,
            LoginEvent.login_status == "failed",
            LoginEvent.created_at >= cutoff,
        )
        .all()
    )

    distinct_emails = {row.email_entered for row in rows}
    return {
        "failed_attempts": len(rows),
        "distinct_emails_targeted": len(distinct_emails),
        "window_minutes": window_minutes,
    }


def get_recent_countries(db: Session, user_id: int, lookback_hours: int = 24) -> list[str]:
    cutoff = datetime.utcnow() - timedelta(hours=lookback_hours)
    rows = (
        db.query(LoginEvent.country)
        .filter(
            LoginEvent.user_id == user_id,
            LoginEvent.login_status == "success",
            LoginEvent.created_at >= cutoff,
        )
        .distinct()
        .all()
    )
    return [row[0] for row in rows if row[0] and row[0] != "unknown"]


def get_recent_user_logins(db: Session, user_id: int, limit: int = 5) -> list[dict]:
    rows = (
        db.query(LoginEvent)
        .filter(LoginEvent.user_id == user_id)
        .order_by(desc(LoginEvent.created_at))
        .limit(limit)
        .all()
    )
    return [
        {
            "event_id": row.event_id,
            "status": row.login_status,
            "ip_address": row.ip_address,
            "device_id": row.device_id,
            "country": row.country,
            "created_at": row.created_at.isoformat(),
        }
        for row in rows
    ]


def create_security_incident(
    db: Session,
    event_id: str,
    user_id: Optional[int],
    severity: str,
    title: str,
    description: str,
) -> int:
    incident = Incident(
        event_id=event_id,
        user_id=user_id,
        severity=severity,
        title=title,
        description=description,
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)
    return incident.id
