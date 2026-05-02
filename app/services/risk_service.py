from typing import Optional

from sqlalchemy.orm import Session

from app.config import settings
from app.models import LoginEvent, User
from app.schemas import RiskResult
from app.services.alert_service import send_team_alert, send_user_alert
from app.services.llm_client import LLMClient
from app.services.mcp_tools import (
    create_security_incident,
    get_ip_failure_stats,
    get_known_devices,
    get_recent_countries,
)

llm_client = LLMClient()


def evaluate_login_risk(
    db: Session,
    user: Optional[User],
    event: LoginEvent,
) -> RiskResult:
    known_devices = get_known_devices(db, user.id) if user else []
    ip_failure_stats = get_ip_failure_stats(db, event.ip_address)
    recent_countries = get_recent_countries(db, user.id) if user else []

    score = 0
    reasons: list[str] = []

    if event.device_id not in known_devices and event.device_id != "unknown":
        score += 25
        reasons.append("Login from new device")

    if ip_failure_stats["failed_attempts"] >= 5:
        score += 35
        reasons.append("High failed-attempt volume from this IP")

    if recent_countries and event.country not in recent_countries:
        score += 30
        reasons.append("Login from unusual country")

    if event.login_status == "failed":
        score += 20
        reasons.append("Credential verification failed")

    llm_signal = llm_client.analyze(
        {
            "current_event": {
                "user_id": user.id if user else None,
                "device_id": event.device_id,
                "country": event.country,
                "ip_address": event.ip_address,
                "status": event.login_status,
            },
            "context": {
                "known_devices": known_devices,
                "ip_failure_stats": ip_failure_stats,
                "recent_countries": recent_countries,
            },
        }
    )

    if llm_signal["summary"] and llm_signal["summary"] not in reasons:
        reasons.append(llm_signal["summary"])

    if score >= settings.high_risk_threshold:
        label = "high-risk"
        decision = "block_and_alert_team"
    elif score >= settings.medium_risk_threshold:
        label = "suspicious"
        decision = "allow_and_alert_user"
    else:
        label = "normal"
        decision = "allow"

    event.risk_score = score
    event.risk_label = label
    event.decision = decision
    event.reason = " | ".join(reasons) if reasons else "No anomaly detected"
    db.commit()

    if decision == "allow_and_alert_user":
        send_user_alert(
            event.email_entered,
            f"Suspicious login noticed for {event.email_entered}. Reason: {event.reason}",
        )

    if decision == "block_and_alert_team":
        incident_id = create_security_incident(
            db=db,
            event_id=event.event_id,
            user_id=user.id if user else None,
            severity="high",
            title="High-risk login detected",
            description=event.reason,
        )
        send_team_alert(
            "High-risk login detected",
            f"Incident {incident_id} created for event {event.event_id}",
        )

    return RiskResult(
        risk_score=score,
        risk_label=label,
        decision=decision,
        reason=event.reason,
    )

