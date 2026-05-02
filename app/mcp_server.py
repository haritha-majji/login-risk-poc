
from typing import Optional

from mcp.server.fastmcp import FastMCP

from app.db import SessionLocal
from app.services.mcp_tools import (
    create_security_incident,
    get_ip_failure_stats,
    get_known_devices,
    get_recent_countries,
    get_recent_user_logins,
)

mcp = FastMCP("login-risk-tools")


@mcp.tool()
def known_devices(user_id: int) -> dict:
    db = SessionLocal()
    try:
        return {"known_devices": get_known_devices(db, user_id)}
    finally:
        db.close()


@mcp.tool()
def ip_failure_stats(ip_address: str, window_minutes: int = 15) -> dict:
    db = SessionLocal()
    try:
        return get_ip_failure_stats(db, ip_address, window_minutes)
    finally:
        db.close()


@mcp.tool()
def recent_countries(user_id: int, lookback_hours: int = 24) -> dict:
    db = SessionLocal()
    try:
        return {"countries": get_recent_countries(db, user_id, lookback_hours)}
    finally:
        db.close()


@mcp.tool()
def recent_user_logins(user_id: int, limit: int = 5) -> dict:
    db = SessionLocal()
    try:
        return {"events": get_recent_user_logins(db, user_id, limit)}
    finally:
        db.close()


@mcp.tool()
def create_incident(
    event_id: str,
    user_id: Optional[int],
    severity: str,
    title: str,
    description: str,
) -> dict:
    db = SessionLocal()
    try:
        incident_id = create_security_incident(
            db=db,
            event_id=event_id,
            user_id=user_id,
            severity=severity,
            title=title,
            description=description,
        )
        return {"incident_id": incident_id}
    finally:
        db.close()


if __name__ == "__main__":
    mcp.run()
