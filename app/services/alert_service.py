import logging

logger = logging.getLogger("alerts")


def send_user_alert(email: str, message: str) -> None:
    logger.info(
        "user_alert_sent",
        extra={"email": email, "message": message},
    )


def send_team_alert(title: str, message: str) -> None:
    logger.warning(
        "team_alert_sent",
        extra={"title": title, "message": message},
    )