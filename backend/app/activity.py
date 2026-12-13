from datetime import timedelta
from fastapi import Request
from sqlalchemy.orm import Session

from .deps import client_info
from .models import ActivityEvent
from .utils import utcnow


def log_event(db: Session, user_id: int, event_type: str, request: Request, suspicious: bool = False):
    """Store one event. Never pass passwords or vault contents here."""
    ip, device = client_info(request)
    db.add(ActivityEvent(user_id=user_id, event_type=event_type, ip_address=ip, device=device, suspicious=suspicious))


def recent_failures(db: Session, user_id: int, minutes: int = 10) -> int:
    since = utcnow() - timedelta(minutes=minutes)
    return (
        db.query(ActivityEvent)
        .filter(ActivityEvent.user_id == user_id, ActivityEvent.event_type == "login_failed", ActivityEvent.created_at >= since)
        .count()
    )
