from datetime import datetime, timezone


def utcnow() -> datetime:
    """Naive UTC time so SQLite and PostgreSQL behave the same."""
    return datetime.now(timezone.utc).replace(tzinfo=None)
