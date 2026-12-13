from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, Text
from .database import Base
from .utils import utcnow


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    email = Column(String(255), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)      # bcrypt hash only
    failed_attempts = Column(Integer, default=0, nullable=False)
    locked_until = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utcnow, nullable=False)


class VaultItem(Base):
    __tablename__ = "vault_items"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), index=True, nullable=False)
    site = Column(String(100), nullable=False)
    username = Column(String(150), nullable=False)
    password_encrypted = Column(Text, nullable=False)        # Fernet token
    notes_encrypted = Column(Text, nullable=True)            # Fernet token
    password_fingerprint = Column(String(64), index=True, nullable=False)  # HMAC, reuse check only
    strength = Column(String(10), nullable=False)            # Weak / Medium / Strong
    breach_count = Column(Integer, nullable=True)            # None = never checked
    last_breach_check = Column(DateTime, nullable=True)
    password_changed_at = Column(DateTime, default=utcnow, nullable=False)
    created_at = Column(DateTime, default=utcnow, nullable=False)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class ActivityEvent(Base):
    __tablename__ = "activity_events"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), index=True, nullable=False)
    event_type = Column(String(30), nullable=False)
    ip_address = Column(String(64), nullable=True)
    device = Column(String(200), nullable=True)
    suspicious = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=utcnow, nullable=False)
