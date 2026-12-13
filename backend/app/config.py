"""All settings come from environment variables (see .env.example)."""
import os
from dotenv import load_dotenv

load_dotenv()


def _required(name: str) -> str:
    value = os.getenv(name)
    if not value:
        raise RuntimeError(f"Missing environment variable: {name}")
    return value


DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./securevault.db")
if DATABASE_URL.startswith("postgresql://"):
    # Name the driver explicitly (psycopg2-binary is in requirements.txt).
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg2://", 1)

JWT_SECRET = _required("JWT_SECRET")
FERNET_KEY = _required("FERNET_KEY")
FINGERPRINT_KEY = _required("FINGERPRINT_KEY")
ALLOWED_ORIGINS = [o.strip() for o in os.getenv("ALLOWED_ORIGINS", "").split(",") if o.strip()]

BCRYPT_ROUNDS = int(os.getenv("BCRYPT_ROUNDS", "12"))
TOKEN_MINUTES = 30      # JWT lifetime
MAX_FAILED = 5          # failed logins before lockout
LOCK_MINUTES = 10       # lockout length
OLD_DAYS = 90           # password age flag
BREACH_PER_MINUTE = 10  # breach checks allowed per user per minute
