"""Hashing, encryption and tokens. Passwords are never logged."""
import base64
import hashlib
import hmac
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt
from cryptography.fernet import Fernet, InvalidToken

from . import config

# Any long random string works as FERNET_KEY: it is turned into a valid 32-byte Fernet key.
# (This lets Render generate the secret for us.)
_fernet = Fernet(base64.urlsafe_b64encode(hashlib.sha256(config.FERNET_KEY.encode()).digest()))


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=config.BCRYPT_ROUNDS)).decode()


def verify_password(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode(), hashed.encode())
    except ValueError:
        return False


def encrypt(text: str) -> str:
    return _fernet.encrypt(text.encode()).decode()


def decrypt(token: str) -> str:
    try:
        return _fernet.decrypt(token.encode()).decode()
    except InvalidToken:
        raise ValueError("Stored data could not be decrypted (wrong key?)")


def fingerprint(password: str) -> str:
    """Keyed hash: lets us spot reused passwords without comparing plaintext."""
    return hmac.new(config.FINGERPRINT_KEY.encode(), password.encode(), hashlib.sha256).hexdigest()


def create_token(user_id: int) -> str:
    now = datetime.now(timezone.utc)
    payload = {"sub": str(user_id), "iat": now, "exp": now + timedelta(minutes=config.TOKEN_MINUTES)}
    return jwt.encode(payload, config.JWT_SECRET, algorithm="HS256")


def decode_token(token: str) -> int:
    payload = jwt.decode(token, config.JWT_SECRET, algorithms=["HS256"])
    return int(payload["sub"])
