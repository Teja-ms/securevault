import os
import sys

from cryptography.fernet import Fernet

# Test settings must be set BEFORE the app is imported
os.environ.update({
    "JWT_SECRET": "test-jwt-secret-that-is-long-enough-for-hs256",
    "FERNET_KEY": Fernet.generate_key().decode(),
    "FINGERPRINT_KEY": "test-fingerprint-key",
    "DATABASE_URL": "sqlite:///./test_securevault.db",
    "BCRYPT_ROUNDS": "4",
    "ALLOWED_ORIGINS": "http://localhost:5500",
})
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
from fastapi.testclient import TestClient

from app.database import Base, SessionLocal, engine
from app.main import app
from app.routers import security_audit


@pytest.fixture()
def client():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    security_audit._recent_checks.clear()   # reset the in-memory breach limiter
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def db():
    s = SessionLocal()
    yield s
    s.close()


def register_and_login(client, email="a@example.com", password="Str0ng!Passw0rd"):
    assert client.post("/auth/register", json={"email": email, "password": password}).status_code == 201
    r = client.post("/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def add_item(client, headers, site="GitHub", username="me", password="Zx9!kLm#2pQw", notes=None):
    r = client.post("/vault", headers=headers, json={"site": site, "username": username, "password": password, "notes": notes})
    assert r.status_code == 201, r.text
    return r.json()
