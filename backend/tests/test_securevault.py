from datetime import timedelta

from sqlalchemy import text

from app import breach
from app.audit import rate_strength, security_score
from app.models import VaultItem
from app.utils import utcnow
from conftest import add_item, register_and_login


# ---------- health ----------
def test_health(client):
    assert client.get("/health").json()["status"] == "ok"


# ---------- FR-1..FR-6 authentication ----------
def test_register_rules(client):
    ok = client.post("/auth/register", json={"email": "x@example.com", "password": "longenough1"})
    assert ok.status_code == 201
    assert client.post("/auth/register", json={"email": "x@example.com", "password": "longenough1"}).status_code == 409
    assert client.post("/auth/register", json={"email": "y@example.com", "password": "short"}).status_code == 422
    assert client.post("/auth/register", json={"email": "not-an-email", "password": "longenough1"}).status_code == 422


def test_login_wrong_password_and_unknown_email_same_message(client):
    register_and_login(client)
    a = client.post("/auth/login", json={"email": "a@example.com", "password": "wrongwrong"})
    b = client.post("/auth/login", json={"email": "nobody@example.com", "password": "wrongwrong"})
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


def test_lockout_after_5_failures(client):
    register_and_login(client)
    codes = [client.post("/auth/login", json={"email": "a@example.com", "password": "bad-password"}).status_code for _ in range(5)]
    assert codes == [401, 401, 401, 401, 423]
    # even the correct password is refused while locked
    assert client.post("/auth/login", json={"email": "a@example.com", "password": "Str0ng!Passw0rd"}).status_code == 423


def test_lockout_expires(client, db):
    register_and_login(client)
    for _ in range(5):
        client.post("/auth/login", json={"email": "a@example.com", "password": "bad-password"})
    db.execute(text("UPDATE users SET locked_until = :t"), {"t": utcnow() - timedelta(minutes=1)})
    db.commit()
    assert client.post("/auth/login", json={"email": "a@example.com", "password": "Str0ng!Passw0rd"}).status_code == 200


def test_endpoints_need_token(client):
    for path in ("/vault", "/security/summary", "/activity"):
        assert client.get(path).status_code == 401
    assert client.get("/vault", headers={"Authorization": "Bearer garbage"}).status_code == 401


def test_password_is_hashed_in_database(client, db):
    register_and_login(client)
    stored = db.execute(text("SELECT password_hash FROM users")).scalar()
    assert "Str0ng!Passw0rd" not in stored and stored.startswith("$2")


# ---------- FR-7..FR-14 vault ----------
def test_vault_crud_and_encryption(client, db):
    h = register_and_login(client)
    item = add_item(client, h, notes="my secret note")
    assert "password" not in item
    raw = db.execute(text("SELECT password_encrypted, notes_encrypted FROM vault_items")).one()
    assert "Zx9!kLm#2pQw" not in raw[0] and "my secret note" not in raw[1]   # NFR-2

    rev = client.get(f"/vault/{item['id']}/reveal", headers=h).json()
    assert rev == {"password": "Zx9!kLm#2pQw", "notes": "my secret note"}

    upd = client.put(f"/vault/{item['id']}", headers=h, json={"site": "GitLab", "password": "N3w!Passw0rd#9"})
    assert upd.status_code == 200 and upd.json()["site"] == "GitLab"
    assert client.get(f"/vault/{item['id']}/reveal", headers=h).json()["password"] == "N3w!Passw0rd#9"

    assert len(client.get("/vault?q=git", headers=h).json()) == 1
    assert client.get("/vault?q=zzz", headers=h).json() == []
    assert client.delete(f"/vault/{item['id']}", headers=h).status_code == 204
    assert client.get("/vault", headers=h).json() == []


def test_users_cannot_access_each_others_items(client):
    a = register_and_login(client, "a@example.com")
    b = register_and_login(client, "b@example.com")
    item = add_item(client, a)
    assert client.get("/vault", headers=b).json() == []
    assert client.get(f"/vault/{item['id']}/reveal", headers=b).status_code == 404
    assert client.put(f"/vault/{item['id']}", headers=b, json={"site": "hacked"}).status_code == 404
    assert client.delete(f"/vault/{item['id']}", headers=b).status_code == 404
    assert client.post(f"/security/breach-check/{item['id']}", headers=b).status_code == 404
    assert client.get(f"/vault/{item['id']}/reveal", headers=a).status_code == 200  # still intact


def test_vault_input_validation(client):
    h = register_and_login(client)
    assert client.post("/vault", headers=h, json={"site": "", "username": "u", "password": "p"}).status_code == 422
    assert client.post("/vault", headers=h, json={"site": "s"}).status_code == 422


# ---------- FR-15..FR-20 health and score ----------
def test_strength_rules():
    assert rate_strength("password123") == "Weak"       # common
    assert rate_strength("abc") == "Weak"                # short
    assert rate_strength("abcdefgh1") == "Medium"
    assert rate_strength("Zx9!kLm#2pQw") == "Strong"


def test_score_formula():
    assert security_score(0, 0, 0, 0, 0) == 100
    assert security_score(4, 4, 0, 0, 0) == 60
    assert security_score(2, 2, 2, 2, 2) == 0


def test_health_summary_flags_weak_reused_old(client, db):
    h = register_and_login(client)
    assert client.get("/security/summary", headers=h).json()["score"] == 100
    add_item(client, h, site="Good", password="Zx9!kLm#2pQw")
    add_item(client, h, site="Weak", password="password123")
    add_item(client, h, site="Reuse1", password="SameOne!2345678")
    add_item(client, h, site="Reuse2", password="SameOne!2345678")
    old = add_item(client, h, site="Old", password="Old!Passw0rd#77")
    db.query(VaultItem).filter(VaultItem.id == old["id"]).update({"password_changed_at": utcnow() - timedelta(days=120)})
    db.commit()

    s = client.get("/security/summary", headers=h).json()
    assert (s["total_items"], s["weak"], s["reused"], s["old"]) == (5, 1, 2, 1)
    assert s["score"] < 100
    by_site = {i["site"]: i["reasons"] for i in s["needs_attention"]}
    assert by_site["Weak"] == ["weak"] and by_site["Reuse1"] == ["reused"] and by_site["Old"] == ["old"]
    assert "Good" not in by_site

    # fixing the weak password raises the score (FR-20)
    weak_id = next(i["id"] for i in client.get("/vault", headers=h).json() if i["site"] == "Weak")
    client.put(f"/vault/{weak_id}", headers=h, json={"password": "Fixed!Passw0rd#3"})
    assert client.get("/security/summary", headers=h).json()["score"] > s["score"]


# ---------- FR-21..FR-24 breach check ----------
def test_breach_check_found_and_not_found(client, monkeypatch):
    h = register_and_login(client)
    leaked = add_item(client, h, site="Leaked", password="password123")
    safe = add_item(client, h, site="Safe", password="Zx9!kLm#2pQw")
    monkeypatch.setattr(breach, "check_password", lambda pw: 12345 if pw == "password123" else 0)

    r1 = client.post(f"/security/breach-check/{leaked['id']}", headers=h).json()
    r2 = client.post(f"/security/breach-check/{safe['id']}", headers=h).json()
    assert r1["found"] is True and r1["count"] == 12345
    assert r2["found"] is False and r2["count"] == 0
    s = client.get("/security/summary", headers=h).json()
    assert s["breached"] == 1


def test_breach_service_down_is_handled(client, monkeypatch):
    import httpx
    h = register_and_login(client)
    item = add_item(client, h)

    def boom(_):
        raise httpx.ConnectError("down")
    monkeypatch.setattr(breach, "check_password", boom)
    r = client.post(f"/security/breach-check/{item['id']}", headers=h)
    assert r.status_code == 503 and "unavailable" in r.json()["detail"]
    assert client.get("/vault", headers=h).status_code == 200  # rest of the app still works


def test_breach_check_only_sends_hash_prefix(monkeypatch):
    seen = {}

    class R:
        text = "0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:2"
        def raise_for_status(self): pass

    def fake_get(url, **kw):
        seen["url"] = url
        return R()
    monkeypatch.setattr(breach.httpx, "get", fake_get)
    assert breach.check_password("password") == 0
    assert seen["url"] == breach.HIBP_URL + "5BAA6"          # SHA-1("password") = 5BAA61E4...


def test_breach_rate_limit(client, monkeypatch):
    h = register_and_login(client)
    item = add_item(client, h)
    monkeypatch.setattr(breach, "check_password", lambda pw: 0)
    codes = [client.post(f"/security/breach-check/{item['id']}", headers=h).status_code for _ in range(11)]
    assert codes[:10] == [200] * 10 and codes[10] == 429


# ---------- FR-25..FR-29 activity log ----------
def test_activity_log_records_events(client):
    h = register_and_login(client)
    item = add_item(client, h)
    client.put(f"/vault/{item['id']}", headers=h, json={"site": "New"})
    client.delete(f"/vault/{item['id']}", headers=h)
    client.post("/auth/logout", headers=h)
    events = client.get("/activity", headers=h).json()
    types = [e["event_type"] for e in events]
    assert types[:4] == ["logout", "item_deleted", "item_edited", "item_added"]   # newest first
    assert "login_success" in types
    assert all(e["device"] for e in events)
    assert "Zx9" not in str(events)


def test_three_failed_logins_flagged_suspicious(client):
    h = register_and_login(client)
    for _ in range(3):
        client.post("/auth/login", json={"email": "a@example.com", "password": "bad-password"})
    events = client.get("/activity", headers=h).json()
    failed = [e for e in events if e["event_type"] == "login_failed"]
    assert len(failed) == 3
    assert failed[0]["suspicious"] is True            # the third failure
    assert failed[2]["suspicious"] is False           # the first one


def test_activity_is_per_user(client):
    a = register_and_login(client, "a@example.com")
    b = register_and_login(client, "b@example.com")
    add_item(client, a)
    assert all(e["event_type"] != "item_added" for e in client.get("/activity", headers=b).json())
