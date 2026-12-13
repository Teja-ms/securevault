"""Live smoke test. Usage:  python smoke_test.py https://your-api.onrender.com
Runs the main user journey against a deployed (or local) server and prints PASS/FAIL."""
import sys
import time
import uuid

import httpx

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000").rstrip("/")
results = []


def check(name, ok, extra=""):
    results.append(ok)
    print(("PASS" if ok else "FAIL"), "-", name, extra)


def main():
    c = httpx.Client(base_url=BASE, timeout=90)  # first call may wake a sleeping free server
    t0 = time.time()
    check("health", c.get("/health").json().get("status") == "ok", f"({time.time() - t0:.1f}s)")

    email, pw = f"smoke-{uuid.uuid4().hex[:8]}@example.com", "Str0ng!Passw0rd"
    check("register", c.post("/auth/register", json={"email": email, "password": pw}).status_code == 201)
    check("wrong password rejected", c.post("/auth/login", json={"email": email, "password": "nope-nope"}).status_code == 401)
    r = c.post("/auth/login", json={"email": email, "password": pw})
    check("login", r.status_code == 200)
    h = {"Authorization": f"Bearer {r.json()['access_token']}"}
    check("no token rejected", c.get("/vault").status_code == 401)

    weak = c.post("/vault", headers=h, json={"site": "Leaky", "username": "me", "password": "password123", "notes": "n"}).json()
    c.post("/vault", headers=h, json={"site": "Strong", "username": "me", "password": "Zx9!kLm#2pQw"})
    check("add + list items", len(c.get("/vault", headers=h).json()) == 2)
    check("password revealed correctly", c.get(f"/vault/{weak['id']}/reveal", headers=h).json()["password"] == "password123")
    check("weak password flagged", weak["strength"] == "Weak")
    s = c.get("/security/summary", headers=h).json()
    check("health summary", s["total_items"] == 2 and s["weak"] == 1, f"(score {s['score']})")
    b = c.post(f"/security/breach-check/{weak['id']}", headers=h)
    check("breach check finds password123", b.status_code == 200 and b.json()["found"], f"({b.status_code})")
    events = [e["event_type"] for e in c.get("/activity", headers=h).json()]
    check("activity log", "login_success" in events and "item_added" in events)
    check("delete item", c.delete(f"/vault/{weak['id']}", headers=h).status_code == 204)
    print(f"\n{sum(results)}/{len(results)} checks passed")
    sys.exit(0 if all(results) else 1)


main()
