"""Breach check using the Have I Been Pwned range API (k-anonymity).
Only the first 5 characters of the SHA-1 hash ever leave the server."""
import hashlib
import httpx

HIBP_URL = "https://api.pwnedpasswords.com/range/"


def check_password(password: str) -> int:
    """Return how many times the password appears in known breaches (0 = not found)."""
    digest = hashlib.sha1(password.encode()).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    resp = httpx.get(HIBP_URL + prefix, timeout=5.0, headers={"Add-Padding": "true"})
    resp.raise_for_status()
    for line in resp.text.splitlines():
        h, _, count = line.partition(":")
        if h.strip() == suffix:
            return int(count.strip() or 0)
    return 0
