"""Password strength rating and the 0-100 security score (SDD sections 3.3 and 5.3)."""
import re
from typing import List

COMMON = {
    "password", "password1", "password123", "123456", "1234567", "12345678", "123456789", "1234567890",
    "qwerty", "qwerty123", "qwertyuiop", "abc123", "letmein", "welcome", "welcome1", "admin", "admin123",
    "iloveyou", "monkey", "dragon", "football", "baseball", "sunshine", "princess", "login", "master",
    "hello123", "passw0rd", "p@ssw0rd", "111111", "000000", "123123", "1q2w3e4r", "trustno1", "changeme",
}


def _classes(p: str) -> int:
    return sum(bool(re.search(rx, p)) for rx in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))


def rate_strength(password: str) -> str:
    if password.lower() in COMMON:
        return "Weak"
    n, c = len(password), _classes(password)
    if n >= 12 and c >= 3:
        return "Strong"
    if n >= 8 and c >= 2:
        return "Medium"
    return "Weak"


def security_score(total: int, weak: int, reused: int, old: int, breached: int) -> int:
    """S = max(0, 100 - 40*W/N - 30*R/N - 15*O/N - 15*B/N)"""
    if total == 0:
        return 100
    s = 100 - 40 * weak / total - 30 * reused / total - 15 * old / total - 15 * breached / total
    return max(0, round(s))


def reasons(strength: str, reused: bool, old: bool, breach_count) -> List[str]:
    out = []
    if strength == "Weak":
        out.append("weak")
    if reused:
        out.append("reused")
    if old:
        out.append("old")
    if breach_count:
        out.append("breached")
    return out
