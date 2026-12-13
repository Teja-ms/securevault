import time
from collections import defaultdict, deque

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from .. import breach, config
from ..activity import log_event
from ..audit import reasons, security_score
from ..database import get_db
from ..deps import get_current_user
from ..models import User, VaultItem
from ..schemas import BreachOut, SummaryOut
from ..security import decrypt
from ..utils import utcnow
from .vault import fingerprint_counts, is_old, owned_item

router = APIRouter(prefix="/security", tags=["security"])
_recent_checks = defaultdict(deque)  # user_id -> timestamps (in memory, per server process)


@router.get("/summary", response_model=SummaryOut)
def summary(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    items = db.query(VaultItem).filter(VaultItem.user_id == user.id).all()
    counts = fingerprint_counts(db, user)
    weak = reused = old = breached = 0
    attention = []
    for it in items:
        r = counts[it.password_fingerprint] > 1
        o = is_old(it)
        why = reasons(it.strength, r, o, it.breach_count)
        weak += "weak" in why
        reused += r
        old += o
        breached += "breached" in why
        if why:
            attention.append({"id": it.id, "site": it.site, "reasons": why})
    return {
        "score": security_score(len(items), weak, reused, old, breached),
        "total_items": len(items), "weak": weak, "reused": reused, "old": old, "breached": breached,
        "needs_attention": attention,
    }


@router.post("/breach-check/{item_id}", response_model=BreachOut)
def breach_check(item_id: int, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    now = time.time()
    window = _recent_checks[user.id]
    while window and now - window[0] > 60:
        window.popleft()
    if len(window) >= config.BREACH_PER_MINUTE:
        raise HTTPException(status_code=429, detail="Too many breach checks. Please wait a minute.")
    window.append(now)

    item = owned_item(db, user, item_id)
    try:
        count = breach.check_password(decrypt(item.password_encrypted))
    except httpx.HTTPError:
        raise HTTPException(status_code=503, detail="Breach check is temporarily unavailable. Please try again later.")
    item.breach_count = count
    item.last_breach_check = utcnow()
    log_event(db, user.id, "breach_check", request)
    db.commit()
    return {"item_id": item.id, "found": count > 0, "count": count}
