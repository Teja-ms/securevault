from collections import Counter
from datetime import timedelta
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy.orm import Session

from .. import config
from ..activity import log_event
from ..audit import rate_strength
from ..database import get_db
from ..deps import get_current_user
from ..models import User, VaultItem
from ..schemas import RevealOut, VaultIn, VaultItemOut, VaultUpdate
from ..security import decrypt, encrypt, fingerprint
from ..utils import utcnow

router = APIRouter(prefix="/vault", tags=["vault"])


def owned_item(db: Session, user: User, item_id: int) -> VaultItem:
    """Every lookup filters by user_id, so other users' items look like they do not exist."""
    item = db.query(VaultItem).filter(VaultItem.id == item_id, VaultItem.user_id == user.id).first()
    if item is None:
        raise HTTPException(status_code=404, detail="Item not found")
    return item


def fingerprint_counts(db: Session, user: User) -> Counter:
    return Counter(fp for (fp,) in db.query(VaultItem.password_fingerprint).filter(VaultItem.user_id == user.id))


def is_old(item: VaultItem) -> bool:
    return item.password_changed_at < utcnow() - timedelta(days=config.OLD_DAYS)


def to_out(item: VaultItem, counts: Counter) -> dict:
    return {
        "id": item.id, "site": item.site, "username": item.username, "strength": item.strength,
        "reused": counts[item.password_fingerprint] > 1, "old": is_old(item),
        "breach_count": item.breach_count, "last_breach_check": item.last_breach_check,
        "password_changed_at": item.password_changed_at, "created_at": item.created_at, "updated_at": item.updated_at,
    }


@router.get("", response_model=List[VaultItemOut])
def list_items(q: Optional[str] = None, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    query = db.query(VaultItem).filter(VaultItem.user_id == user.id)
    if q:
        query = query.filter(VaultItem.site.ilike(f"%{q}%"))
    counts = fingerprint_counts(db, user)
    return [to_out(i, counts) for i in query.order_by(VaultItem.site).all()]


@router.post("", response_model=VaultItemOut, status_code=201)
def add_item(data: VaultIn, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    item = VaultItem(
        user_id=user.id, site=data.site.strip(), username=data.username.strip(),
        password_encrypted=encrypt(data.password),
        notes_encrypted=encrypt(data.notes) if data.notes else None,
        password_fingerprint=fingerprint(data.password), strength=rate_strength(data.password),
    )
    db.add(item)
    db.flush()
    log_event(db, user.id, "item_added", request)
    db.commit()
    db.refresh(item)
    return to_out(item, fingerprint_counts(db, user))


@router.get("/{item_id}/reveal", response_model=RevealOut)
def reveal(item_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    item = owned_item(db, user, item_id)
    return {
        "password": decrypt(item.password_encrypted),
        "notes": decrypt(item.notes_encrypted) if item.notes_encrypted else None,
    }


@router.put("/{item_id}", response_model=VaultItemOut)
def update_item(item_id: int, data: VaultUpdate, request: Request,
                user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    item = owned_item(db, user, item_id)
    if data.site is not None:
        item.site = data.site.strip()
    if data.username is not None:
        item.username = data.username.strip()
    if data.notes is not None:
        item.notes_encrypted = encrypt(data.notes) if data.notes else None
    if data.password is not None:
        item.password_encrypted = encrypt(data.password)
        item.password_fingerprint = fingerprint(data.password)
        item.strength = rate_strength(data.password)
        item.password_changed_at = utcnow()
        item.breach_count = None          # old breach result no longer applies
        item.last_breach_check = None
    item.updated_at = utcnow()
    log_event(db, user.id, "item_edited", request)
    db.commit()
    db.refresh(item)
    return to_out(item, fingerprint_counts(db, user))


@router.delete("/{item_id}", status_code=204)
def delete_item(item_id: int, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    item = owned_item(db, user, item_id)
    db.delete(item)
    log_event(db, user.id, "item_deleted", request)
    db.commit()
    return Response(status_code=204)
