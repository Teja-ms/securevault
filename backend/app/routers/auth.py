from datetime import timedelta
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy.orm import Session

from .. import config
from ..activity import log_event, recent_failures
from ..database import get_db
from ..deps import get_current_user
from ..models import ActivityEvent, User
from ..schemas import LoginIn, RegisterIn, TokenOut, UserOut
from ..security import create_token, hash_password, verify_password
from ..utils import utcnow

router = APIRouter(prefix="/auth", tags=["auth"])
BAD_LOGIN = "Invalid email or password"


@router.post("/register", response_model=UserOut, status_code=201)
def register(data: RegisterIn, db: Session = Depends(get_db)):
    email = data.email.lower()
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status_code=409, detail="This email is already registered")
    user = User(email=email, password_hash=hash_password(data.password))
    db.add(user)
    db.commit()
    db.refresh(user)
    return {"id": user.id, "email": user.email}


@router.post("/login", response_model=TokenOut)
def login(data: LoginIn, request: Request, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == data.email.lower()).first()
    if user is None:  # same message as a wrong password, so emails cannot be discovered
        raise HTTPException(status_code=401, detail=BAD_LOGIN)

    now = utcnow()
    if user.locked_until and user.locked_until > now:
        minutes = int((user.locked_until - now).total_seconds() // 60) + 1
        log_event(db, user.id, "login_failed", request, suspicious=True)
        db.commit()
        raise HTTPException(status_code=423, detail=f"Account locked. Try again in about {minutes} minute(s).")

    if not verify_password(data.password, user.password_hash):
        user.failed_attempts += 1
        locked = False
        if user.failed_attempts >= config.MAX_FAILED:
            user.locked_until = now + timedelta(minutes=config.LOCK_MINUTES)
            user.failed_attempts = 0
            locked = True
        log_event(db, user.id, "login_failed", request, suspicious=locked)
        db.flush()
        if not locked and recent_failures(db, user.id) >= 3:
            # mark the newest failure as suspicious (3+ failures within 10 minutes)
            last = db.query(ActivityEvent).filter(ActivityEvent.user_id == user.id).order_by(ActivityEvent.id.desc()).first()
            last.suspicious = True
        db.commit()
        if locked:
            raise HTTPException(status_code=423, detail=f"Too many failed attempts. Account locked for {config.LOCK_MINUTES} minutes.")
        raise HTTPException(status_code=401, detail=BAD_LOGIN)

    user.failed_attempts = 0
    user.locked_until = None
    log_event(db, user.id, "login_success", request)
    db.commit()
    return {"access_token": create_token(user.id), "token_type": "bearer"}


@router.post("/logout", status_code=204)
def logout(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    log_event(db, user.id, "logout", request)
    db.commit()
    return Response(status_code=204)
