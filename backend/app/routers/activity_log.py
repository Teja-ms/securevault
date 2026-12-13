from typing import List
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from ..database import get_db
from ..deps import get_current_user
from ..models import ActivityEvent, User
from ..schemas import ActivityOut

router = APIRouter(prefix="/activity", tags=["activity"])


@router.get("", response_model=List[ActivityOut])
def my_activity(limit: int = Query(50, ge=1, le=200), user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return (
        db.query(ActivityEvent).filter(ActivityEvent.user_id == user.id)
        .order_by(ActivityEvent.id.desc()).limit(limit).all()
    )
