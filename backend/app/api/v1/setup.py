"""Setup wizard: creates the FIRST admin only if no users exist.
No hardcoded/default admin password anywhere."""
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from ...auth import hash_password
from ...database import get_db
from ...models import User
from ...permissions import get_role_by_name
from ...schemas import SetupIn, SetupStatus
from ...services.audit import write_audit

router = APIRouter()


@router.get("/setup/status", response_model=SetupStatus)
def setup_status(db: Session = Depends(get_db)):
    return {"setup_completed": db.query(User).count() > 0}


@router.post("/setup", status_code=status.HTTP_201_CREATED)
def setup(payload: SetupIn, request: Request, db: Session = Depends(get_db)):
    if db.query(User).count() > 0:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Setup already completed")
    if db.query(User).filter(User.username == payload.username).first():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Username taken")
    user = User(username=payload.username, email=payload.email,
                hashed_password=hash_password(payload.password), role=get_role_by_name(db, "superadmin"), is_active=True)
    db.add(user)
    db.commit()
    write_audit(db, action="setup_completed", component="setup",
                description=f"First admin {payload.username} created via setup wizard",
                user=user, ip_address=request.client.host if request.client else None)
    return {"username": user.username, "email": user.email, "role": "superadmin"}
