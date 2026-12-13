from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from ..audit import audit
from ..db import get_db
from ..deps import require_role
from ..models import AuditLog, RefreshToken, User
from ..schemas import RoleIn

# Every endpoint in this router requires the "admin" role
router = APIRouter(prefix="/admin", tags=["admin"])
admin_only = require_role("admin")


@router.get("/users")
def list_users(admin: User = Depends(admin_only), db: Session = Depends(get_db)):
    users = db.query(User).order_by(User.id).all()
    return [
        {"id": u.id, "email": u.email, "role": u.role, "locked_until": u.locked_until, "created_at": u.created_at}
        for u in users
    ]


@router.patch("/users/{user_id}/role")
def change_role(
    user_id: int,
    data: RoleIn,
    request: Request,
    admin: User = Depends(admin_only),
    db: Session = Depends(get_db),
):
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    if target.id == admin.id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "You cannot change your own role")

    old_role = target.role
    target.role = data.role
    # Force re-login, so old tokens with the old role stop working quickly
    db.query(RefreshToken).filter_by(user_id=target.id).update({"revoked": True})
    audit(db, request, "role_changed", admin.id, details=f"user {target.id}: {old_role} -> {data.role}")
    db.commit()
    return {"ok": True}


@router.post("/users/{user_id}/unlock")
def unlock_user(user_id: int, request: Request, admin: User = Depends(admin_only), db: Session = Depends(get_db)):
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    target.locked_until = None
    target.failed_logins = 0
    audit(db, request, "account_unlocked", admin.id, details=f"user {target.id}")
    db.commit()
    return {"ok": True}


@router.get("/audit")
def audit_log(admin: User = Depends(admin_only), db: Session = Depends(get_db)):
    rows = db.query(AuditLog).order_by(AuditLog.id.desc()).limit(200).all()
    return [
        {"id": r.id, "user_id": r.user_id, "event": r.event, "details": r.details, "ip": r.ip, "created_at": r.created_at}
        for r in rows
    ]
