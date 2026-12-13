import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from ..audit import audit, client_ip
from ..config import settings
from ..db import get_db
from ..deps import get_current_user
from ..limiter import limiter
from ..models import RefreshToken, User, utcnow
from ..schemas import LoginIn, RegisterIn, TokenOut
from ..security import (
    create_access_token,
    fake_password_check,
    hash_password,
    new_refresh_token,
    sha256,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["auth"])

COOKIE_NAME = "refresh_token"
COOKIE_PATH = "/api/auth"  # cookie is sent ONLY to auth endpoints, not to every API call


# ---------- helpers ----------

def set_refresh_cookie(response: Response, raw_token: str) -> None:
    response.set_cookie(
        key=COOKIE_NAME,
        value=raw_token,
        httponly=True,  # JavaScript cannot read it -> safe from XSS token theft
        secure=settings.COOKIE_SECURE,  # HTTPS only (localhost is treated as secure)
        samesite="strict",  # not sent on cross-site requests -> CSRF protection
        max_age=settings.REFRESH_TTL_DAYS * 24 * 3600,
        path=COOKIE_PATH,
    )


def clear_refresh_cookie(response: Response) -> None:
    response.delete_cookie(COOKIE_NAME, path=COOKIE_PATH)


def issue_tokens(db: Session, user: User, request: Request, family_id: str | None = None) -> tuple[str, str]:
    """Creates a new access token + refresh token. Stores only the refresh token hash."""
    raw, token_hash = new_refresh_token()
    db.add(
        RefreshToken(
            user_id=user.id,
            token_hash=token_hash,
            family_id=family_id or str(uuid.uuid4()),
            expires_at=utcnow() + timedelta(days=settings.REFRESH_TTL_DAYS),
            ip=client_ip(request),
            user_agent=request.headers.get("user-agent", "")[:200],
        )
    )
    db.commit()
    return create_access_token(user), raw


# ---------- endpoints ----------

@router.post("/register", status_code=status.HTTP_201_CREATED)
@limiter.limit(settings.REGISTER_RATE_LIMIT)
def register(request: Request, data: RegisterIn, db: Session = Depends(get_db)):
    email = data.email.lower()
    if db.query(User).filter_by(email=email).first():
        # Generic message: we do not confirm that this email is registered
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Could not create account")

    user = User(email=email, password_hash=hash_password(data.password))
    db.add(user)
    db.flush()
    audit(db, request, "register", user.id)
    db.commit()
    return {"ok": True}


@router.post("/login", response_model=TokenOut)
@limiter.limit(settings.LOGIN_RATE_LIMIT)
def login(request: Request, response: Response, data: LoginIn, db: Session = Depends(get_db)):
    user = db.query(User).filter_by(email=data.email.lower()).first()
    now = utcnow()

    if user and user.locked_until and user.locked_until > now:
        audit(db, request, "login_blocked_locked", user.id)
        db.commit()
        raise HTTPException(status.HTTP_423_LOCKED, "Account temporarily locked. Try again later.")

    if user is None:
        fake_password_check(data.password)
        audit(db, request, "login_failed", None, details=f"unknown email: {data.email}")
        db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid email or password")

    if not verify_password(user.password_hash, data.password):
        user.failed_logins += 1
        if user.failed_logins >= settings.MAX_FAILED_LOGINS:
            user.locked_until = now + timedelta(minutes=settings.LOCKOUT_MINUTES)
            user.failed_logins = 0
            audit(db, request, "account_locked", user.id)
        audit(db, request, "login_failed", user.id)
        db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid email or password")

    user.failed_logins = 0
    user.locked_until = None
    audit(db, request, "login_success", user.id)
    access, raw = issue_tokens(db, user, request)
    set_refresh_cookie(response, raw)
    return TokenOut(access_token=access)


@router.post("/refresh", response_model=TokenOut)
def refresh(request: Request, response: Response, db: Session = Depends(get_db)):
    raw = request.cookies.get(COOKIE_NAME)
    if not raw:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "No refresh token")

    rt = db.query(RefreshToken).filter_by(token_hash=sha256(raw)).first()
    if rt is None:
        clear_refresh_cookie(response)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid refresh token")

    if rt.revoked:
        # REUSE DETECTION: an already used token came back -> it was probably stolen.
        # Kill the whole session (family), so neither the attacker nor the victim can continue.
        db.query(RefreshToken).filter_by(family_id=rt.family_id).update({"revoked": True})
        audit(db, request, "refresh_reuse_detected", rt.user_id, details=f"family {rt.family_id[:8]}")
        db.commit()
        clear_refresh_cookie(response)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token reuse detected - session revoked")

    if rt.expires_at < utcnow():
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token expired")

    # ROTATION: the used token is revoked, a new one from the same family is issued
    rt.revoked = True
    user = db.get(User, rt.user_id)
    access, new_raw = issue_tokens(db, user, request, family_id=rt.family_id)
    set_refresh_cookie(response, new_raw)
    return TokenOut(access_token=access)


@router.post("/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    raw = request.cookies.get(COOKIE_NAME)
    if raw:
        rt = db.query(RefreshToken).filter_by(token_hash=sha256(raw)).first()
        if rt:
            db.query(RefreshToken).filter_by(family_id=rt.family_id).update({"revoked": True})
            audit(db, request, "logout", rt.user_id)
            db.commit()
    clear_refresh_cookie(response)
    return {"ok": True}


@router.post("/logout-all")
def logout_all(
    request: Request,
    response: Response,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    db.query(RefreshToken).filter_by(user_id=user.id, revoked=False).update({"revoked": True})
    audit(db, request, "logout_all", user.id)
    db.commit()
    clear_refresh_cookie(response)
    return {"ok": True}


@router.get("/me")
def me(user: User = Depends(get_current_user)):
    return {"id": user.id, "email": user.email, "role": user.role}


@router.get("/sessions")
def my_sessions(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Active sessions = newest non-revoked, non-expired refresh token per family."""
    tokens = (
        db.query(RefreshToken)
        .filter(RefreshToken.user_id == user.id, RefreshToken.revoked.is_(False), RefreshToken.expires_at > utcnow())
        .order_by(RefreshToken.created_at.desc())
        .all()
    )
    return [
        {"ip": t.ip, "user_agent": t.user_agent, "last_refresh": t.created_at, "expires_at": t.expires_at}
        for t in tokens
    ]
