import hashlib
import secrets
from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from .config import settings

# Argon2id with library defaults (memory-hard, recommended by OWASP)
_ph = PasswordHasher()

# Used when the user does not exist, so the response time is the same (no user enumeration)
_DUMMY_HASH = _ph.hash("dummy-password-for-timing")

COMMON_PASSWORDS = {
    "password1234", "123456789012", "qwertyuiop12", "haslo1234567",
    "zaq12wsxcde3", "administrator", "1qaz2wsx3edc", "password123!",
}


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _ph.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def fake_password_check(password: str) -> None:
    """Burns the same CPU time as a real check, so timing does not reveal if an email exists."""
    verify_password(_DUMMY_HASH, password)


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def create_access_token(user) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.id),
        "role": user.role,
        "type": "access",
        "iat": now,
        "exp": now + timedelta(minutes=settings.ACCESS_TTL_MIN),
    }
    return jwt.encode(payload, settings.JWT_SECRET, algorithm=settings.JWT_ALG)


def decode_access_token(token: str) -> dict:
    # Explicit algorithm list blocks the "alg: none" and algorithm-confusion attacks
    return jwt.decode(
        token,
        settings.JWT_SECRET,
        algorithms=[settings.JWT_ALG],
        options={"require": ["exp", "sub", "type"]},
    )


def new_refresh_token() -> tuple[str, str]:
    """Returns (raw token for the cookie, SHA-256 hash for the database)."""
    raw = secrets.token_urlsafe(64)
    return raw, sha256(raw)
