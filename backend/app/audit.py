from fastapi import Request

from .models import AuditLog


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def audit(db, request: Request, event: str, user_id: int | None = None, details: str = "") -> None:
    """Adds an audit entry. The caller is responsible for db.commit()."""
    db.add(AuditLog(user_id=user_id, event=event, details=details, ip=client_ip(request)))
