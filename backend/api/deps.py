"""FastAPI dependencies for authentication, RBAC, and audit logging."""

from __future__ import annotations

import json
from typing import Any, Callable, Dict, Optional

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..core.database import get_db
from ..models import AuditLog, User
from ..security.auth import UserRole, decode_access_token, has_required_role

bearer_scheme = HTTPBearer(auto_error=False)


def record_audit_log(
    db: Session,
    action: str,
    user: Optional[User] = None,
    resource_type: Optional[str] = None,
    resource_id: Optional[str] = None,
    ip_address: Optional[str] = None,
    status_val: str = "success",
    details: Optional[Dict[str, Any]] = None,
) -> None:
    """Persist a security audit log entry."""
    entry = AuditLog(
        user_id=user.id if user else None,
        actor_email=user.email if user else "anonymous",
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        ip_address=ip_address,
        status=status_val,
        details_json=json.dumps(details) if details else None,
    )
    db.add(entry)
    db.commit()


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> Optional[User]:
    """Validate Bearer JWT token and return the active User."""
    settings = get_settings()
    if not settings.auth_required and credentials is None:
        return None

    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        payload = decode_access_token(credentials.credentials)
        user_id = int(payload.get("uid", 0))
    except (jwt.PyJWTError, ValueError, TypeError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = db.query(User).filter(User.id == user_id).first()
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive or does not exist.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def require_role(required: UserRole) -> Callable:
    """Dependency factory enforcing RBAC role hierarchy."""

    def _checker(user: Optional[User] = Depends(get_current_user)) -> Optional[User]:
        settings = get_settings()
        if not settings.auth_required and user is None:
            return None
        if user is None or not has_required_role(user.role, required):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions. Required role: {required.value}.",
            )
        return user

    return _checker


def client_ip_from(request: Request) -> str:
    return request.client.host if request.client else "unknown"
