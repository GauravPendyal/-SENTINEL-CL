"""Authentication, registration, and RBAC user management routes."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..core.database import get_db
from ..models import User
from ..schemas import LoginRequest, RegisterRequest, RoleUpdateRequest, TokenResponse, UserResponse
from ..security.auth import UserRole, create_access_token, hash_password, verify_password
from .deps import client_ip_from, get_current_user, record_audit_log, require_role

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register_user(req: RegisterRequest, request: Request, db: Session = Depends(get_db)):
    """Register a new user. The very first registered user is assigned 'admin'; subsequent users receive 'analyst'."""
    email = req.email.strip().lower()
    if "@" not in email or "." not in email.split("@")[-1]:
        raise HTTPException(status_code=400, detail="Please enter a valid email address.")

    existing = db.query(User).filter(User.email == email).first()
    if existing:
        raise HTTPException(status_code=409, detail="An account with this email already exists.")

    total_users = db.query(User).count()
    assigned_role = UserRole.ADMIN.value if total_users == 0 else UserRole.ANALYST.value

    user = User(
        email=email,
        username=(req.username or email.split("@")[0]).strip(),
        password_hash=hash_password(req.password),
        role=assigned_role,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    settings = get_settings()
    token = create_access_token(user.email, user.id, user.role)
    record_audit_log(db, "user_register", user=user, resource_type="user", resource_id=str(user.id), ip_address=client_ip_from(request))
    return TokenResponse(access_token=token, expires_in_minutes=settings.jwt_expire_minutes, user=user)


@router.post("/login", response_model=TokenResponse)
def login_user(req: LoginRequest, request: Request, db: Session = Depends(get_db)):
    """Authenticate an existing user with bcrypt password verification."""
    email = req.email.strip().lower()
    user = db.query(User).filter(User.email == email).first()
    if not user or not user.password_hash or not verify_password(req.password, user.password_hash):
        record_audit_log(db, "user_login_failed", user=None, resource_type="user", resource_id=email, ip_address=client_ip_from(request), status_val="denied")
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account is disabled.")

    settings = get_settings()
    token = create_access_token(user.email, user.id, user.role)
    record_audit_log(db, "user_login", user=user, resource_type="user", resource_id=str(user.id), ip_address=client_ip_from(request))
    return TokenResponse(access_token=token, expires_in_minutes=settings.jwt_expire_minutes, user=user)


@router.get("/me", response_model=UserResponse)
def get_me(user: Optional[User] = Depends(get_current_user)):
    """Return currently authenticated user profile."""
    if user is None:
        raise HTTPException(status_code=401, detail="Authentication required.")
    return user


@router.get("/users", response_model=List[UserResponse])
def list_users(
    db: Session = Depends(get_db),
    _admin: Optional[User] = Depends(require_role(UserRole.ADMIN)),
):
    """List registered users (admin only)."""
    return db.query(User).order_by(User.id.asc()).all()


@router.patch("/users/{user_id}/role", response_model=UserResponse)
def update_user_role(
    user_id: int,
    req: RoleUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
    admin: Optional[User] = Depends(require_role(UserRole.ADMIN)),
):
    """Update a user's RBAC role (admin only)."""
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    target.role = req.role
    db.commit()
    db.refresh(target)
    record_audit_log(db, "user_role_update", user=admin, resource_type="user", resource_id=str(user_id), ip_address=client_ip_from(request), details={"role": req.role})
    return target
