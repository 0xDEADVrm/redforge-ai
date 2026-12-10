"""Authentication (bcrypt + JWT) and role-based access control."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import bcrypt
import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import SessionLocal
from ..models import Role, User

oauth2 = OAuth2PasswordBearer(tokenUrl="/api/auth/login", auto_error=False)

# Permission → roles allowed. Kept explicit so it can be audited at a glance.
PERMISSIONS: dict[str, set[Role]] = {
    "read": {Role.admin, Role.approver, Role.operator, Role.analyst, Role.viewer},
    "engagement.create": {Role.admin, Role.operator},
    "engagement.approve": {Role.admin, Role.approver},
    "mission.create": {Role.admin, Role.operator},
    "mission.control": {Role.admin, Role.operator},
    "approval.decide": {Role.admin, Role.approver},
    "finding.triage": {Role.admin, Role.operator, Role.analyst},
    "artifact.upload": {Role.admin, Role.operator, Role.analyst},
    "report.generate": {Role.admin, Role.operator, Role.analyst},
    "campaign.manage": {Role.admin, Role.operator},
    "campaign.activate": {Role.admin, Role.approver},
    "evidence.read_raw": {Role.admin, Role.approver, Role.operator, Role.analyst},
    "models.configure": {Role.admin},
    "users.manage": {Role.admin},
    "audit.read": {Role.admin, Role.approver},
}


def hash_password(pw: str) -> str:
    if len(pw) < 12:
        raise ValueError("password must be at least 12 characters")
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt(rounds=12)).decode()


def verify_password(pw: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(pw.encode(), hashed.encode())
    except ValueError:
        return False


def create_token(user: User) -> str:
    s = get_settings()
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": user.id, "username": user.username, "role": user.role.value, "iat": now,
                       "exp": now + timedelta(minutes=s.jwt_ttl_minutes)}, s.jwt_secret, algorithm="HS256")


def decode_token(token: str) -> dict:
    return jwt.decode(token, get_settings().jwt_secret, algorithms=["HS256"])


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def current_user(request: Request, token: str | None = Depends(oauth2), db: Session = Depends(get_db)) -> User:
    # Bearer header (API clients, portal); X-Redforge-Token (browser app, so the Authorization header stays free for an
    # HTTP basic-auth gate in front of the site); ?token= for WebSocket and download links.
    token = token or request.headers.get("x-redforge-token") or request.query_params.get("token")
    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not authenticated", headers={"WWW-Authenticate": "Bearer"})
    try:
        claims = decode_token(token)
    except jwt.PyJWTError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid or expired token")
    user = db.get(User, claims["sub"])
    if not user or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "user disabled")
    return user


def require(permission: str):
    def dep(user: User = Depends(current_user)) -> User:
        if user.role not in PERMISSIONS[permission]:
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"role '{user.role.value}' lacks permission '{permission}'")
        return user
    return dep


def bootstrap_admin(db: Session) -> str | None:
    """Create the first admin from REDFORGE_BOOTSTRAP_ADMIN_PASSWORD if no users exist."""
    if db.execute(select(User).limit(1)).first():
        return None
    s = get_settings()
    if not s.bootstrap_admin_password:
        return "no users exist and REDFORGE_BOOTSTRAP_ADMIN_PASSWORD is not set"
    db.add(User(username=s.bootstrap_admin_user, password_hash=hash_password(s.bootstrap_admin_password), role=Role.admin))
    db.commit()
    return None
