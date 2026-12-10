from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ...governance.audit import audit
from ...models import User
from ...security import lockout
from ...security.auth import create_token, current_user, get_db, hash_password, require, verify_password
from ..schemas import LoginIn, UserIn, UserPatch, to_dict

router = APIRouter(prefix="/api", tags=["auth"])


@router.post("/auth/login")
def login(body: LoginIn, request: Request, db: Session = Depends(get_db)):
    ip = request.client.host if request.client else "unknown"
    if wait := lockout.retry_after(body.username, ip):
        audit(db, body.username[:80], "auth.login_locked", "user", None, None, {"ip": ip})
        raise HTTPException(429, f"too many failed attempts; try again in {wait} seconds",
                            headers={"Retry-After": str(wait)})
    user = db.execute(select(User).where(User.username == body.username)).scalar_one_or_none()
    if not user or not user.is_active or not verify_password(body.password, user.password_hash):
        lockout.record_failure(body.username, ip)
        audit(db, body.username[:80], "auth.login_failed", "user", None, None, {"ip": ip})
        raise HTTPException(401, "invalid credentials")
    lockout.clear(body.username)
    audit(db, user.username, "auth.login", "user", user.id, None, {"ip": ip})
    return {"access_token": create_token(user), "token_type": "bearer",
            "user": to_dict(user, exclude={"password_hash"})}


@router.get("/auth/me")
def me(user: User = Depends(current_user)):
    from ...security.auth import PERMISSIONS
    return {**to_dict(user, exclude={"password_hash"}),
            "permissions": sorted(p for p, roles in PERMISSIONS.items() if user.role in roles)}


@router.get("/users")
def list_users(db: Session = Depends(get_db), _: User = Depends(require("users.manage"))):
    return [to_dict(u, exclude={"password_hash"}) for u in db.execute(select(User).order_by(User.username)).scalars()]


@router.post("/users", status_code=201)
def create_user(body: UserIn, db: Session = Depends(get_db), admin: User = Depends(require("users.manage"))):
    if db.execute(select(User).where(User.username == body.username)).first():
        raise HTTPException(409, "username exists")
    u = User(username=body.username, password_hash=hash_password(body.password), role=body.role)
    db.add(u)
    db.commit()
    audit(db, admin.username, "user.created", "user", u.id, None, {"username": u.username, "role": u.role.value})
    return to_dict(u, exclude={"password_hash"})


@router.patch("/users/{user_id}")
def patch_user(user_id: str, body: UserPatch, db: Session = Depends(get_db), admin: User = Depends(require("users.manage"))):
    u = db.get(User, user_id)
    if u is None:
        raise HTTPException(404, "user not found")
    changes = {}
    if body.role is not None:
        u.role, changes["role"] = body.role, body.role.value
    if body.is_active is not None:
        u.is_active, changes["is_active"] = body.is_active, body.is_active
    if body.password:
        u.password_hash, changes["password"] = hash_password(body.password), "changed"
    db.commit()
    audit(db, admin.username, "user.updated", "user", u.id, None, changes)
    return to_dict(u, exclude={"password_hash"})
