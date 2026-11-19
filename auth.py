
from datetime import datetime, timedelta, timezone
from user_agents  import parse
import uuid
import jwt

import logging

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response
from fastapi.security import HTTPBearer, OAuth2PasswordBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from sqlalchemy.orm import Session

from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

import models
from database import get_db
from security import (
    create_access_token,
    new_refresh_token,
    decode_token,
    hash_secret,
    DUMMY_HASH,
)
from security import verify_password
import schemas
from config import auth_settings,settings
from limiter import limiter
from utilities import as_utc

router = APIRouter(prefix="/auth", tags=["Authentication"])
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")
logger = logging.getLogger(__name__)

# auth.py
GRACE = timedelta(seconds=20)
bearer = HTTPBearer(auto_error=False)

def unauthorized() -> HTTPException:
    return HTTPException(401, "Invalid credentials", headers={"WWW-Authenticate": "Bearer"})

def issue_refresh(db, session_id) -> str:
    token = new_refresh_token()
    db.add(models.RefreshToken(session_id=session_id, token_hash=hash_secret(token)))
    return token

def revoke_token(token: models.RefreshToken) -> None:
    """Revoke ONE refresh token. Used on every rotation in /auth/refresh."""
    now = datetime.now(timezone.utc)
    if token.revoked_at is None:
        token.revoked_at = now

def revoke_session(db, session_id, revoke_reason: str | None = None):
    now = datetime.now(timezone.utc)
    db.query(models.RefreshToken).filter(
        models.RefreshToken.session_id == session_id,
        models.RefreshToken.revoked_at.is_(None)).update({"revoked_at": now})
    db.query(models.AuthSession).filter(
        models.AuthSession.id == session_id).update({"expires_at": now})
    db.query(models.AuthSession).filter(
        models.AuthSession.id == session_id).update({"revoked_at": now, "revoke_reason": revoke_reason})

def require_same_origin(request: Request):
    if request.headers.get("origin") != settings.frontend_url.rstrip("/"):
        raise HTTPException(403, "Forbidden")


@router.post("/login")
@limiter.limit("5/minute")
def login(request: Request, response: Response, data: schemas.LoginRequest,
          db: Session = Depends(get_db)):
    owner = db.query(models.Owner).filter(models.Owner.email == data.email).first()
    logger.warning("Login owner password hash: %s and hash of the password provided: %s", owner.password_hash if owner else None, hash_secret(data.password))
    ok = verify_password(data.password, owner.password_hash if owner else DUMMY_HASH)
    if not owner or not ok:
        logger.info("failed login")
        raise unauthorized()
    try:
        auth_session = models.AuthSession(
            owner_id=owner.id, session_label=get_device_info(request),
            expires_at=datetime.now(timezone.utc) + auth_settings.refresh_token_days)
        db.add(auth_session)
        db.flush()
        refresh_token = issue_refresh(db, auth_session.id)
        db.commit()
    except Exception:
        db.rollback()
        logger.exception("login failed for owner_id=%s", owner.id)
        raise HTTPException(500, "Login failed. Please try again later.")
    set_refresh_cookie(response, refresh_token)
    return {"access_token": create_access_token(owner.id, auth_session.id),
            "token_type": "bearer"}

@router.post("/refresh", dependencies=[Depends(require_same_origin)])
@limiter.limit("30/minute")
def refresh(request: Request, response: Response, db: Session = Depends(get_db),
            refresh_token: str | None = Cookie(default=None)):
    if not refresh_token:
        raise unauthorized()
    row = (db.query(models.RefreshToken)
             .filter(models.RefreshToken.token_hash == hash_secret(refresh_token))
             .with_for_update().first())
    if not row:
        raise unauthorized()
    now = datetime.now(timezone.utc)
    sess = db.get(models.AuthSession, row.session_id)

    if row.revoked_at is not None:
        if now - as_utc(row.revoked_at) > GRACE:      # real reuse, not a double-tab race
            revoke_session(db, row.session_id, "refresh token reuse")
            db.commit()
            logger.warning("refresh token reuse, session_id=%s", row.session_id)
        raise unauthorized()

    if not sess or sess.revoked_at or as_utc(sess.expires_at) < now:
        raise unauthorized()
    if db.get(models.Owner, sess.owner_id) is None:
        raise unauthorized()

    revoke_token(row)
    new_token = issue_refresh(db, sess.id)
    db.commit()
    set_refresh_cookie(response, new_token)
    return {"access_token": create_access_token(sess.owner_id, sess.id),
            "token_type": "bearer"}

def get_current_owner(creds: HTTPAuthorizationCredentials | None = Depends(bearer),
                      db: Session = Depends(get_db)) -> models.Owner:
    if creds is None:
        raise unauthorized()
    try:
        payload = decode_token(creds.credentials, expected_type="access")
        owner_id = uuid.UUID(payload["sub"])
        session_id = uuid.UUID(payload["sid"])
    except (jwt.InvalidTokenError, KeyError, ValueError, TypeError):
        raise unauthorized()
    sess = db.get(models.AuthSession, session_id)
    if (not sess or sess.owner_id != owner_id or sess.revoked_at
            or as_utc(sess.expires_at) < datetime.now(timezone.utc)):
        raise unauthorized()
    owner = db.get(models.Owner, owner_id)
    if owner is None:
        raise unauthorized()
    return owner


@router.post("/logout", status_code=204, dependencies=[Depends(require_same_origin)])
@limiter.limit("5/minute")
def logout(request: Request, response: Response, db: Session = Depends(get_db),
           refresh_token: str | None = Cookie(default=None)):
    if refresh_token:
        row = db.query(models.RefreshToken).filter(
            models.RefreshToken.token_hash == hash_secret(refresh_token)).first()
        if row:
            revoke_session(db, row.session_id, "logout")
            db.commit()
    response.delete_cookie("refresh_token", path="/auth")




def set_refresh_cookie(resp: Response, token: str):
    resp.set_cookie("refresh_token", token, max_age=int(auth_settings.refresh_token_days.total_seconds()),
                    httponly=True, secure=True, samesite="strict", path="/auth")
    

def get_device_info(request: Request) -> str:
    user_agent_string = request.headers.get("user-agent")
    if user_agent_string:
        parsed_ua = parse(user_agent_string)
        return f"{parsed_ua.browser.family} {parsed_ua.browser.version_string} on {parsed_ua.os.family} {parsed_ua.os.version_string}"
    return "Unknown Device"

