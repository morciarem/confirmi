
from datetime import datetime, timedelta, timezone
from user_agents  import parse
import uuid
import jwt

import logging

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response
from fastapi.security import OAuth2PasswordBearer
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

UNAUTHORIZED = HTTPException(status_code=401, detail="Invalid credentials")


def require_same_origin(request: Request):
    if request.headers.get("origin") != settings.frontend_url.rstrip("/"):
        raise HTTPException(403, "Forbidden")

@router.post("/login")
@limiter.limit("5/minute")
def login(
    request: Request,
    response: Response,
    login_request: schemas.LoginRequest,
    db: Session = Depends(get_db),
):
    owner = (
        db.query(models.Owner)
        .filter(models.Owner.email == login_request.email)
        .first()
    )
    
    valid_password = verify_password(login_request.password, owner.password_hash if owner else DUMMY_HASH) # avoid timing attacks by always calling verify_password, even if owner is None

    if not owner or not valid_password:
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
        
    

    # Create a session for the owner
    auth_session = models.AuthSession(
        owner_id=owner.id,
        session_label=get_device_info(request),
        expires_at=datetime.now(timezone.utc) + timedelta(days=7),
    )

    try:
        # Add the session to the transaction
        db.add(auth_session)
        
        # Write pending inserts so auth_session.id is available
        db.flush()
        
        print(f"Auth session created with ID: {auth_session.id} for owner ID: {owner.id}")
        

        refresh_token = issue_refresh(db, owner.id, auth_session.id)
        
        print(f"Refresh token issued for session ID: {auth_session.id} and owner ID: {owner.id}")


        # Commit both inserts together
        db.commit()
        

    except Exception:
        db.rollback()
        logger.exception("login failed for owner_id=%s", owner.id)   # prints full traceback
        raise HTTPException(status_code=500, detail="Login Failed. Please try again later.")

    set_refresh_cookie(response, refresh_token)

    


    return {
        "access_token": create_access_token(str(owner.id)),
        "token_type": "bearer",
    }


@router.post("/refresh",dependencies=[Depends(require_same_origin)])
@limiter.limit("5/minute")
def refresh(request: Request, response: Response, db: Session = Depends(get_db),
            refresh_token: str | None = Cookie(default=None)):
    if not refresh_token:
        raise UNAUTHORIZED
    row = (db.query(models.RefreshToken)
             .filter(models.RefreshToken.token_hash == hash_secret(refresh_token))
             .with_for_update().first())        # lock row: two tabs can't both rotate it
    if not row:
        raise UNAUTHORIZED
    now = datetime.now(timezone.utc)
    sess = db.get(models.AuthSession, row.session_id)
    GRACE = timedelta(seconds=20)  # allow a few seconds of overlap for double-tab refreshes

    if row.revoked_at is not None:
        if now - as_utc(row.revoked_at) > GRACE:      # real reuse, not a double-tab race
            # REUSE DETECTED: revoke the whole family
            db.query(models.RefreshToken).filter(
                models.RefreshToken.session_id == row.session_id,
                models.RefreshToken.revoked_at.is_(None)).update({"revoked_at": now})
            db.commit()
        raise UNAUTHORIZED
    if row.expires_at < now:
        raise UNAUTHORIZED
    if not sess or sess.revoked_at or as_utc(sess.expires_at) < now:
        raise UNAUTHORIZED
    owner_id = db.query(models.AuthSession.owner_id).filter(
        models.AuthSession.id == row.session_id).scalar()
    row.revoked_at = now
    new_refresh = issue_refresh(db, owner_id, row.session_id)
    db.commit()
    set_refresh_cookie(response, new_refresh)
    return {"access_token": create_access_token(str(owner_id)), "token_type": "bearer"}

@router.post("/logout", status_code=204, dependencies=[Depends(require_same_origin)])
@limiter.limit("5/minute")
def logout(response: Response, db: Session = Depends(get_db),
           refresh_token: str | None = Cookie(default=None)):
    if refresh_token:
        row = db.query(models.RefreshToken).filter(
            models.RefreshToken.token_hash == hash_secret(refresh_token)).first()
        if row:
            db.query(models.RefreshToken).filter(
                models.RefreshToken.session_id == row.session_id,
                models.RefreshToken.revoked_at.is_(None)).update({"revoked_at": datetime.now(timezone.utc)})
            db.query(models.AuthSession).filter(
                models.AuthSession.id == row.session_id).update({"expires_at": datetime.now(timezone.utc())})
            db.commit()
    response.delete_cookie("refresh_token", path="/auth")



def get_current_owner(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
):
    try:
        payload = decode_token(token, expected_type="access")
        owner_id = uuid.UUID(payload["sub"])
    except (jwt.InvalidTokenError, TypeError, ValueError, KeyError):
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired access token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    owner = db.get(models.Owner, owner_id)

    if owner is None:
        raise HTTPException(status_code=401, detail="Owner not found")

    return owner

def set_refresh_cookie(resp: Response, token: str):
    resp.set_cookie("refresh_token", token, max_age=int(auth_settings.refresh_token_days.total_seconds()),
                    httponly=True, secure=True, samesite="strict", path="/auth")
    
def issue_refresh(db, owner_id, session_id) -> str:
    # Generate the refresh token
    jti = uuid.uuid4()
    token = new_refresh_token(str(owner_id), str(jti))

    # Create the refresh token record
    refresh_token = models.RefreshToken(
        session_id=session_id,
        jti=jti,
        token_hash=hash_secret(token),
    )

    db.add(refresh_token)
    return token
def get_device_info(request: Request) -> str:
    user_agent_string = request.headers.get("user-agent")
    if user_agent_string:
        parsed_ua = parse(user_agent_string)
        return f"{parsed_ua.browser.family} {parsed_ua.browser.version_string} on {parsed_ua.os.family} {parsed_ua.os.version_string}"
    return "Unknown Device"

