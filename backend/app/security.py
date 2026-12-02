import hashlib, secrets, uuid
from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from app.config import auth_settings

ph = PasswordHasher()
DUMMY_HASH = ph.hash("not-a-real-password")

def hash_secret(plain: str) -> str:
    return ph.hash(plain)

def new_refresh_token() -> str:
    return secrets.token_urlsafe(48)          # opaque, no JWT

def create_access_token(owner_id, session_id) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {"sub": str(owner_id), "sid": str(session_id), "type": "access",
         "iat": now, "exp": now + auth_settings.access_token_minutes},
        auth_settings.secret_key, algorithm=auth_settings.algorithm)

# generate a random verification code for pending owners
def generate_verification_code() -> str:
    return secrets.token_urlsafe(16)


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return ph.verify(hashed, plain)
    except (VerificationError, InvalidHashError):
        return False
    

def decode_token(token: str, expected_type: str) -> dict:
    payload = jwt.decode(
        token,
        auth_settings.secret_key,
        algorithms=[auth_settings.algorithm],                      # pinned, never read from the token
        options={"require": ["exp", "sub", "sid", "type"]},
    )
    if payload["type"] != expected_type:
        raise jwt.InvalidTokenError("wrong token type")
    return payload

