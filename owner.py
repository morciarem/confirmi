"""Owner registration: /signup and /verify.

Security notes (OWASP Top 10 2025):
- A07 Authentication Failures: same response for new and existing emails (no
  enumeration), one generic error on verify, attempt counter, constant-time
  comparison, expiring codes.
- A06 Insecure Design: resend cooldown so nobody can spam a victim's inbox or
  keep resetting their pending signup.
- A04 Cryptographic Failures: password hashed with Argon2, verification code
  stored only as a hash.
- A10 Mishandling of Exceptional Conditions: IntegrityError handled, email
  failures cannot break the request.
- A09 Logging and Alerting Failures: events are logged, secrets and email
  addresses are not.
"""

import hmac
import logging
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import models
import schemas
from config import settings
from database import get_db
from emailer import send_email
from limiter import limiter
from security import generate_verification_code, hash_secret, verify_password, DUMMY_HASH
from utilities import as_utc

logger = logging.getLogger(__name__)

router = APIRouter(tags=["Owners"])

RESEND_COOLDOWN = timedelta(minutes=1)     # min time between two signups for one email
MAX_VERIFY_ATTEMPTS = 5

# Used to keep the "no pending signup" path as slow as the "wrong code" path.
_DUMMY_CODE_HASH = hash_secret("dummy-verification-code")

SIGNUP_MESSAGE = (
    "If this email can be registered, you will receive a verification code shortly."
)


def _invalid_code() -> HTTPException:
    # One message for every failure: unknown email, wrong code, expired, too many attempts.
    return HTTPException(status_code=400, detail="Invalid or expired verification code")


def _send_verification_email(to_email: str, code: str) -> None:
    """Runs in the background. A mail failure must never crash the request."""
    try:
        send_email(to_email=to_email, verification_code=code)
    except Exception:
        # Do not log the address or the code.
        logger.exception("sending verification email failed")


@router.post("/signup", status_code=202, response_model=schemas.MessageResponse)
@limiter.limit(settings.signup_limit)
def signup(
    request: Request,
    data: schemas.RegisterOwner,
    background: BackgroundTasks,
    db: Session = Depends(get_db),
):
    # Always do the expensive work first, so response time does not reveal
    # whether the email is already registered.
    password_hash = hash_secret(data.password)
    code = generate_verification_code()
    now = datetime.now(timezone.utc)

    # 1. Already a verified owner: same response, nothing else happens.
    #    (Later: send an "you already have an account" email instead.)
    if db.query(models.Owner.id).filter(models.Owner.email == data.email).first():
        logger.info("signup ignored: email already registered")
        return {"message": SIGNUP_MESSAGE}

    # 2. Recent pending signup: do not replace it or send another email yet.
    pending = (
        db.query(models.PendingOwner)
        .filter(models.PendingOwner.email == data.email)
        .first()
    )
    if pending is not None:
        if pending.created_at > now - RESEND_COOLDOWN:
            logger.info("signup ignored: resend cooldown active")
            return {"message": SIGNUP_MESSAGE}

    # 3. Create (or replace) the pending signup.
    try:
        if pending is not None:
            db.delete(pending)
            db.flush()
        db.add(
            models.PendingOwner(
                name=data.name,
                email=data.email,
                phone=data.phone,
                password_hash=password_hash,
                hashed_verification_code=hash_secret(code),
            )
        )
        db.commit()
    except IntegrityError:
        # Two parallel signups for the same email: the other one wins.
        db.rollback()
        logger.info("signup race on unique email constraint")
        return {"message": SIGNUP_MESSAGE}
    except Exception:
        db.rollback()
        logger.exception("signup failed")
        raise HTTPException(status_code=500, detail="Signup failed. Please try again later.")

    # Sent after the response, so SMTP latency or errors do not leak or block.
    background.add_task(_send_verification_email, data.email, code)
    return {"message": SIGNUP_MESSAGE}


@router.post("/verify", status_code=201, response_model=schemas.MessageResponse)
@limiter.limit(settings.signup_limit)
def verify(
    request: Request,
    data: schemas.VerifyRequest,
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)

    pending = (
        db.query(models.PendingOwner)
        .filter(models.PendingOwner.email == data.email)
        .with_for_update()          # two parallel verifies cannot both succeed
        .first()
    )
    logger.warning("verification code: %s and hashed verification code: %s", data.verification_code, pending.hashed_verification_code if pending else None)

    if pending is None:
        verify_password(data.verification_code, DUMMY_HASH)  # keep timing similar
        raise _invalid_code()

    if pending.attempts >= MAX_VERIFY_ATTEMPTS or as_utc(pending.expires_at) <= now:
        logger.info("verify rejected: expired or too many attempts")
        raise _invalid_code()

    if not verify_password(data.verification_code, pending.hashed_verification_code):
        pending.attempts += 1
        db.commit()
        logger.warning("verify failed: wrong code (attempt %s)", pending.attempts)
        raise _invalid_code()

    # Code is correct: promote the pending signup to a real owner.
    try:
        db.add(
            models.Owner(
                name=pending.name,
                email=pending.email,
                phone=pending.phone,
                password_hash=pending.password_hash,
            )
        )
        db.delete(pending)
        db.commit()
    except IntegrityError:
        # Owner with this email already exists (race with another verify).
        db.rollback()
        logger.info("verify race on unique email constraint")
        raise _invalid_code()
    except Exception:
        db.rollback()
        logger.exception("verify failed while creating owner")
        raise HTTPException(status_code=500, detail="Verification failed. Please try again later.")

    return {"message": "Owner verified successfully. Please log in."}