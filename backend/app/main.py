from datetime import datetime,timezone
import asyncio

from contextlib import asynccontextmanager
from app.tasks import cleanup_expired_users
from argon2 import PasswordHasher
from fastapi import FastAPI, Depends, HTTPException, Request
from sqlalchemy.orm import Session
from typing import List
from app.emailer import send_email
import app.models as models, app.schemas as schemas
from app.database import engine, get_db
from app.security import generate_verification_code, hash_secret
from app.config import settings
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from app.auth import router as auth_router
from app.owner import router as owners_router
from app.stores import router as stores_router
from app.limiter import limiter



@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: launch the cleanup task.
    task = asyncio.create_task(cleanup_expired_users())

    yield

    # Shutdown: stop the cleanup task gracefully.
    task.cancel()

    try:
        await task
    except asyncio.CancelledError:
        pass


app = FastAPI(lifespan=lifespan)


app.state.limiter = limiter
app.add_exception_handler(
    RateLimitExceeded,
    _rate_limit_exceeded_handler,
)

app.include_router(auth_router)
app.include_router(owners_router)
app.include_router(stores_router)

models.Base.metadata.create_all(bind=engine)


@app.get("/")
async def main():
    return {"message": "Hello, World!"}
