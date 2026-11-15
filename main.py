from datetime import datetime,timezone
import asyncio

from contextlib import asynccontextmanager
from tasks import cleanup_expired_users
from argon2 import PasswordHasher
from fastapi import FastAPI, Depends, HTTPException, Request
from sqlalchemy.orm import Session
from typing import List
from emailer import send_email
import models, schemas
from database import engine, get_db
from security import generate_verification_code, hash_secret
from config import settings
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from auth import router as auth_router
from owner import router as owners_router
from limiter import limiter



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

models.Base.metadata.create_all(bind=engine)


@app.get("/")
async def main():
    return {"message": "Hello, World!"}
