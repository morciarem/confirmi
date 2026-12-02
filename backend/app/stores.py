from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

import app.models as models
import app.schemas as schemas
from app.auth import get_current_owner
from app.database import get_db

router = APIRouter(prefix="/stores", tags=["Stores"])
bearer = HTTPBearer(auto_error=False)


def require_store_owner(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> models.Owner | JSONResponse:
    try:
        return get_current_owner(creds, db)
    except HTTPException as exc:
        if exc.status_code != 401:
            raise
        return JSONResponse(
            status_code=401,
            content={
                "error": "UNAUTHORIZED",
                "message": "Authentication required",
            },
            headers=exc.headers,
        )


@router.post("", status_code=201, response_model=schemas.StoreResponse)
def create_store(
    data: schemas.StoreNameRequest,
    owner: models.Owner | JSONResponse = Depends(require_store_owner),
    db: Session = Depends(get_db),
):
    if isinstance(owner, JSONResponse):
        return owner

    store = models.Store(owner_id=owner.id, name=data.name)
    db.add(store)
    db.commit()
    db.refresh(store)
    return store


@router.get("", response_model=list[schemas.StoreResponse])
def fetch_stores(
    owner: models.Owner | JSONResponse = Depends(require_store_owner),
    db: Session = Depends(get_db),
):
    if isinstance(owner, JSONResponse):
        return owner

    return (
        db.query(models.Store)
        .filter(models.Store.owner_id == owner.id)
        .order_by(models.Store.created_at, models.Store.id)
        .all()
    )


@router.patch("/{store_id}", response_model=schemas.StoreResponse)
def update_store(
    store_id: UUID,
    data: schemas.StoreNameRequest,
    owner: models.Owner | JSONResponse = Depends(require_store_owner),
    db: Session = Depends(get_db),
):
    if isinstance(owner, JSONResponse):
        return owner

    store = (
        db.query(models.Store)
        .filter(models.Store.id == store_id, models.Store.owner_id == owner.id)
        .first()
    )
    if store is None:
        raise HTTPException(status_code=404, detail="Store not found")

    store.name = data.name
    db.commit()
    db.refresh(store)
    return store


@router.delete("/{store_id}", status_code=204)
def delete_store(
    store_id: UUID,
    owner: models.Owner | JSONResponse = Depends(require_store_owner),
    db: Session = Depends(get_db),
):
    if isinstance(owner, JSONResponse):
        return owner

    store = (
        db.query(models.Store)
        .filter(models.Store.id == store_id, models.Store.owner_id == owner.id)
        .first()
    )
    if store is None:
        raise HTTPException(status_code=404, detail="Store not found")

    db.delete(store)
    db.commit()
