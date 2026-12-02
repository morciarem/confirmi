import uuid

from pydantic import BaseModel, Field, ConfigDict, EmailStr, field_validator
from datetime import datetime
from typing import List, Optional


class MessageResponse(BaseModel):
    message: str

class OwnerBase(BaseModel):
    name: str = Field(min_length=1, max_length=100, examples=["John Doe"])
    email: EmailStr
    phone: str = Field(max_length=20)

    @field_validator("email", mode="after")
    @classmethod
    def normalize_email(cls, v: str) -> str:
        return v.strip().lower()


class RegisterOwner(OwnerBase):
    password: str = Field(..., example="securepassword", notnull=True, min_length=8, max_length=128)


class OwnerResponse(OwnerBase):
    
    model_config = ConfigDict(from_attributes=True) # enable Pydentic to read data from ORM models (attributes not only dicts)
     
    id: uuid.UUID 
    created_at: datetime

class VerifyRequest(BaseModel):
    email: EmailStr
    verification_code: str = Field(min_length=20, max_length=128)
class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)


class StoreNameRequest(BaseModel):
    name: str = Field(min_length=1, max_length=100)

    @field_validator("name", mode="before")
    @classmethod
    def normalize_name(cls, value: str) -> str:
        if isinstance(value, str):
            value = value.strip()
        return value


class StoreResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str