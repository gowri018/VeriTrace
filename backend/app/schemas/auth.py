from typing import Literal

from pydantic import BaseModel, EmailStr, Field


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)
    # Deprecated / ignored: token lifetime is fixed server-side by ACCESS_TOKEN_EXPIRE_MINUTES.
    remember_me: bool = False


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int  # seconds
    user_email: str
    user_name: str


class CurrentUser(BaseModel):
    id: str
    email: str
    full_name: str
    role: str
    is_active: bool = True

    model_config = {"from_attributes": True}


class UserCreate(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=1, max_length=255)
    password: str = Field(min_length=1, max_length=256)  # strength validated in user_service
    role: Literal["admin", "analyst"] = "analyst"
