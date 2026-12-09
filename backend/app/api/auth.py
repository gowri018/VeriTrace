import logging

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_admin
from app.core.config import get_settings
from app.core.security import create_access_token
from app.database import get_db
from app.models.user import User
from app.schemas.auth import CurrentUser, LoginRequest, TokenResponse, UserCreate
from app.services import user_service

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    user = user_service.authenticate_user(db, payload.email, payload.password)
    if user is None:
        logger.warning("Failed login attempt")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    minutes = get_settings().access_token_expire_minutes
    token = create_access_token(subject=user.id, expires_minutes=minutes)
    return TokenResponse(
        access_token=token, expires_in=minutes * 60, user_email=user.email, user_name=user.full_name
    )


@router.get("/me", response_model=CurrentUser)
def read_current_user(current_user: User = Depends(get_current_user)):
    return current_user


@router.post("/users", response_model=CurrentUser, status_code=status.HTTP_201_CREATED)
def create_user(payload: UserCreate, db: Session = Depends(get_db), _admin: User = Depends(require_admin)):
    """Admin-only account provisioning (there is deliberately no public sign-up)."""
    try:
        return user_service.create_user(
            db, email=payload.email, full_name=payload.full_name, password=payload.password, role=payload.role
        )
    except user_service.UserAlreadyExistsError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except user_service.InvalidUserDataError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
