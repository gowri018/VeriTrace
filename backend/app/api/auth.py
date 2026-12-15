import logging

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_admin
from app.core.config import get_settings
from app.core.security import create_access_token
from app.database import get_db
from app.models.user import User
from app.schemas.auth import CurrentUser, LoginRequest, TokenResponse, UserCreate
from app.services import user_service
from app.services.audit_service import record_audit_event

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    user = user_service.authenticate_user(db, payload.email, payload.password)
    if user is None:
        logger.warning("Failed login attempt")
        record_audit_event(
            db,
            action="auth.login",
            target_type="user",
            outcome="failed",
            details={"email": payload.email},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    record_audit_event(
        db,
        action="auth.login",
        target_type="user",
        target_id=user.id,
        actor_user=user,
        outcome="success",
        commit=True,
    )
    minutes = get_settings().access_token_expire_minutes
    token = create_access_token(subject=user.id, expires_minutes=minutes)
    return TokenResponse(
        access_token=token, expires_in=minutes * 60, user_email=user.email, user_name=user.full_name
    )


@router.get("/me", response_model=CurrentUser)
def read_current_user(current_user: User = Depends(get_current_user)):
    return current_user


@router.get("/users", response_model=list[CurrentUser])
def list_assignable_users(db: Session = Depends(get_db), _user: User = Depends(get_current_user)):
    """Lists registered analysts/admins so investigators can assign cases cleanly."""
    return list(db.scalars(select(User).order_by(User.full_name.asc())))


@router.post("/users", response_model=CurrentUser, status_code=status.HTTP_201_CREATED)
def create_user(payload: UserCreate, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    """Admin-only account provisioning (there is deliberately no public sign-up)."""
    try:
        created = user_service.create_user(
            db, email=payload.email, full_name=payload.full_name, password=payload.password, role=payload.role
        )
        record_audit_event(
            db,
            action="auth.create_user",
            target_type="user",
            target_id=created.id,
            actor_user=admin,
            details={"created_role": created.role},
            commit=True,
        )
        return created
    except user_service.UserAlreadyExistsError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except user_service.InvalidUserDataError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
