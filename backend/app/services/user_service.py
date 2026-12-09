"""User creation and authentication logic (no HTTP concerns)."""
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.security import (
    hash_password,
    validate_password_strength,
    verify_against_dummy,
    verify_password,
)
from app.db_types import utcnow
from app.models.constants import USER_ROLES
from app.models.user import User


class UserServiceError(Exception):
    """Base class; messages are safe to show to API clients."""


class UserAlreadyExistsError(UserServiceError):
    pass


class InvalidUserDataError(UserServiceError):
    pass


def normalize_email(email: str) -> str:
    return email.strip().lower()


def get_user_by_email(db: Session, email: str) -> User | None:
    return db.execute(select(User).where(User.email == normalize_email(email))).scalar_one_or_none()


def create_user(db: Session, *, email: str, full_name: str, password: str, role: str = "analyst") -> User:
    if role not in USER_ROLES:
        raise InvalidUserDataError(f"Role must be one of: {', '.join(USER_ROLES)}")
    if not full_name.strip():
        raise InvalidUserDataError("Full name is required")
    try:
        validate_password_strength(password)
    except ValueError as exc:
        raise InvalidUserDataError(str(exc)) from exc

    email = normalize_email(email)
    if get_user_by_email(db, email) is not None:
        raise UserAlreadyExistsError("A user with this email already exists")

    user = User(email=email, full_name=full_name.strip(), hashed_password=hash_password(password), role=role)
    db.add(user)
    try:
        db.commit()
    except IntegrityError as exc:  # concurrent insert of the same email
        db.rollback()
        raise UserAlreadyExistsError("A user with this email already exists") from exc
    db.refresh(user)
    return user


def authenticate_user(db: Session, email: str, password: str) -> User | None:
    """Returns the user on success. Unknown user / wrong password / inactive
    account are indistinguishable to the caller."""
    user = get_user_by_email(db, email)
    if user is None:
        verify_against_dummy(password)
        return None
    if not verify_password(password, user.hashed_password) or not user.is_active:
        return None
    user.last_login_at = utcnow()
    db.commit()
    return user
