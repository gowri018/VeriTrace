"""Persistent audit trail service for user and system forensic actions."""
from __future__ import annotations

import logging
from typing import Any

from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog
from app.models.user import User

logger = logging.getLogger(__name__)


def record_audit_event(
    db: Session,
    *,
    action: str,
    target_type: str,
    target_id: str | None = None,
    actor_user: User | None = None,
    investigation_id: str | None = None,
    outcome: str = "success",
    details: dict[str, Any] | None = None,
    commit: bool = False,
) -> AuditLog | None:
    """Append an audit log row without exposing raw evidence contents or secrets."""
    try:
        entry = AuditLog(
            actor_user_id=actor_user.id if actor_user else None,
            actor_email=actor_user.email if actor_user else None,
            investigation_id=investigation_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            outcome=outcome,
            details=details or {},
        )
        db.add(entry)
        if commit:
            db.commit()
            db.refresh(entry)
        else:
            db.flush()
        return entry
    except Exception:  # noqa: BLE001 - audit failure must be logged but never mask critical data cleanup
        logger.exception("Failed to write audit event action=%s target=%s", action, target_type)
        return None
