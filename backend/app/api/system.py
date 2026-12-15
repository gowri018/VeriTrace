"""
Operational Health, System Capabilities & Audit Trail API Routes.
"""
from __future__ import annotations

import os
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import get_settings
from app.database import get_db
from app.graph.graph_service import get_graph_backend
from app.llm.provider import get_llm_provider
from app.models.audit_log import AuditLog
from app.models.investigation import Investigation
from app.models.user import User
from app.parsers.parser_factory import PARSER_CAPABILITIES, PARSER_VERSION
from app.schemas.system import AuditLogOut, HealthStatusOut, ParserCapabilityOut, SystemCapabilitiesOut

router = APIRouter(tags=["system-and-audit"])


def _check_dir_writable(path: Path) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
        return os.access(path, os.W_OK)
    except OSError:
        return False


def compute_readiness(db: Session) -> HealthStatusOut:
    settings = get_settings()
    db_status = "ok"
    try:
        db.execute(text("SELECT 1"))
    except Exception:  # noqa: BLE001
        db_status = "error"

    up_ok = _check_dir_writable(settings.upload_path)
    vec_ok = _check_dir_writable(settings.vector_index_path)
    overall = "ready" if (db_status == "ok" and up_ok and vec_ok) else "degraded"
    return HealthStatusOut(
        status=overall,
        database=db_status,
        upload_dir_writable=up_ok,
        vector_index_dir_writable=vec_ok,
        environment=settings.environment,
    )


def get_graph_backend_name() -> str:
    gb = get_graph_backend()
    return str(getattr(gb, "backend_name", type(gb).__name__))


@router.get("/system/capabilities", response_model=SystemCapabilitiesOut)
def get_system_capabilities(user: User = Depends(get_current_user)):
    settings = get_settings()
    llm = get_llm_provider(settings)
    return SystemCapabilitiesOut(
        environment=settings.environment,
        parser_version=PARSER_VERSION,
        parsers=[ParserCapabilityOut(**p) for p in PARSER_CAPABILITIES],
        max_upload_size_mb=settings.max_upload_size_mb,
        graph_backend=get_graph_backend_name(),
        embedding_model=settings.embedding_model_name,
        llm_provider=llm.config.provider,
        llm_mode=llm.config.mode,
        verifier_engine="z3-solver (symbolic boolean constraints)",
        rate_limit_per_minute=settings.rate_limit_per_minute,
        integrity_notice=(
            "SHA-256 proves byte identity since acquisition, not upstream authenticity. "
            "Z3 verification checks whether structured claims satisfy implemented rules and persisted evidence; "
            "it does not prove an entire attack occurred."
        ),
    )


@router.get("/audit", response_model=list[AuditLogOut])
def list_audit_logs(
    investigation_id: str | None = Query(default=None),
    action: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    stmt = select(AuditLog)
    if investigation_id:
        inv = db.get(Investigation, investigation_id)
        if inv is None or (inv.owner_id != user.id and user.role != "admin"):
            raise HTTPException(status_code=404, detail="Investigation not found")
        stmt = stmt.where(AuditLog.investigation_id == investigation_id)
    elif user.role != "admin":
        own_inv_ids = select(Investigation.id).where(Investigation.owner_id == user.id)
        stmt = stmt.where(
            (AuditLog.actor_user_id == user.id) | (AuditLog.investigation_id.in_(own_inv_ids))
        )

    if action:
        stmt = stmt.where(AuditLog.action == action)

    rows = list(db.scalars(stmt.order_by(AuditLog.created_at.desc()).limit(limit)))
    return [AuditLogOut.model_validate(r) for r in rows]
