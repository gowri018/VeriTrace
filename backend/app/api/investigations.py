import os
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, File, HTTPException, Query, Response, UploadFile
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.sql import Select

from app.api.deps import get_current_user, get_owned_investigation
from app.core.config import get_settings
from app.database import get_db
from app.graph.graph_service import build_investigation_graph
from app.models.constants import INVESTIGATION_STATUSES, SEVERITIES
from app.models.evidence_file import EvidenceFile
from app.models.forensic_event import ForensicEvent
from app.models.investigation import Investigation
from app.models.user import User
from app.schemas.evidence import EvidenceFileOut, EvidenceUploadResult
from app.schemas.forensic_event import ForensicEventDetail, ForensicEventOut
from app.schemas.graph import InvestigationGraph
from app.schemas.investigation import InvestigationCreate, InvestigationOut, InvestigationUpdate
from app.services.evidence_service import EvidenceValidationError, ingest_evidence_file

router = APIRouter(prefix="/investigations", tags=["investigations"])

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
_EDITABLE_STATUSES = tuple(s for s in INVESTIGATION_STATUSES if s != "Archived")
MAX_PAGE_SIZE = 1000
DEFAULT_PAGE_SIZE = 200


def _serialize(db: Session, investigations: list[Investigation]) -> list[InvestigationOut]:
    """Builds API objects with evidence/event counts via two grouped queries (no N+1)."""
    ids = [inv.id for inv in investigations]
    evidence_counts: dict[str, int] = {}
    event_counts: dict[str, int] = {}
    if ids:
        evidence_counts = dict(
            db.execute(
                select(EvidenceFile.investigation_id, func.count(EvidenceFile.id))
                .where(EvidenceFile.investigation_id.in_(ids))
                .group_by(EvidenceFile.investigation_id)
            ).all()
        )
        event_counts = dict(
            db.execute(
                select(ForensicEvent.investigation_id, func.count(ForensicEvent.id))
                .where(ForensicEvent.investigation_id.in_(ids))
                .group_by(ForensicEvent.investigation_id)
            ).all()
        )
    return [
        InvestigationOut(
            id=inv.id,
            case_id=inv.case_id,
            case_name=inv.case_name,
            host=inv.host,
            analyst=inv.analyst,
            description=inv.description,
            status=inv.status,
            risk_level=inv.risk_level,
            evidence_count=evidence_counts.get(inv.id, 0),
            event_count=event_counts.get(inv.id, 0),
            created_at=inv.created_at,
            updated_at=inv.updated_at,
        )
        for inv in investigations
    ]


@router.get("", response_model=list[InvestigationOut])
def list_investigations(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """Only the caller's own investigations."""
    investigations = (
        db.execute(
            select(Investigation).where(Investigation.owner_id == user.id).order_by(Investigation.updated_at.desc())
        )
        .scalars()
        .all()
    )
    return _serialize(db, list(investigations))


@router.post("", response_model=InvestigationOut, status_code=201)
def create_investigation(
    payload: InvestigationCreate, db: Session = Depends(get_db), user: User = Depends(get_current_user)
):
    case_id = payload.case_id or f"CASE-{datetime.now(timezone.utc).year}-{uuid.uuid4().hex[:6].upper()}"
    exists = db.execute(
        select(Investigation.id).where(Investigation.owner_id == user.id, Investigation.case_id == case_id)
    ).first()
    if exists:
        raise HTTPException(status_code=409, detail="An investigation with this case_id already exists")

    inv = Investigation(
        owner_id=user.id,
        case_id=case_id,
        case_name=payload.case_name,
        host=payload.host,
        analyst=payload.analyst,
        description=payload.description,
        status="New",
        risk_level="informational",
    )
    db.add(inv)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="An investigation with this case_id already exists") from exc
    db.refresh(inv)
    return _serialize(db, [inv])[0]


@router.get("/{investigation_id}", response_model=InvestigationOut)
def get_investigation(db: Session = Depends(get_db), inv: Investigation = Depends(get_owned_investigation)):
    return _serialize(db, [inv])[0]


@router.patch("/{investigation_id}", response_model=InvestigationOut)
def update_investigation(
    payload: InvestigationUpdate,
    db: Session = Depends(get_db),
    inv: Investigation = Depends(get_owned_investigation),
):
    """Partial update (Update in the Create/Read/Update/Archive lifecycle).
    Only fields explicitly present in the request body are changed. Archived
    investigations are immutable other than through their own history; use
    the dedicated archive endpoint (not this one) to archive a case."""
    if inv.status == "Archived":
        raise HTTPException(status_code=409, detail="Archived investigations cannot be modified")

    changes = payload.model_dump(exclude_unset=True)
    if "status" in changes:
        if changes["status"] not in _EDITABLE_STATUSES:
            raise HTTPException(
                status_code=422,
                detail=f"status must be one of: {', '.join(_EDITABLE_STATUSES)} (use POST .../archive to archive)",
            )
    for field, value in changes.items():
        setattr(inv, field, value)

    db.commit()
    db.refresh(inv)
    return _serialize(db, [inv])[0]


@router.post("/{investigation_id}/archive", response_model=InvestigationOut)
def archive_investigation(db: Session = Depends(get_db), inv: Investigation = Depends(get_owned_investigation)):
    """Archive: the terminal state of the investigation lifecycle. Idempotent -
    archiving an already-archived investigation simply returns it unchanged."""
    if inv.status != "Archived":
        inv.status = "Archived"
        db.commit()
        db.refresh(inv)
    return _serialize(db, [inv])[0]


def _events_base_query(investigation_id: str) -> Select:
    return select(ForensicEvent).where(ForensicEvent.investigation_id == investigation_id)


def _apply_event_filters(
    stmt: Select,
    *,
    start_date: datetime | None,
    end_date: datetime | None,
    severity: list[str] | None,
    event_type: str | None,
    host: str | None,
    user: str | None,
    q: str | None,
) -> Select:
    """Shared filtering for /events and /timeline: date range, severity,
    event type, host, user, and a free-text search term across the fields an
    analyst is most likely to search (spec: "backend filtering/search for
    date range, severity, event type, host, user, search terms")."""
    if start_date is not None:
        stmt = stmt.where(ForensicEvent.timestamp >= start_date)
    if end_date is not None:
        stmt = stmt.where(ForensicEvent.timestamp <= end_date)
    if severity:
        invalid = [s for s in severity if s not in SEVERITIES]
        if invalid:
            raise HTTPException(status_code=422, detail=f"Invalid severity value(s): {', '.join(invalid)}")
        stmt = stmt.where(ForensicEvent.severity.in_(severity))
    if event_type:
        stmt = stmt.where(ForensicEvent.event_type.ilike(f"%{event_type}%"))
    if host:
        stmt = stmt.where(ForensicEvent.host.ilike(f"%{host}%"))
    if user:
        stmt = stmt.where(ForensicEvent.user.ilike(f"%{user}%"))
    if q:
        like = f"%{q}%"
        stmt = stmt.where(
            or_(
                ForensicEvent.command_line.ilike(like),
                ForensicEvent.file_path.ilike(like),
                ForensicEvent.process_name.ilike(like),
                ForensicEvent.parent_process.ilike(like),
                ForensicEvent.event_type.ilike(like),
                ForensicEvent.host.ilike(like),
                ForensicEvent.user.ilike(like),
                ForensicEvent.source_ip.ilike(like),
                ForensicEvent.destination_ip.ilike(like),
                ForensicEvent.event_id.ilike(like),
                ForensicEvent.provider.ilike(like),
                ForensicEvent.log_source.ilike(like),
            )
        )
    return stmt


def _paginated_events(
    db: Session,
    response: Response,
    investigation_id: str,
    *,
    start_date: datetime | None,
    end_date: datetime | None,
    severity: list[str] | None,
    event_type: str | None,
    host: str | None,
    user: str | None,
    q: str | None,
    limit: int,
    offset: int,
) -> list[ForensicEvent]:
    """Runs the filtered query, paginates it, and reports total/limit/offset
    via response headers so the response body stays a plain event array
    (the existing/stable API contract) while still supporting pagination
    over potentially large result sets."""
    stmt = _apply_event_filters(
        _events_base_query(investigation_id),
        start_date=start_date,
        end_date=end_date,
        severity=severity,
        event_type=event_type,
        host=host,
        user=user,
        q=q,
    )
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    # Secondary sort key (id) makes ordering total/deterministic even when
    # two events share the exact same timestamp - without it, SQL gives no
    # guarantee about tie order, so a page boundary could split or reorder
    # tied events differently between two otherwise-identical requests.
    events = list(
        db.execute(
            stmt.order_by(ForensicEvent.timestamp.asc(), ForensicEvent.id.asc()).limit(limit).offset(offset)
        ).scalars().all()
    )
    response.headers["X-Total-Count"] = str(total)
    response.headers["X-Limit"] = str(limit)
    response.headers["X-Offset"] = str(offset)
    return events


@router.get("/{investigation_id}/events", response_model=list[ForensicEventOut])
def list_events(
    response: Response,
    db: Session = Depends(get_db),
    inv: Investigation = Depends(get_owned_investigation),
    start_date: datetime | None = Query(default=None, description="ISO 8601; inclusive lower bound on event timestamp"),
    end_date: datetime | None = Query(default=None, description="ISO 8601; inclusive upper bound on event timestamp"),
    severity: list[str] | None = Query(default=None, description="Repeatable, e.g. ?severity=high&severity=critical"),
    event_type: str | None = Query(default=None, description="Substring match"),
    host: str | None = Query(default=None, description="Substring match"),
    user: str | None = Query(default=None, description="Substring match"),
    q: str | None = Query(default=None, description="Free-text search across process/command/path/network/host/user fields"),
    limit: int = Query(default=DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
    offset: int = Query(default=0, ge=0),
):
    return _paginated_events(
        db, response, inv.id,
        start_date=start_date, end_date=end_date, severity=severity,
        event_type=event_type, host=host, user=user, q=q, limit=limit, offset=offset,
    )


@router.get("/{investigation_id}/events/{event_id}", response_model=ForensicEventDetail)
def get_event_detail(event_id: str, db: Session = Depends(get_db), inv: Investigation = Depends(get_owned_investigation)):
    event = db.execute(
        select(ForensicEvent).where(ForensicEvent.investigation_id == inv.id, ForensicEvent.id == event_id)
    ).scalar_one_or_none()
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")
    return event


@router.get("/{investigation_id}/timeline", response_model=list[ForensicEventOut])
def get_timeline(
    response: Response,
    db: Session = Depends(get_db),
    inv: Investigation = Depends(get_owned_investigation),
    start_date: datetime | None = Query(default=None, description="ISO 8601; inclusive lower bound on event timestamp"),
    end_date: datetime | None = Query(default=None, description="ISO 8601; inclusive upper bound on event timestamp"),
    severity: list[str] | None = Query(default=None, description="Repeatable, e.g. ?severity=high&severity=critical"),
    event_type: str | None = Query(default=None, description="Substring match"),
    host: str | None = Query(default=None, description="Substring match"),
    user: str | None = Query(default=None, description="Substring match"),
    q: str | None = Query(default=None, description="Free-text search across process/command/path/network/host/user fields"),
    limit: int = Query(default=DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
    offset: int = Query(default=0, ge=0),
):
    """Same normalized events as /events, sorted chronologically, with the
    same filtering/pagination - kept as a distinct endpoint so the frontend
    Timeline view has a stable, purpose-named contract."""
    return _paginated_events(
        db, response, inv.id,
        start_date=start_date, end_date=end_date, severity=severity,
        event_type=event_type, host=host, user=user, q=q, limit=limit, offset=offset,
    )


@router.get("/{investigation_id}/graph", response_model=InvestigationGraph)
def get_graph(db: Session = Depends(get_db), inv: Investigation = Depends(get_owned_investigation)):
    return build_investigation_graph(db, inv.id)


@router.get("/{investigation_id}/evidence", response_model=list[EvidenceFileOut])
def list_evidence(db: Session = Depends(get_db), inv: Investigation = Depends(get_owned_investigation)):
    return list(
        db.execute(
            select(EvidenceFile).where(EvidenceFile.investigation_id == inv.id).order_by(EvidenceFile.uploaded_at.desc())
        )
        .scalars()
        .all()
    )


@router.post("/{investigation_id}/evidence/upload", response_model=EvidenceUploadResult)
async def upload_evidence(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    inv: Investigation = Depends(get_owned_investigation),
    user: User = Depends(get_current_user),
):
    settings = get_settings()
    # Bounded read: never buffer more than limit+1 bytes of an oversized upload.
    raw_bytes = await file.read(settings.max_upload_size_bytes + 1)
    if len(raw_bytes) > settings.max_upload_size_bytes:
        raise HTTPException(status_code=413, detail=f"File exceeds max upload size of {settings.max_upload_size_mb}MB")

    filename = os.path.basename((file.filename or "upload").replace("\\", "/"))[:500] or "upload"
    try:
        evidence_file, events_created, warnings = ingest_evidence_file(
            db, inv.id, filename, raw_bytes, uploaded_by_id=user.id, content_type=file.content_type
        )
    except EvidenceValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    _recompute_investigation_risk(db, inv.id)
    return EvidenceUploadResult(evidence_file=evidence_file, events_created=events_created, warnings=warnings)


def _recompute_investigation_risk(db: Session, investigation_id: str) -> None:
    """Derives investigation-level risk_level from the highest event severity
    seen so far, and bumps status out of 'New' once real evidence exists."""
    severities = db.execute(
        select(ForensicEvent.severity).where(ForensicEvent.investigation_id == investigation_id).distinct()
    ).scalars().all()
    inv = db.get(Investigation, investigation_id)
    if not inv:
        return
    if severities:
        inv.risk_level = max(severities, key=lambda s: _SEVERITY_RANK.get(s, 0))
        if inv.status == "New":
            inv.status = "Investigating"
    db.commit()
