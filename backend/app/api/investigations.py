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
from app.graph import queries as graph_queries
from app.graph.entity_service import normalize_entity_type
from app.graph.graph_service import _entity_event_stats, _events_for_entity, build_investigation_graph, get_graph_backend
from app.models.constants import INVESTIGATION_STATUSES, SEVERITIES
from app.models.entity import Entity
from app.models.evidence_file import EvidenceFile
from app.models.forensic_event import ForensicEvent
from app.models.investigation import Investigation
from app.models.relationship import Relationship
from app.models.user import User
from app.schemas.evidence import EvidenceFileOut, EvidenceUploadResult
from app.schemas.forensic_event import EventTriageVerifyRequest, ForensicEventDetail, ForensicEventOut
from app.schemas.graph import (
    AttackPathOut,
    EntityDetailOut,
    EntityEventSummary,
    EntityOut,
    InvestigationGraph,
    RelationshipViewOut,
)
from app.schemas.investigation import InvestigationCreate, InvestigationOut, InvestigationUpdate
from app.services.audit_service import record_audit_event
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
            incident_start=inv.incident_start,
            incident_end=inv.incident_end,
            timezone=inv.timezone,
            investigation_question=inv.investigation_question,
            tags=list(inv.tags or []),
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
        incident_start=payload.incident_start,
        incident_end=payload.incident_end,
        timezone=payload.timezone,
        investigation_question=payload.investigation_question,
        tags=list(payload.tags or []),
        status="New",
        risk_level="informational",
    )
    db.add(inv)
    try:
        db.flush()
        record_audit_event(
            db,
            action="investigation.create",
            target_type="investigation",
            target_id=inv.id,
            actor_user=user,
            investigation_id=inv.id,
            details={"case_id": case_id},
        )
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
    backend = get_graph_backend()
    return build_investigation_graph(db, inv.id, backend_name=backend.backend_name)


@router.get("/{investigation_id}/graph/paths", response_model=list[AttackPathOut])
def get_graph_paths(
    source_entity_id: str | None = Query(default=None),
    target_entity_id: str | None = Query(default=None),
    max_depth: int = Query(default=8, ge=1, le=10),
    db: Session = Depends(get_db),
    inv: Investigation = Depends(get_owned_investigation),
):
    if source_entity_id and target_entity_id:
        return graph_queries.find_path(
            db, inv.id, source_entity_id, target_entity_id, max_depth=max_depth
        )
    return graph_queries.find_attack_path(
        db,
        inv.id,
        start_entity_id=source_entity_id,
        target_entity_id=target_entity_id,
        max_depth=max_depth,
    )


def _to_entity_out(db: Session, investigation_id: str, entity: Entity) -> EntityOut:
    event_count, max_sev, max_risk, ev_ids, _ = _entity_event_stats(db, investigation_id, entity)
    return EntityOut(
        id=entity.id,
        investigation_id=entity.investigation_id,
        entity_type=entity.entity_type,
        name=entity.name,
        first_seen=entity.first_seen,
        last_seen=entity.last_seen,
        risk_score=max_risk,
        max_severity=max_sev,
        event_count=event_count,
        source_event_ids=ev_ids,
    )


@router.get("/{investigation_id}/entities", response_model=list[EntityOut])
def list_entities(
    entity_type: str | None = Query(default=None),
    q: str | None = Query(default=None),
    db: Session = Depends(get_db),
    inv: Investigation = Depends(get_owned_investigation),
):
    stmt = select(Entity).where(Entity.investigation_id == inv.id)
    if entity_type:
        try:
            norm = normalize_entity_type(entity_type)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        stmt = stmt.where(Entity.entity_type == norm)
    if q:
        stmt = stmt.where(Entity.name.ilike(f"%{q.strip()}%"))
    entities = list(
        db.execute(stmt.order_by(Entity.risk_score.desc(), Entity.entity_type.asc(), Entity.name.asc())).scalars().all()
    )
    return [_to_entity_out(db, inv.id, e) for e in entities]


@router.get("/{investigation_id}/entities/{entity_id}", response_model=EntityDetailOut)
def get_entity_detail(
    entity_id: str,
    db: Session = Depends(get_db),
    inv: Investigation = Depends(get_owned_investigation),
):
    entity = graph_queries.find_entity(db, inv.id, entity_id=entity_id)
    if entity is None:
        raise HTTPException(status_code=404, detail="Entity not found")

    events = _events_for_entity(db, inv.id, entity)
    neighbor_hits = graph_queries.find_neighbors(db, inv.id, entity.id, direction="both", max_depth=1)

    neighbors_by_id: dict[str, Entity] = {}
    rels_out: list[RelationshipViewOut] = []
    seen_rel_ids: set[str] = set()
    for hit in neighbor_hits:
        neighbors_by_id[hit.entity.id] = hit.entity
        rel = hit.relationship
        if rel.id in seen_rel_ids:
            continue
        seen_rel_ids.add(rel.id)
        src = entity if rel.source_entity_id == entity.id else hit.entity
        tgt = hit.entity if rel.target_entity_id == hit.entity.id else entity
        rels_out.append(
            RelationshipViewOut(
                id=rel.id,
                investigation_id=inv.id,
                relationship_type=rel.relationship_type,
                source_entity_id=src.id,
                source_entity_type=src.entity_type,
                source_entity_name=src.name,
                target_entity_id=tgt.id,
                target_entity_type=tgt.entity_type,
                target_entity_name=tgt.name,
                source_event_id=rel.source_event_id,
                timestamp=rel.timestamp,
                confidence=rel.confidence if rel.confidence is not None else 1.0,
                source=rel.source,
            )
        )

    return EntityDetailOut(
        entity=_to_entity_out(db, inv.id, entity),
        related_events=[
            EntityEventSummary(
                id=ev.id,
                timestamp=ev.timestamp,
                event_type=ev.event_type,
                host=ev.host,
                user=ev.user,
                process_name=ev.process_name,
                parent_process=ev.parent_process,
                command_line=ev.command_line,
                file_path=ev.file_path,
                source_ip=ev.source_ip,
                destination_ip=ev.destination_ip,
                severity=ev.severity,
                risk_score=ev.risk_score,
                source_file=ev.source_file,
                raw_event_id=ev.raw_event_id,
                evidence_file_id=ev.evidence_file_id,
            )
            for ev in events
        ],
        relationships=rels_out,
        neighbors=[_to_entity_out(db, inv.id, n) for n in sorted(neighbors_by_id.values(), key=lambda x: (x.entity_type, x.name.lower()))],
        provenance_files=sorted({ev.source_file for ev in events if ev.source_file}),
    )


@router.get("/{investigation_id}/relationships", response_model=list[RelationshipViewOut])
def list_relationships(
    relationship_type: str | None = Query(default=None),
    entity_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
    inv: Investigation = Depends(get_owned_investigation),
):
    stmt = select(Relationship).where(Relationship.investigation_id == inv.id)
    if relationship_type:
        stmt = stmt.where(Relationship.relationship_type == relationship_type)
    if entity_id:
        stmt = stmt.where(
            or_(Relationship.source_entity_id == entity_id, Relationship.target_entity_id == entity_id)
        )
    rels = list(db.execute(stmt.order_by(Relationship.timestamp.asc(), Relationship.id.asc())).scalars().all())
    entities_by_id = {
        e.id: e for e in db.scalars(select(Entity).where(Entity.investigation_id == inv.id))
    }
    out: list[RelationshipViewOut] = []
    for rel in rels:
        src = entities_by_id.get(rel.source_entity_id)
        tgt = entities_by_id.get(rel.target_entity_id)
        if src is None or tgt is None:
            continue
        out.append(
            RelationshipViewOut(
                id=rel.id,
                investigation_id=inv.id,
                relationship_type=rel.relationship_type,
                source_entity_id=src.id,
                source_entity_type=src.entity_type,
                source_entity_name=src.name,
                target_entity_id=tgt.id,
                target_entity_type=tgt.entity_type,
                target_entity_name=tgt.name,
                source_event_id=rel.source_event_id,
                timestamp=rel.timestamp,
                confidence=rel.confidence if rel.confidence is not None else 1.0,
                source=rel.source,
            )
        )
    return out


@router.post("/{investigation_id}/events/{event_id}/triage-verify", response_model=ForensicEventDetail)
def verify_event_triage(
    event_id: str,
    body: EventTriageVerifyRequest,
    db: Session = Depends(get_db),
    inv: Investigation = Depends(get_owned_investigation),
    user: User = Depends(get_current_user),
):
    ev = db.execute(
        select(ForensicEvent).where(ForensicEvent.id == event_id, ForensicEvent.investigation_id == inv.id)
    ).scalar_one_or_none()
    if ev is None:
        raise HTTPException(status_code=404, detail="Forensic event not found")

    ev.triage_verified = body.triage_verified
    ev.triage_verified_note = body.triage_verified_note
    ev.triage_verified_at = datetime.now(timezone.utc)
    record_audit_event(
        db,
        action="triage.verify",
        target_type="forensic_event",
        target_id=ev.id,
        actor_user=user,
        investigation_id=inv.id,
        details={"triage_verified": body.triage_verified},
    )
    db.commit()
    db.refresh(ev)
    return ev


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
