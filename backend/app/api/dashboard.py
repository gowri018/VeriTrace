from collections import defaultdict

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.database import get_db
from app.models.evidence_file import EvidenceFile
from app.models.finding import Finding
from app.models.forensic_event import ForensicEvent
from app.models.investigation import Investigation
from app.models.user import User
from app.schemas.dashboard import ActivityPoint, DashboardSummary, SeverityDistribution

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/summary", response_model=DashboardSummary)
def get_dashboard_summary(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """Aggregates ONLY the caller's own investigations."""
    own_ids = select(Investigation.id).where(Investigation.owner_id == user.id)

    statuses = db.execute(select(Investigation.status).where(Investigation.owner_id == user.id)).scalars().all()
    events = db.execute(
        select(ForensicEvent.severity, ForensicEvent.timestamp).where(ForensicEvent.investigation_id.in_(own_ids))
    ).all()
    evidence_items = db.execute(
        select(func.count(EvidenceFile.id)).where(EvidenceFile.investigation_id.in_(own_ids))
    ).scalar_one()
    failed_evidence_files = db.execute(
        select(func.count(EvidenceFile.id)).where(
            EvidenceFile.investigation_id.in_(own_ids),
            EvidenceFile.parse_status == "failed",
        )
    ).scalar_one()
    unresolved_findings = db.execute(
        select(func.count(Finding.id)).where(
            Finding.investigation_id.in_(own_ids),
            Finding.analyst_disposition == "UNREVIEWED",
        )
    ).scalar_one()

    active_investigations = sum(1 for s in statuses if s in ("New", "Investigating"))
    suspicious_events = sum(1 for sev, _ in events if sev in ("medium", "high", "critical"))
    critical_findings = sum(1 for sev, _ in events if sev == "critical")

    dist = SeverityDistribution()
    by_day: dict[str, int] = defaultdict(int)
    for severity, ts in events:
        if hasattr(dist, severity):
            setattr(dist, severity, getattr(dist, severity) + 1)
        if ts:
            by_day[ts.strftime("%Y-%m-%d")] += 1
    activity = [ActivityPoint(date=d, event_count=c) for d, c in sorted(by_day.items())]

    return DashboardSummary(
        active_investigations=active_investigations,
        evidence_items=evidence_items,
        failed_evidence_files=failed_evidence_files,
        suspicious_events=suspicious_events,
        critical_findings=critical_findings,
        unresolved_findings=unresolved_findings,
        severity_distribution=dist,
        activity=activity,
    )
