"""
Research Evaluation & Baseline Comparison API Routes (Phase 4 Module 10).

Provides real experiment execution across the 5 comparison methods, persistent
ExperimentRun listing, and CSV/JSON export without fabricating metrics.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_owned_investigation
from app.api.vector_index import get_embedder
from app.database import get_db
from app.evaluation.runner import BASELINE_METHODS, EvaluationRunner, export_experiments_csv
from app.models.experiment import ExperimentRun
from app.models.investigation import Investigation
from app.models.user import User
from app.schemas.verification import EvaluateRequest, ExperimentRunOut
from app.services.embedding_service import EmbeddingService

router = APIRouter(tags=["evaluation-and-experiments"])


@router.get("/experiments/methods", response_model=list[str])
def list_evaluation_methods(user: User = Depends(get_current_user)):
    return list(BASELINE_METHODS)


@router.post("/investigations/{investigation_id}/evaluate", response_model=list[ExperimentRunOut])
def run_investigation_evaluation(
    body: EvaluateRequest,
    db: Session = Depends(get_db),
    inv: Investigation = Depends(get_owned_investigation),
    user: User = Depends(get_current_user),
    embedder: EmbeddingService = Depends(get_embedder),
):
    runner = EvaluationRunner()
    try:
        rows = runner.run_experiment(
            db,
            inv.id,
            requester_id=user.id,
            query=body.query,
            methods=body.methods,
            ground_truth_event_ids=body.ground_truth_event_ids,
            dataset_name=body.dataset_name,
            embedder=embedder,
            top_k=body.top_k,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return [ExperimentRunOut.model_validate(r) for r in rows]


@router.get("/experiments", response_model=list[ExperimentRunOut])
def list_experiments(
    investigation_id: str | None = Query(default=None),
    experiment_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    stmt = (
        select(ExperimentRun)
        .where(ExperimentRun.owner_id == user.id)
        .order_by(ExperimentRun.created_at.desc())
    )
    if investigation_id:
        stmt = stmt.where(ExperimentRun.investigation_id == investigation_id)
    if experiment_id:
        stmt = stmt.where(ExperimentRun.experiment_id == experiment_id)
    return [ExperimentRunOut.model_validate(r) for r in db.scalars(stmt)]


@router.get("/experiments/export")
def export_experiments(
    format: str = Query(default="csv", pattern="^(csv|json)$"),
    investigation_id: str | None = Query(default=None),
    experiment_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    stmt = (
        select(ExperimentRun)
        .where(ExperimentRun.owner_id == user.id)
        .order_by(ExperimentRun.created_at.desc())
    )
    if investigation_id:
        stmt = stmt.where(ExperimentRun.investigation_id == investigation_id)
    if experiment_id:
        stmt = stmt.where(ExperimentRun.experiment_id == experiment_id)
    rows = list(db.scalars(stmt))

    if format == "csv":
        csv_text = export_experiments_csv(rows)
        return Response(
            content=csv_text,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="trace-experiments.csv"'},
        )
    return [ExperimentRunOut.model_validate(r).model_dump(mode="json") for r in rows]
