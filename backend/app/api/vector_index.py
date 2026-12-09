"""Vector index management endpoints (Phase 2.2). Indexing and status only - no search.

Authorization: every route depends on ``get_owned_investigation``, so only the owner of the
investigation can build, rebuild or inspect its index (others get 404, as for all case data).
"""
import logging
from dataclasses import asdict

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import get_owned_investigation
from app.core.config import get_settings
from app.database import get_db
from app.models.investigation import Investigation
from app.schemas.vector_index import VectorIndexOperationOut, VectorIndexStatusOut
from app.services.embedding_service import EmbeddingError, EmbeddingModelLoadError, EmbeddingService, get_embedding_service
from app.services.vector_index_service import (
    IndexConcurrentModificationError,
    IndexInconsistentError,
    VectorIndexService,
)
from app.services.vector_index_state import derive_index_state, sanitize_issue

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/investigations/{investigation_id}/vector-index", tags=["vector-index"])


def get_vector_index_service() -> VectorIndexService:
    return VectorIndexService()


def get_embedder() -> EmbeddingService:
    """Overridable dependency (tests substitute a locally built model)."""
    return get_embedding_service()


def _run(fn):
    """Maps service errors to HTTP errors. Raw exception text can contain on-disk locations (index file
    names, FAISS/OS errors, local model directories), so it is logged and never sent to the client."""
    try:
        return fn()
    except IndexInconsistentError as exc:
        logger.warning("Vector index inconsistent: %s", exc)
        raise HTTPException(
            status_code=409,
            detail={
                "message": "The vector index is inconsistent with the investigation data.",
                "issues": [sanitize_issue(i) for i in exc.issues],
                "hint": "POST .../vector-index/rebuild to rebuild, or .../build to sync Phase 1 changes",
            },
        )
    except IndexConcurrentModificationError as exc:
        logger.warning("Vector index concurrent modification: %s", exc)
        raise HTTPException(status_code=409, detail={"message": "The index was modified by another request; retry."})
    except EmbeddingModelLoadError as exc:
        logger.error("Embedding model unavailable: %s", exc)
        raise HTTPException(status_code=503, detail={"message": "The embedding model is unavailable."})
    except EmbeddingError as exc:
        logger.error("Embedding failed: %s", exc)
        raise HTTPException(status_code=500, detail={"message": "Embedding failed."})


@router.get("", response_model=VectorIndexStatusOut)
def get_status(
    db: Session = Depends(get_db),
    inv: Investigation = Depends(get_owned_investigation),
    svc: VectorIndexService = Depends(get_vector_index_service),
):
    """Index status. Does not load the embedding model; reports problems instead of raising."""
    status = svc.get_status(db, inv.id, expected_model=get_settings().embedding_model_name)
    state, reason = derive_index_state(status)
    # Explicit field list: never forward ``index_file`` or raw issue messages (both can name on-disk locations).
    data = status.to_dict()
    data.pop("index_file", None)
    data["issues"] = [sanitize_issue(i) for i in status.issues]
    return {**data, "state": state, "state_reason": reason}


@router.post("/build", response_model=VectorIndexOperationOut)
def build(
    db: Session = Depends(get_db),
    inv: Investigation = Depends(get_owned_investigation),
    svc: VectorIndexService = Depends(get_vector_index_service),
    embedder: EmbeddingService = Depends(get_embedder),
):
    """Full build if no index exists, otherwise incremental: only new/changed events are embedded."""
    return asdict(_run(lambda: svc.build_index(db, inv.id, embedder)))


@router.post("/rebuild", response_model=VectorIndexOperationOut)
def rebuild(
    db: Session = Depends(get_db),
    inv: Investigation = Depends(get_owned_investigation),
    svc: VectorIndexService = Depends(get_vector_index_service),
    embedder: EmbeddingService = Depends(get_embedder),
):
    """Discard the index and rebuild from the persisted Phase 1 records (also the fix for model changes/corruption)."""
    return asdict(_run(lambda: svc.rebuild_index(db, inv.id, embedder)))
