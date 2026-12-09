"""Semantic search endpoint (Phase 2.3). Retrieval only: no graph expansion, no LLM, no agents.

POST /api/investigations/{investigation_id}/semantic-search

Status codes (``detail.code`` is the stable machine-readable discriminator):
  200  results, OR an honest empty result (``empty_reason`` explains it)
  401  not authenticated
  403  investigation_access_denied   - the investigation exists but belongs to someone else
  404  investigation_not_found       - no such investigation
  404  vector_index_missing          - the investigation has no vector index yet (POST .../vector-index/build)
  409  vector_index_incompatible     - built with another embedding model/dimension/format version (rebuild)
  409  vector_index_inconsistent     - corrupt/missing file, or Phase 1 data changed since indexing (sync/rebuild)
  422  invalid query / filters
  500  embedding_failed
  503  embedding_unavailable         - the configured embedding model could not be loaded

NOTE: unlike the other case-data routes (which answer 404 for someone else's case so existence can't
be probed), this route distinguishes 403 from 404 by explicit requirement. Investigation ids are
random UUIDv4, so this is not an enumeration risk in practice; to restore the 404-only convention,
map InvestigationAccessDeniedError to the not-found response below.
"""
import logging

from fastapi import APIRouter, Depends, HTTPException
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.api.vector_index import get_embedder
from app.database import get_db
from app.models.user import User
from app.schemas.semantic_search import SemanticQuery, SemanticSearchRequest, SemanticSearchResponse
from app.services.embedding_service import EmbeddingError, EmbeddingModelLoadError, EmbeddingService
from app.services.retrieval.hybrid_retriever import safe_message
from app.services.retrieval.semantic_retriever import InvestigationAccessDeniedError, SemanticRetriever
from app.services.vector_index_state import safe_issue_message
from app.services.vector_index_service import (
    DIMENSION_MISMATCH,
    MISSING_INDEX,
    MODEL_MISMATCH,
    VERSION_INCOMPATIBLE,
    IndexInconsistentError,
    InvestigationNotFoundError,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/investigations/{investigation_id}/semantic-search", tags=["semantic-search"])

_INCOMPATIBLE_CODES = {MODEL_MISMATCH, DIMENSION_MISMATCH, VERSION_INCOMPATIBLE}


def get_semantic_retriever() -> SemanticRetriever:
    return SemanticRetriever()


def _fail(status: int, code: str, message: str, **extra) -> HTTPException:
    return HTTPException(status_code=status, detail={"code": code, "message": message, **extra})


def classify_index_error(exc: IndexInconsistentError) -> tuple[int, str]:
    codes = {i.code for i in exc.issues}
    if MISSING_INDEX in codes:
        return 404, "vector_index_missing"
    if codes & _INCOMPATIBLE_CODES:
        return 409, "vector_index_incompatible"
    return 409, "vector_index_inconsistent"


@router.post("", response_model=SemanticSearchResponse)
def semantic_search(
    investigation_id: str,
    body: SemanticQuery,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    embedder: EmbeddingService = Depends(get_embedder),
    retriever: SemanticRetriever = Depends(get_semantic_retriever),
):
    try:
        request = SemanticSearchRequest(investigation_id=investigation_id, **body.model_dump())
    except ValidationError:  # the body is already valid, so only a malformed id can fail here
        raise _fail(404, "investigation_not_found", "Investigation not found")

    try:
        return retriever.search(db, request, requester_id=user.id, embedder=embedder)
    except InvestigationNotFoundError:
        raise _fail(404, "investigation_not_found", "Investigation not found")
    except InvestigationAccessDeniedError:
        raise _fail(403, "investigation_access_denied", "You do not have access to this investigation")
    except IndexInconsistentError as exc:
        status, code = classify_index_error(exc)
        hint = (
            "Build the index first: POST .../vector-index/build" if code == "vector_index_missing"
            else "Rebuild the index: POST .../vector-index/rebuild" if code == "vector_index_incompatible"
            else "Sync or rebuild the index: POST .../vector-index/build or .../rebuild"
        )
        # Raw issue text can name on-disk locations; log it, return code + fixed message only.
        logger.warning("Vector index unusable for semantic search (investigation_id=%s): %s", investigation_id, exc)
        raise _fail(status, code, safe_message(code), issues=[
            {"code": i.code, "message": safe_issue_message(i.code), "document_ids": list(i.document_ids)} for i in exc.issues
        ], hint=hint)
    except EmbeddingModelLoadError as exc:
        logger.error("Embedding model unavailable (investigation_id=%s): %s", investigation_id, exc)
        raise _fail(503, "embedding_unavailable", safe_message("embedding_unavailable"))
    except EmbeddingError as exc:
        logger.error("Query embedding failed (investigation_id=%s): %s", investigation_id, exc)
        raise _fail(500, "embedding_failed", safe_message("embedding_failed"))
