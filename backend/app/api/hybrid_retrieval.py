"""Hybrid GraphRAG retrieval endpoint (Phase 2.4). Retrieval only: no LLM, no agents, no generated answer.

POST /api/investigations/{investigation_id}/hybrid-retrieval  ->  StructuredForensicContext

Status codes (``detail.code`` is the stable machine-readable discriminator):
  200  a context. If one leg was unavailable the context is still returned with
       ``retrieval_metadata.degraded = true`` and the leg's ``status``/``reason`` (e.g. a missing vector
       index degrades to graph-only). An empty ``hybrid_results`` carries ``retrieval_metadata.empty_reason``.
  401  not authenticated
  403  investigation_access_denied    - the investigation exists but belongs to someone else
  404  investigation_not_found
  409  retrieval_unavailable          - NEITHER leg could search (e.g. nothing ingested, no vector index)
  422  invalid query / filters
  500  isolation_violation            - an assembled context referenced records outside the investigation
                                        (nothing is returned); embedding_failed never reaches here (it
                                        degrades the semantic leg)
Like the semantic-search route, 403 and 404 are distinguished by explicit requirement; investigation ids
are random UUIDv4 so this is not an enumeration risk in practice.
"""
import logging

from fastapi import APIRouter, Depends, HTTPException
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.api.vector_index import get_embedder
from app.database import get_db
from app.models.user import User
from app.schemas.hybrid_retrieval import HybridQuery, HybridRetrievalRequest, StructuredForensicContext
from app.services.embedding_service import EmbeddingService
from app.services.retrieval.hybrid_retriever import (
    HybridRetrievalUnavailableError,
    HybridRetriever,
    InvestigationAccessDeniedError,
    InvestigationNotFoundError,
    IsolationViolationError,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/investigations/{investigation_id}/hybrid-retrieval", tags=["hybrid-retrieval"])


def get_hybrid_retriever() -> HybridRetriever:
    return HybridRetriever()


def _fail(status: int, code: str, message: str, **extra) -> HTTPException:
    return HTTPException(status_code=status, detail={"code": code, "message": message, **extra})


@router.post("", response_model=StructuredForensicContext)
def hybrid_retrieval(
    investigation_id: str,
    body: HybridQuery,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    embedder: EmbeddingService = Depends(get_embedder),
    retriever: HybridRetriever = Depends(get_hybrid_retriever),
):
    try:
        request = HybridRetrievalRequest(investigation_id=investigation_id, **body.model_dump())
    except ValidationError:  # the body is already valid, so only a malformed id can fail here
        raise _fail(404, "investigation_not_found", "Investigation not found")

    try:
        return retriever.retrieve(db, request, requester_id=user.id, embedder=embedder)
    except InvestigationNotFoundError:
        raise _fail(404, "investigation_not_found", "Investigation not found")
    except InvestigationAccessDeniedError:
        raise _fail(403, "investigation_access_denied", "You do not have access to this investigation")
    except HybridRetrievalUnavailableError as exc:
        logger.warning("Hybrid retrieval unavailable (investigation_id=%s): %s", investigation_id, exc)
        raise _fail(
            409, "retrieval_unavailable", "Neither retrieval leg could search this investigation.",
            semantic={"status": exc.semantic.status, "reason": exc.semantic.reason, "message": exc.semantic.message},
            graph={"status": exc.graph.status, "reason": exc.graph.reason},
            hint="Ingest evidence, then build the vector index: POST .../vector-index/build",
        )
    except IsolationViolationError:
        logger.exception("Hybrid retrieval isolation violation (investigation_id=%s)", investigation_id)
        raise _fail(500, "isolation_violation", "Retrieval was aborted because it referenced records outside the investigation")
