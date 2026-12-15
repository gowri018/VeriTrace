"""Retrieval search endpoint (Phase 2.5). Retrieval only: no LLM, no agents, no generated answer.

POST /api/investigations/{investigation_id}/retrieval/search  ->  RetrievalSearchResponse

This route contains NO retrieval logic. It authenticates the caller, calls ``RetrievalSearchService`` and
maps service exceptions to HTTP status codes. Authorization is enforced server-side inside the service
(each retriever verifies the requester owns the investigation before reading anything).

Status codes (``detail.code`` is the stable machine-readable discriminator):
  200  results, OR an honest empty result (``empty_reason`` explains it). ``degraded=true`` means a leg that
       was asked for could not run (for example hybrid mode without a vector index degrades to graph-only).
  401  not authenticated
  403  investigation_access_denied   - the investigation exists but belongs to someone else
  404  investigation_not_found       - no such investigation
  404  vector_index_missing          - semantic mode only: no vector index has been built
  409  vector_index_incompatible     - semantic mode only: built with another embedding model/dimension/format
  409  vector_index_inconsistent     - semantic mode only: corrupt/missing file, or evidence changed since indexing
  409  retrieval_unavailable         - hybrid mode only: NEITHER leg could search
  422  invalid request (empty query, top_k out of range, start_time after end_time, unknown severity, ...)
  500  embedding_failed / isolation_violation
  503  embedding_unavailable         - the configured embedding model could not be loaded

403 vs 404 follows the Phase 2.3/2.4 retrieval routes (an explicit requirement there). Investigation ids
are random UUIDv4, so this is not an enumeration risk in practice; to restore the 404-only convention used
by the other case-data routes, map ``InvestigationAccessDeniedError`` to the not-found response below.
"""
from __future__ import annotations

import logging

from fastapi import APIRouter, Body, Depends, HTTPException
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.api.semantic_search import classify_index_error
from app.api.vector_index import get_embedder
from app.database import get_db
from app.models.user import User
from app.schemas.retrieval_api import RetrievalErrorBody, RetrievalSearchRequest, RetrievalSearchResponse
from app.services.embedding_service import EmbeddingError, EmbeddingModelLoadError, EmbeddingService
from app.services.retrieval.graphrag_context import GraphRAGContext, GraphRAGContextBuilder, GraphRAGContextRequest
from app.services.retrieval.hybrid_retriever import HybridRetrievalUnavailableError
from app.services.retrieval.search_service import (
    InvestigationAccessDeniedError,
    InvestigationNotFoundError,
    IsolationViolationError,
    RetrievalSearchService,
    safe_message,
)
from app.services.vector_index_service import IndexInconsistentError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/investigations/{investigation_id}/retrieval", tags=["retrieval"])


def get_retrieval_search_service() -> RetrievalSearchService:
    """Overridable dependency (tests substitute a service built with test settings)."""
    return RetrievalSearchService()


def get_graphrag_context_builder() -> GraphRAGContextBuilder:
    return GraphRAGContextBuilder()


def _fail(status: int, code: str, message: str, **extra) -> HTTPException:
    return HTTPException(status_code=status, detail={"code": code, "message": message, **extra})


_EXAMPLES = {
    "hybrid": {
        "summary": "Hybrid search with filters",
        "value": {
            "query": "powershell launched by winword contacting 203.0.113.9",
            "mode": "hybrid", "top_k": 10,
            "start_time": "2026-02-01T00:00:00Z", "end_time": "2026-02-02T00:00:00Z",
            "severity": ["critical", "high"], "event_type": "process_creation", "host": "HOST-A", "user": "alice",
        },
    },
    "semantic": {"summary": "Semantic only", "value": {"query": "encoded powershell command", "mode": "semantic", "top_k": 5}},
    "graph": {"summary": "Graph only", "value": {"query": "alice on HOST-A", "mode": "graph", "graph_max_depth": 2}},
}

_ERRORS = {
    401: {"description": "Not authenticated."},
    403: {"description": "`investigation_access_denied`: the investigation belongs to another user.", "model": RetrievalErrorBody},
    404: {"description": "`investigation_not_found`, or (semantic mode) `vector_index_missing`.", "model": RetrievalErrorBody},
    409: {
        "description": "`retrieval_unavailable` (hybrid: neither leg could search), or (semantic mode) "
        "`vector_index_incompatible` / `vector_index_inconsistent`.",
        "model": RetrievalErrorBody,
    },
    422: {"description": "Invalid request body (field-level errors)."},
    500: {"description": "`embedding_failed` or `isolation_violation`.", "model": RetrievalErrorBody},
    503: {"description": "`embedding_unavailable`: the embedding model could not be loaded.", "model": RetrievalErrorBody},
}


@router.post(
    "/search",
    response_model=RetrievalSearchResponse,
    summary="Search an investigation (semantic, graph or hybrid)",
    responses=_ERRORS,
)
def retrieval_search(
    investigation_id: str,
    body: RetrievalSearchRequest = Body(..., openapi_examples=_EXAMPLES),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    embedder: EmbeddingService = Depends(get_embedder),
    service: RetrievalSearchService = Depends(get_retrieval_search_service),
):
    """Retrieve forensic records for a query, inside ONE investigation the caller owns.

    **Modes** - `hybrid` (default): semantic + graph retrieval fused, deduplicated and ranked;
    `semantic`: vector similarity only; `graph`: entity-graph traversal only.

    **Filters** - `start_time` / `end_time` (inclusive, UTC; naive times are UTC; records without a timestamp
    cannot satisfy a time bound), `severity` (any-of), `event_type` / `host` / `user` (case-insensitive exact
    match), `source_type` (any-of `forensic_event` / `relationship`). Filters are applied BEFORE ranking and
    to the *event that evidences* a result. `top_k` is the final result count (1-50).

    **Scores** - `similarity_score`, `graph_score`, `metadata_relevance` and `hybrid_score` are normalised
    *ranking signals*, not probabilities or confidence. The exact formula and weights are returned in
    `retrieval_metadata.hybrid`.

    **Provenance** - every result links back to its Phase 1 event, the uploaded evidence file (id, SHA-256,
    original filename, API download URL), and, for graph results, the entity/relationship path. No internal
    filesystem path is ever returned.
    """
    try:
        return service.search(db, investigation_id, body, requester_id=user.id, embedder=embedder)
    except ValidationError:  # body already validated, so only a malformed investigation id can fail inside
        raise _fail(404, "investigation_not_found", "Investigation not found")
    except InvestigationNotFoundError:
        raise _fail(404, "investigation_not_found", "Investigation not found")
    except InvestigationAccessDeniedError:
        raise _fail(403, "investigation_access_denied", "You do not have access to this investigation")
    except HybridRetrievalUnavailableError as exc:
        logger.warning("Hybrid retrieval unavailable (investigation_id=%s): %s", investigation_id, exc)
        sem_reason, graph_reason = exc.semantic.reason, exc.graph.reason
        raise _fail(
            409, "retrieval_unavailable",
            f"Neither retrieval leg could search this investigation (semantic: {sem_reason or exc.semantic.status}; "
            f"graph: {graph_reason or exc.graph.status}).",
            semantic={"status": exc.semantic.status, "reason": sem_reason, "message": safe_message(sem_reason)},
            graph={"status": exc.graph.status, "reason": graph_reason},
            hint="Ingest evidence, then build the vector index: POST .../vector-index/build",
        )
    except IndexInconsistentError as exc:
        logger.warning("Vector index unusable for retrieval (investigation_id=%s): %s", investigation_id, exc)
        status, code = classify_index_error(exc)
        hint = (
            "Build the index first: POST .../vector-index/build" if code == "vector_index_missing"
            else "Rebuild the index: POST .../vector-index/rebuild" if code == "vector_index_incompatible"
            else "Sync or rebuild the index: POST .../vector-index/build or .../rebuild"
        )
        # Issue codes only: raw issue text can name on-disk locations (see SAFE_REASON_MESSAGES).
        raise _fail(status, code, safe_message(code), issues=[
            {"code": i.code, "document_ids": list(i.document_ids)} for i in exc.issues
        ], hint=hint)
    except EmbeddingModelLoadError as exc:
        logger.error("Embedding model unavailable (investigation_id=%s): %s", investigation_id, exc)
        raise _fail(503, "embedding_unavailable", safe_message("embedding_unavailable"))
    except EmbeddingError as exc:
        logger.error("Query embedding failed (investigation_id=%s): %s", investigation_id, exc)
        raise _fail(500, "embedding_failed", safe_message("embedding_failed"))
    except IsolationViolationError:
        logger.exception("Retrieval isolation violation (investigation_id=%s)", investigation_id)
        raise _fail(500, "isolation_violation", "Retrieval was aborted because it referenced records outside the investigation")


@router.post(
    "/context",
    response_model=GraphRAGContext,
    summary="Build grounded GraphRAG context for an investigation query",
    responses=_ERRORS,
)
def retrieval_context(
    investigation_id: str,
    body: GraphRAGContextRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    embedder: EmbeddingService = Depends(get_embedder),
    builder: GraphRAGContextBuilder = Depends(get_graphrag_context_builder),
):
    """Construct grounded GraphRAG context (evidence, entities, relationships, timeline, attack_paths, provenance).
    Never fabricates a natural-language answer."""
    try:
        return builder.build(
            db,
            investigation_id,
            body.query,
            requester_id=user.id,
            embedder=embedder,
            top_k=body.top_k,
            min_score=body.min_score,
            graph_max_depth=body.graph_max_depth,
        )
    except ValidationError:
        raise _fail(404, "investigation_not_found", "Investigation not found")
    except InvestigationNotFoundError:
        raise _fail(404, "investigation_not_found", "Investigation not found")
    except InvestigationAccessDeniedError:
        raise _fail(403, "investigation_access_denied", "You do not have access to this investigation")
    except HybridRetrievalUnavailableError as exc:
        logger.warning("GraphRAG context unavailable (investigation_id=%s): %s", investigation_id, exc)
        sem_reason, graph_reason = exc.semantic.reason, exc.graph.reason
        raise _fail(
            409,
            "retrieval_unavailable",
            f"Neither retrieval leg could search this investigation (semantic: {sem_reason or exc.semantic.status}; "
            f"graph: {graph_reason or exc.graph.status}).",
            semantic={"status": exc.semantic.status, "reason": sem_reason, "message": safe_message(sem_reason)},
            graph={"status": exc.graph.status, "reason": graph_reason},
            hint="Ingest evidence, then build the vector index: POST .../vector-index/build",
        )
    except IsolationViolationError:
        logger.exception("GraphRAG context isolation violation (investigation_id=%s)", investigation_id)
        raise _fail(500, "isolation_violation", "Retrieval was aborted because it referenced records outside the investigation")
