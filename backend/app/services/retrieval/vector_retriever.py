"""
Vector retrieval entry point (Phase 2 Module 5).

Keeps ``VectorRetriever is SemanticRetriever`` while exposing
``index_evidence``, ``search_evidence``, and ``retrieve_top_k_evidence``
on both the class and module level via ``FAISSVectorStore``.
"""
from __future__ import annotations

from sqlalchemy.orm import Session

from app.schemas.semantic_search import SemanticSearchRequest, SemanticSearchResponse, SemanticSearchResult
from app.services.embedding_service import EmbeddingService
from app.services.retrieval.semantic_retriever import SemanticRetriever
from app.services.retrieval.vector_store import FAISSVectorStore, VectorStore
from app.services.vector_index_service import IndexOperationResult

VectorRetriever = SemanticRetriever


def index_evidence(
    db: Session,
    investigation_id: str,
    embedder: EmbeddingService,
    *,
    rebuild: bool = False,
) -> IndexOperationResult:
    return FAISSVectorStore().index_evidence(db, investigation_id, embedder, rebuild=rebuild)


def search_evidence(
    db: Session,
    request: SemanticSearchRequest,
    *,
    requester_id: str,
    embedder: EmbeddingService,
) -> SemanticSearchResponse:
    return FAISSVectorStore().search_evidence(db, request, requester_id=requester_id, embedder=embedder)


def retrieve_top_k_evidence(
    db: Session,
    investigation_id: str,
    query: str,
    *,
    requester_id: str,
    embedder: EmbeddingService,
    top_k: int = 10,
    min_score: float | None = None,
) -> list[SemanticSearchResult]:
    return FAISSVectorStore().retrieve_top_k_evidence(
        db,
        investigation_id,
        query,
        requester_id=requester_id,
        embedder=embedder,
        top_k=top_k,
        min_score=min_score,
    )


__all__ = [
    "VectorRetriever",
    "SemanticRetriever",
    "VectorStore",
    "FAISSVectorStore",
    "index_evidence",
    "search_evidence",
    "retrieve_top_k_evidence",
]
