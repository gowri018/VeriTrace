"""
Modular Vector Store Interface & FAISS Implementation (Phase 2 Module 5).

Wraps `VectorIndexService` + `SemanticRetriever` behind a clean VectorStore
interface supporting:
  - index_evidence
  - search_evidence
  - retrieve_top_k_evidence
"""
from __future__ import annotations

from abc import ABC, abstractmethod

from sqlalchemy.orm import Session

from app.core.config import Settings
from app.schemas.semantic_search import SemanticSearchRequest, SemanticSearchResponse, SemanticSearchResult
from app.services.embedding_service import EmbeddingService
from app.services.retrieval.semantic_retriever import SemanticRetriever
from app.services.vector_index_service import IndexOperationResult, VectorIndexService


class VectorStore(ABC):
    """Abstract vector store interface (FAISS, Qdrant, etc.)."""

    @abstractmethod
    def index_evidence(
        self,
        db: Session,
        investigation_id: str,
        embedder: EmbeddingService,
        *,
        rebuild: bool = False,
    ) -> IndexOperationResult:
        ...

    @abstractmethod
    def search_evidence(
        self,
        db: Session,
        request: SemanticSearchRequest,
        *,
        requester_id: str,
        embedder: EmbeddingService,
    ) -> SemanticSearchResponse:
        ...

    @abstractmethod
    def retrieve_top_k_evidence(
        self,
        db: Session,
        investigation_id: str,
        query: str,
        *,
        requester_id: str,
        embedder: EmbeddingService,
        top_k: int = 10,
        min_score: float | None = None,
    ) -> list[SemanticSearchResult]:
        ...


class FAISSVectorStore(VectorStore):
    """Persistent per-investigation FAISS vector store."""

    def __init__(
        self,
        index_service: VectorIndexService | None = None,
        retriever: SemanticRetriever | None = None,
        settings: Settings | None = None,
    ):
        self._index_service = index_service or VectorIndexService(
            base_dir=settings.vector_index_path if settings else None
        )
        self._retriever = retriever or SemanticRetriever(index_service=self._index_service, settings=settings)

    def index_evidence(
        self,
        db: Session,
        investigation_id: str,
        embedder: EmbeddingService,
        *,
        rebuild: bool = False,
    ) -> IndexOperationResult:
        if rebuild:
            return self._index_service.rebuild_index(db, investigation_id, embedder)
        return self._index_service.build_index(db, investigation_id, embedder)

    def search_evidence(
        self,
        db: Session,
        request: SemanticSearchRequest,
        *,
        requester_id: str,
        embedder: EmbeddingService,
    ) -> SemanticSearchResponse:
        return self._retriever.search(db, request, requester_id=requester_id, embedder=embedder)

    def retrieve_top_k_evidence(
        self,
        db: Session,
        investigation_id: str,
        query: str,
        *,
        requester_id: str,
        embedder: EmbeddingService,
        top_k: int = 10,
        min_score: float | None = None,
    ) -> list[SemanticSearchResult]:
        req = SemanticSearchRequest(
            investigation_id=investigation_id,
            query=query,
            top_k=top_k,
            min_score=min_score,
        )
        return self.search_evidence(db, req, requester_id=requester_id, embedder=embedder).results


__all__ = ["VectorStore", "FAISSVectorStore"]
