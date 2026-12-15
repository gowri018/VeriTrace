"""
Modular Embedding Interface (Phase 2 Module 5).

Provides `EmbeddingProvider` protocol and `SentenceTransformerEmbeddings`
backed by `app.services.embedding_service.EmbeddingService`.
"""
from __future__ import annotations

from typing import Protocol, Sequence

from app.core.config import Settings
from app.services.embedding_service import (
    EmbeddingError,
    EmbeddingInputError,
    EmbeddingModelInfo,
    EmbeddingModelLoadError,
    EmbeddingNotLoadedError,
    EmbeddingService,
    get_embedding_service,
)


class EmbeddingProvider(Protocol):
    """Modular embedding interface for vector indexing and retrieval."""

    def load(self) -> EmbeddingModelInfo: ...

    @property
    def info(self) -> EmbeddingModelInfo: ...

    @property
    def dimension(self) -> int: ...

    def embed_text(self, text: str) -> list[float]: ...

    def embed_texts(self, texts: Sequence[str]) -> list[list[float]]: ...


class SentenceTransformerEmbeddings(EmbeddingService):
    """Default local Sentence Transformers embedding provider."""

    def __init__(
        self,
        model_name: str | None = None,
        device: str | None = None,
        batch_size: int | None = None,
        settings: Settings | None = None,
    ):
        super().__init__(
            model_name=model_name,
            device=device,
            batch_size=batch_size,
            settings=settings,
        )


__all__ = [
    "EmbeddingProvider",
    "SentenceTransformerEmbeddings",
    "EmbeddingService",
    "EmbeddingModelInfo",
    "EmbeddingError",
    "EmbeddingModelLoadError",
    "EmbeddingInputError",
    "EmbeddingNotLoadedError",
    "get_embedding_service",
]
