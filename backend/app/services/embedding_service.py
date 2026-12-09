"""
Embedding service (Phase 2.1).

Thin, reusable wrapper around a pretrained, local sentence-transformers
compatible model. This is INFERENCE ONLY - no training or fine-tuning.

Model name, device and batch size come from ``Settings`` (EMBEDDING_MODEL_NAME,
EMBEDDING_DEVICE, EMBEDDING_BATCH_SIZE); nothing else in the codebase should
hard-code a model name.

Design notes:
  * Loading is explicit (``load()``) and lazy for the process-wide accessor, so
    importing this module - or starting the API - never requires model weights.
  * ``load()`` validates the model by encoding a tiny health-check string and
    checking the output shape against the model's declared dimension. The probe
    is never stored or returned and is not forensic data.
  * Embeddings are L2-normalised (cosine == dot product), which is what
    BAAI/bge models are trained for.
  * Output is deterministic in *dimension* always, and in *values* for the same
    model/device/library versions. Batched and single encodes can differ by
    floating-point noise (padding), so compare with a tolerance, not equality.
  * For retrieval QUERIES, BGE models recommend an instruction prefix. That is a
    query-side concern for Session 2.2; documents are embedded as-is here.
"""
from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from functools import lru_cache
from typing import Sequence

from app.core.config import Settings, get_settings

logger = logging.getLogger(__name__)

_HEALTH_CHECK_TEXT = "embedding health check"


class EmbeddingError(RuntimeError):
    """Base class for embedding failures."""


class EmbeddingModelLoadError(EmbeddingError):
    """The configured model could not be loaded or failed validation."""


class EmbeddingInputError(EmbeddingError, ValueError):
    """The text supplied for embedding is unusable (not a string / blank)."""


class EmbeddingNotLoadedError(EmbeddingError):
    """An operation needing the model was called before ``load()`` succeeded."""


@dataclass(frozen=True)
class EmbeddingModelInfo:
    """Metadata describing the loaded model, suitable for provenance records."""

    model_name: str
    dimension: int
    max_seq_length: int | None
    device: str
    batch_size: int
    normalized: bool
    library: str  # e.g. "sentence-transformers 6.1.0"

    @property
    def model_id(self) -> str:
        """Stable identifier stamped onto vector documents."""
        return self.model_name


class EmbeddingService:
    def __init__(
        self,
        model_name: str | None = None,
        device: str | None = None,
        batch_size: int | None = None,
        settings: Settings | None = None,
    ):
        settings = settings or get_settings()
        self._model_name = (model_name or settings.embedding_model_name).strip()
        self._device = (device or settings.embedding_device).strip().lower()
        self._batch_size = batch_size if batch_size is not None else settings.embedding_batch_size
        if not self._model_name:
            raise EmbeddingModelLoadError("Embedding model name is empty; set EMBEDDING_MODEL_NAME")
        if self._batch_size <= 0:
            raise EmbeddingModelLoadError(f"Embedding batch size must be positive, got {self._batch_size}")
        self._model = None
        self._info: EmbeddingModelInfo | None = None
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ #
    @property
    def is_loaded(self) -> bool:
        return self._model is not None

    def load(self) -> EmbeddingModelInfo:
        """Load and validate the model. Idempotent. Raises EmbeddingModelLoadError."""
        with self._lock:
            if self._model is not None and self._info is not None:
                return self._info
            try:
                import sentence_transformers
                from sentence_transformers import SentenceTransformer
            except ImportError as exc:  # pragma: no cover - depends on environment
                raise EmbeddingModelLoadError(
                    "sentence-transformers is not installed; install backend/requirements.txt"
                ) from exc

            logger.info("Loading embedding model '%s' on device '%s'", self._model_name, self._device)
            try:
                model = SentenceTransformer(self._model_name, device=self._device)
            except Exception as exc:
                raise EmbeddingModelLoadError(
                    f"Could not load embedding model '{self._model_name}' on device '{self._device}': "
                    f"{type(exc).__name__}: {exc}. Check EMBEDDING_MODEL_NAME (a Hugging Face model id "
                    f"or local directory), EMBEDDING_DEVICE, and network/cache availability."
                ) from exc

            get_dim = getattr(model, "get_embedding_dimension", None) or model.get_sentence_embedding_dimension
            dimension = get_dim()
            if not isinstance(dimension, int) or dimension <= 0:
                raise EmbeddingModelLoadError(
                    f"Model '{self._model_name}' did not report a valid embedding dimension ({dimension!r})"
                )
            try:
                probe = model.encode(
                    [_HEALTH_CHECK_TEXT], batch_size=1, normalize_embeddings=True, show_progress_bar=False
                )
            except Exception as exc:
                raise EmbeddingModelLoadError(
                    f"Model '{self._model_name}' loaded but failed a test encode: {type(exc).__name__}: {exc}"
                ) from exc
            if getattr(probe, "shape", None) != (1, dimension):
                raise EmbeddingModelLoadError(
                    f"Model '{self._model_name}' produced output shape {getattr(probe, 'shape', None)}, "
                    f"expected (1, {dimension})"
                )

            self._model = model
            self._info = EmbeddingModelInfo(
                model_name=self._model_name,
                dimension=dimension,
                max_seq_length=getattr(model, "max_seq_length", None),
                device=str(getattr(model, "device", self._device)),
                batch_size=self._batch_size,
                normalized=True,
                library=f"sentence-transformers {sentence_transformers.__version__}",
            )
            logger.info("Embedding model ready: %s", self._info)
            return self._info

    @property
    def info(self) -> EmbeddingModelInfo:
        """Model metadata. Loads the model if necessary."""
        return self._info or self.load()

    @property
    def dimension(self) -> int:
        return self.info.dimension

    # ------------------------------------------------------------------ #
    def embed_text(self, text: str) -> list[float]:
        """Embed a single text."""
        return self.embed_texts([text])[0]

    def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
        """Embed many texts in configured batch sizes. Output order == input order."""
        if isinstance(texts, str):
            raise EmbeddingInputError("embed_texts expects a sequence of strings, not a single string")
        texts = list(texts)
        for i, t in enumerate(texts):
            if not isinstance(t, str):
                raise EmbeddingInputError(f"Text at index {i} is {type(t).__name__}, expected str")
            if not t.strip():
                raise EmbeddingInputError(f"Text at index {i} is empty or whitespace-only")
        if not texts:
            return []

        info = self.info  # ensures loaded
        assert self._model is not None
        try:
            matrix = self._model.encode(
                texts,
                batch_size=self._batch_size,
                normalize_embeddings=True,
                show_progress_bar=False,
                convert_to_numpy=True,
            )
        except Exception as exc:
            raise EmbeddingError(f"Embedding failed: {type(exc).__name__}: {exc}") from exc
        if matrix.shape != (len(texts), info.dimension):
            raise EmbeddingError(
                f"Unexpected embedding shape {matrix.shape}, expected ({len(texts)}, {info.dimension})"
            )
        return [[float(x) for x in row] for row in matrix]


@lru_cache
def get_embedding_service() -> EmbeddingService:
    """Process-wide service built from Settings. Does NOT load the model; call ``.load()``
    (or any embed method) when needed."""
    return EmbeddingService()
