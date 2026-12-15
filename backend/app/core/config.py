"""
Centralized, environment-driven application settings.

Security posture:
  * In ``production`` the app REFUSES TO START if JWT_SECRET / DATABASE_URL /
    CORS_ORIGINS are missing or unsafe. There are no insecure fallbacks.
  * In ``development`` / ``test`` a missing JWT_SECRET results in a random,
    per-process ephemeral secret (never a static, guessable default), so
    tokens simply stop being valid on restart.
"""
import logging
import re
import secrets
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger(__name__)

BACKEND_DIR = Path(__file__).resolve().parents[2]
MIN_JWT_SECRET_LENGTH = 32
DEV_DATABASE_URL = "sqlite:///./veritrace.db"
DEV_CORS_ORIGINS = "http://localhost:5173,http://127.0.0.1:5173"

# Embedding defaults (Phase 2.1). The model name is configuration, never a
# literal elsewhere in the codebase - always read it from Settings.
DEFAULT_EMBEDDING_MODEL = "BAAI/bge-small-en-v1.5"
_EMBEDDING_DEVICE_RE = re.compile(r"^(cpu|mps|cuda(:\d+)?)$")

# Values that must never be accepted as a production signing secret.
_KNOWN_INSECURE_SECRETS = {
    "change-this-in-production-please",
    "insecure-dev-key-change-me",
    "changeme",
    "change-me",
    "secret",
    "your-secret-key",
}


class ConfigurationError(RuntimeError):
    """Raised when the environment configuration is unsafe or incomplete."""


class Settings(BaseSettings):
    app_name: str = "TRACE API"
    api_prefix: str = "/api"

    environment: Literal["development", "test", "production"] = "development"
    log_level: str = "INFO"

    # Database (SQLAlchemy URL). Required explicitly in production.
    database_url: str | None = None

    # Auth
    jwt_secret: str | None = Field(default=None, repr=False)
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = Field(default=60, gt=0, le=60 * 24)

    # CORS: comma-separated list of allowed origins. Required in production.
    cors_origins: str | None = None

    # Uploads
    upload_dir: str = "../data/uploads"
    max_upload_size_mb: int = Field(default=25, gt=0)
    allowed_upload_extensions: str = ".json,.jsonl,.csv,.txt,.log,.xml,.evtx"
    rate_limit_per_minute: int = Field(default=120, ge=0, le=10000)

    # Embeddings (Phase 2.1): local sentence-transformers-compatible model.
    # `embedding_model_name` may be a Hugging Face model id or a local directory.
    embedding_model_name: str = DEFAULT_EMBEDDING_MODEL
    embedding_device: str = "cpu"  # cpu | mps | cuda | cuda:N
    embedding_batch_size: int = Field(default=32, gt=0, le=1024)

    # Semantic retrieval (Phase 2.3).
    # Optional instruction prepended to QUERIES ONLY (documents are always embedded as-is).
    # Empty by default: BAAI/bge-*-v1.5 models work without it. Models that need one
    # (e.g. bge v1: "Represent this sentence for searching relevant passages: ") can set it.
    embedding_query_instruction: str = Field(default="", max_length=500)
    # Minimum cosine similarity for a hit to be returned. ONE fixed cut-off, applied once;
    # retrieval never relaxes it to manufacture results. NOT CALIBRATED: 0.5 is a starting
    # point for the default model and must be tuned on real cases (per-request `min_score`
    # can override it). Cosine scores are model-specific, so changing the model means re-tuning.
    retrieval_min_score: float = Field(default=0.5, ge=0.0, le=1.0)

    # Hybrid GraphRAG retrieval (Phase 2.4).
    # hybrid_score = semantic_weight*semantic + graph_weight*graph + metadata_weight*severity_factor
    # (see app/services/retrieval/scoring.py). The weights must be >= 0 and sum to 1.0, so every
    # component is in [0, 1] and hybrid_score is in [0, 1]. It is a RETRIEVAL RANKING SCORE, not a
    # probability, and the defaults are NOT calibrated on real cases.
    hybrid_semantic_weight: float = Field(default=0.5, ge=0.0, le=1.0)
    hybrid_graph_weight: float = Field(default=0.4, ge=0.0, le=1.0)
    hybrid_metadata_weight: float = Field(default=0.1, ge=0.0, le=1.0)
    # Bounded graph traversal. Every limit is a hard stop; hitting one is reported in the
    # retrieval metadata (``truncated`` + ``truncation_reasons``), never silent.
    graph_max_depth: int = Field(default=2, ge=1, le=4)  # relationships followed from a seed entity
    graph_max_nodes: int = Field(default=200, ge=1, le=5000)  # entities visited per seed
    graph_max_relationships: int = Field(default=1000, ge=1, le=50000)  # relationships examined per seed
    graph_max_results: int = Field(default=100, ge=1, le=1000)  # graph results returned in total
    graph_max_direct_events: int = Field(default=50, ge=1, le=1000)  # events read directly per seed entity

    # Persistent vector indexes (Phase 2.2): one FAISS index file per investigation
    # under this directory (relative values resolve against backend/).
    vector_index_dir: str = "../data/vector_indexes"

    # Knowledge Graph backend (Phase 2 Module 3): "auto" uses Neo4j when NEO4J_URI
    # is configured and reachable, otherwise uses the SQLAlchemy + NetworkX graph store.
    graph_backend: Literal["auto", "sqlalchemy", "neo4j"] = "auto"
    neo4j_uri: str | None = None
    neo4j_user: str | None = None
    neo4j_password: str | None = Field(default=None, repr=False)
    neo4j_database: str = "neo4j"

    # LLM Abstraction (Phase 3): provider-agnostic configuration via environment variables.
    # When no API key is set (or LLM_PROVIDER="deterministic"), runs in explicit deterministic
    # development mode without fabricating LLM prose.
    llm_provider: Literal["auto", "deterministic", "openai", "openai_compatible"] = "auto"
    llm_model: str = "gpt-4o-mini"
    llm_api_key: str | None = Field(default=None, repr=False)
    llm_base_url: str = "https://api.openai.com/v1"
    llm_temperature: float = Field(default=0.0, ge=0.0, le=1.0)
    llm_timeout_seconds: float = Field(default=30.0, gt=0.0, le=300.0)

    # Content-type (MIME) validation. Declared MIME types are notoriously
    # inconsistent across browsers/clients, so each extension maps to a set
    # of *acceptable* declared types rather than one exact string. A small
    # set of generic types (see `_GENERIC_CONTENT_TYPES` below) is always
    # accepted for any extension, since many clients (and `curl`) send
    # "application/octet-stream" or omit the header entirely. Anything else
    # that doesn't match is rejected as a MIME/extension mismatch - we never
    # execute or otherwise trust the file to determine this, only compare
    # the client-declared header against this policy.

    model_config = SettingsConfigDict(env_file=str(BACKEND_DIR / ".env"), extra="ignore")

    # ------------------------------------------------------------------ #
    @model_validator(mode="after")
    def _validate_and_resolve(self) -> "Settings":
        self.log_level = self.log_level.upper()
        if self.log_level not in {"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"}:
            raise ConfigurationError(f"Invalid LOG_LEVEL '{self.log_level}'")
        self.embedding_model_name = self.embedding_model_name.strip()
        if not self.embedding_model_name:
            raise ConfigurationError("EMBEDDING_MODEL_NAME must not be empty")
        self.embedding_device = self.embedding_device.strip().lower()
        if not _EMBEDDING_DEVICE_RE.match(self.embedding_device):
            raise ConfigurationError(
                f"Invalid EMBEDDING_DEVICE '{self.embedding_device}' (expected cpu, mps, cuda or cuda:N)"
            )
        weights = (self.hybrid_semantic_weight, self.hybrid_graph_weight, self.hybrid_metadata_weight)
        if abs(sum(weights) - 1.0) > 1e-6:
            raise ConfigurationError(
                "HYBRID_SEMANTIC_WEIGHT + HYBRID_GRAPH_WEIGHT + HYBRID_METADATA_WEIGHT must sum to 1.0 "
                f"(got {sum(weights):.6f})"
            )
        if self.jwt_algorithm not in {"HS256", "HS384", "HS512"}:
            raise ConfigurationError("JWT_ALGORITHM must be one of HS256, HS384, HS512")

        if self.environment == "production":
            problems: list[str] = []
            if not self.database_url:
                problems.append("DATABASE_URL is required")
            secret = (self.jwt_secret or "").strip()
            if not secret:
                problems.append("JWT_SECRET is required")
            elif len(secret) < MIN_JWT_SECRET_LENGTH:
                problems.append(f"JWT_SECRET must be at least {MIN_JWT_SECRET_LENGTH} characters")
            elif secret.lower() in _KNOWN_INSECURE_SECRETS:
                problems.append("JWT_SECRET is a known insecure placeholder value")
            if not self.cors_origins or not self.cors_origins_list:
                problems.append("CORS_ORIGINS is required (comma-separated explicit origins)")
            elif "*" in self.cors_origins_list:
                problems.append("CORS_ORIGINS must not contain '*' in production")
            if problems:
                raise ConfigurationError(
                    "Unsafe or incomplete production configuration: " + "; ".join(problems)
                )
        else:
            if not self.jwt_secret:
                # Random per-process secret: safe, but tokens die on restart.
                self.jwt_secret = secrets.token_urlsafe(48)
                logger.warning(
                    "JWT_SECRET not set; using an ephemeral random secret (%s). "
                    "Tokens will be invalid after restart.",
                    self.environment,
                )
            if not self.database_url:
                self.database_url = DEV_DATABASE_URL
            if not self.cors_origins:
                self.cors_origins = DEV_CORS_ORIGINS
        return self

    # ------------------------------------------------------------------ #
    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in (self.cors_origins or "").split(",") if o.strip()]

    @property
    def allowed_extensions_list(self) -> list[str]:
        return [ext.strip().lower() for ext in self.allowed_upload_extensions.split(",") if ext.strip()]

    @property
    def max_upload_size_bytes(self) -> int:
        return self.max_upload_size_mb * 1024 * 1024

    @property
    def vector_index_path(self) -> Path:
        """Absolute root directory for persisted vector indexes."""
        p = Path(self.vector_index_dir)
        return p if p.is_absolute() else (BACKEND_DIR / p).resolve()

    @property
    def upload_path(self) -> Path:
        """Absolute upload directory (relative values resolve against backend/)."""
        p = Path(self.upload_dir)
        return p if p.is_absolute() else (BACKEND_DIR / p).resolve()


# Declared MIME types accepted regardless of extension: absent header, or a
# generic/binary-safe type many HTTP clients default to. NOT a bypass of
# validation - these are simply too ambiguous to reject on their own, so the
# extension allow-list (checked separately) still applies.
GENERIC_CONTENT_TYPES = {"", "application/octet-stream", "text/plain", "binary/octet-stream"}

# Declared types that are specifically expected/acceptable for each
# supported extension, beyond the generic set above.
ALLOWED_CONTENT_TYPES_BY_EXTENSION: dict[str, set[str]] = {
    ".json": {"application/json", "text/json"},
    ".jsonl": {"application/json", "application/x-ndjson", "application/jsonl"},
    ".csv": {"text/csv", "application/csv", "application/vnd.ms-excel"},
    ".txt": set(),  # text/plain (generic) covers it
    ".log": {"text/x-log"},
    ".xml": {"application/xml", "text/xml"},
    ".evtx": {"application/x-ms-evtx", "application/vnd.ms-windows.evtx"},
}


@lru_cache
def get_settings() -> Settings:
    return Settings()
