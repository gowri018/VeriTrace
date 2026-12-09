from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class ConsistencyIssueOut(BaseModel):
    code: str
    message: str
    repairable_by_sync: bool
    document_ids: list[str] = []


class VectorIndexStatusOut(BaseModel):
    investigation_id: str
    state: Literal["not_indexed", "ready", "stale", "failed"] = Field(
        description="Derived by the server from the verified index status. 'ready' only when the index exists, "
        "passed every structural check and nothing in the investigation is un-indexed. 'indexing' is not a "
        "server state: index builds are synchronous."
    )
    state_reason: str | None = Field(default=None, description="Why the state is not 'ready'.")
    exists: bool
    healthy: bool
    issues: list[ConsistencyIssueOut]
    embedding_model: str | None = None
    embedding_dimension: int | None = None
    index_version: int | None = None
    revision: int | None = None
    document_count: int = 0
    counts_by_source_type: dict[str, int] = {}
    pending_add: int | None = None
    pending_update: int | None = None
    pending_remove: int | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    last_built_at: datetime | None = None


class SkippedRecordOut(BaseModel):
    source_type: str
    source_id: str
    reason: str


class VectorIndexOperationOut(BaseModel):
    operation: str
    investigation_id: str
    added: int
    updated: int
    removed: int
    unchanged: int
    embedded: int
    skipped: list[SkippedRecordOut]
    revision: int | None
    document_count: int
