from datetime import datetime

from pydantic import BaseModel


class ParseRejectionOut(BaseModel):
    location: str
    reason: str
    raw_fragment: str | None = None


class EvidenceFileOut(BaseModel):
    id: str
    investigation_id: str
    original_filename: str
    file_type: str
    content_type: str | None = None
    size_bytes: int
    sha256: str
    parse_status: str
    parse_error: str | None = None
    events_parsed_count: int
    records_processed: int = 0
    records_rejected: int = 0
    parse_warnings: list[str] = []
    parse_rejections: list[ParseRejectionOut] = []
    parser_version: str | None = None
    duplicate_of_evidence_id: str | None = None
    uploaded_at: datetime

    model_config = {"from_attributes": True}


class EvidenceUploadResult(BaseModel):
    evidence_file: EvidenceFileOut
    events_created: int
    warnings: list[str] = []
