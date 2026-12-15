"""
Orchestrates the evidence ingestion pipeline:

  receive file -> validate -> hash (SHA-256) -> store -> parse -> normalize
  -> rule-based triage -> persist ForensicEvents -> extract entities/relationships

Uploaded content is NEVER executed, evaluated, or treated as a shell command -
every format is parsed purely as inert structured/unstructured text data.
"""
import dataclasses
import hashlib
import logging
import os
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import ALLOWED_CONTENT_TYPES_BY_EXTENSION, GENERIC_CONTENT_TYPES, get_settings
from app.models.evidence_file import EvidenceFile
from app.models.forensic_event import ForensicEvent
from app.parsers.base_parser import EncodingError
from app.parsers.parser_factory import PARSER_VERSION, get_parser_for_extension
from app.services.audit_service import record_audit_event
from app.services.entity_service import extract_entities_and_relationships
from app.services.triage_service import triage_event
from app.utils import try_parse_timestamp

logger = logging.getLogger(__name__)


class EvidenceValidationError(Exception):
    pass


def validate_upload(filename: str, size_bytes: int, content_type: str | None = None) -> str:
    """Returns the lowercased extension if valid, else raises EvidenceValidationError.

    Content-type validation is a SECOND, independent check on top of the
    extension check - it does not replace it. A declared MIME type is
    trusted only as far as "is it plausible for this extension"; we never
    execute or introspect the file to determine its real type here (actual
    parseability is checked later, by the parser itself). Ambiguous/absent
    declared types (see `_GENERIC_CONTENT_TYPES`) are allowed through for
    any extension, since many legitimate clients send those; a *specific*
    but incompatible declared type (e.g. "image/png" for a .json upload) is
    rejected as a clear extension/content-type mismatch.
    """
    settings = get_settings()
    _, ext = os.path.splitext(filename.lower())
    if ext not in settings.allowed_extensions_list:
        raise EvidenceValidationError(
            f"Unsupported file type '{ext}'. Allowed: {', '.join(settings.allowed_extensions_list)}"
        )
    if size_bytes > settings.max_upload_size_bytes:
        raise EvidenceValidationError(f"File exceeds max upload size of {settings.max_upload_size_mb}MB")
    if size_bytes == 0:
        raise EvidenceValidationError("Uploaded file is empty")

    normalized_type = (content_type or "").split(";")[0].strip().lower()
    if normalized_type and normalized_type not in GENERIC_CONTENT_TYPES:
        allowed_for_ext = ALLOWED_CONTENT_TYPES_BY_EXTENSION.get(ext, set())
        if normalized_type not in allowed_for_ext:
            raise EvidenceValidationError(
                f"Declared content type '{normalized_type}' is not compatible with a '{ext}' file"
            )
    return ext


def ingest_evidence_file(
    db: Session,
    investigation_id: str,
    filename: str,
    raw_bytes: bytes,
    uploaded_by_id: str,
    content_type: str | None = None,
) -> tuple[EvidenceFile, int, list[str]]:
    """
    Validates, hashes, persists, parses and normalizes an uploaded evidence
    file, running every accepted record through rule-based triage and entity
    extraction. Returns (evidence_file_row, events_created_count, warnings).

    A malformed record never disappears silently: parser-level rejections
    are stored on the EvidenceFile (`parse_rejections`) and summarized in
    the returned warnings, alongside `records_processed`/`records_rejected`.
    """
    warnings: list[str] = []
    ext = validate_upload(filename, len(raw_bytes), content_type)

    # Untrusted filename: never used to build the on-disk path. Only its
    # extension (already validated above) informs storage; the stored name
    # is entirely server-generated, which rules out path traversal and
    # unsafe-filename issues by construction.
    upload_dir = get_settings().upload_path
    upload_dir.mkdir(parents=True, exist_ok=True)
    stored_filename = f"{uuid.uuid4()}{ext}"
    stored_path = str((upload_dir / stored_filename).resolve())
    if not stored_path.startswith(str(upload_dir.resolve())):
        # Defence in depth: should be unreachable given the uuid-based name above.
        raise EvidenceValidationError("Refusing to write evidence outside the upload directory")
    with open(stored_path, "wb") as f:
        f.write(raw_bytes)
    try:
        os.chmod(stored_path, 0o444)
    except OSError:
        pass

    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    prior_dup_id = db.scalar(
        select(EvidenceFile.id)
        .where(EvidenceFile.investigation_id == investigation_id, EvidenceFile.sha256 == sha256)
        .order_by(EvidenceFile.uploaded_at.asc())
    )

    evidence_file = EvidenceFile(
        investigation_id=investigation_id,
        uploaded_by_id=uploaded_by_id,
        original_filename=filename,
        stored_path=stored_path,
        file_type=ext.lstrip("."),
        content_type=(content_type or "").split(";")[0].strip() or None,
        size_bytes=len(raw_bytes),
        sha256=sha256,
        parser_version=PARSER_VERSION,
        duplicate_of_evidence_id=prior_dup_id,
        parse_status="pending",
    )
    if prior_dup_id:
        warnings.append(
            f"Duplicate SHA-256 detected (matches earlier evidence '{prior_dup_id}'); preserved separately without overwriting."
        )
    db.add(evidence_file)
    db.flush()  # get evidence_file.id without committing yet

    events_created = 0
    try:
        parser = get_parser_for_extension(ext)
        result = parser.parse(raw_bytes)

        for draft in result.events:
            triage_input = {
                "event_type": draft.event_type,
                "process_name": draft.process_name,
                "parent_process": draft.parent_process,
                "command_line": draft.command_line,
                "destination_ip": draft.destination_ip,
                "destination_port": draft.destination_port,
            }
            triage = triage_event(triage_input)

            event = ForensicEvent(
                investigation_id=investigation_id,
                evidence_file_id=evidence_file.id,
                timestamp=try_parse_timestamp(draft.timestamp),
                event_type=draft.event_type,
                host=draft.host,
                user=draft.user,
                source_ip=draft.source_ip,
                destination_ip=draft.destination_ip,
                source_port=draft.source_port,
                destination_port=draft.destination_port,
                protocol=draft.protocol,
                process_name=draft.process_name,
                parent_process=draft.parent_process,
                command_line=draft.command_line,
                file_path=draft.file_path,
                hashes=draft.hashes,
                event_id=draft.event_id,
                provider=draft.provider,
                log_source=draft.log_source,
                severity=triage.severity,
                risk_score=triage.risk_score,
                triage_reasons=triage.reasons,
                matched_rules=triage.matched_rules,
                rule_version=triage.rule_version,
                raw_event_id=draft.raw_event_id,
                source_file=filename,
                raw_event=draft.raw_event,
            )
            db.add(event)
            events_created += 1

        evidence_file.parse_status = "parsed"
        evidence_file.events_parsed_count = events_created
        evidence_file.records_processed = result.records_processed
        evidence_file.records_rejected = result.records_rejected
        evidence_file.parse_warnings = list(result.warnings)
        evidence_file.parse_rejections = [dataclasses.asdict(issue) for issue in result.errors]

        if result.records_rejected:
            warnings.append(
                f"{result.records_rejected} of {result.records_processed} record(s) were rejected as malformed "
                "(see parse_rejections for details)"
            )
        warnings.extend(result.warnings)
        if events_created == 0 and result.records_rejected == 0:
            warnings.append("File parsed successfully but no events could be extracted from it")

    except EncodingError as exc:  # parser-authored, describes only the uploaded bytes
        evidence_file.parse_status = "failed"
        evidence_file.parse_error = str(exc)
        warnings.append(f"Parsing failed: {exc}")
    except Exception:  # noqa: BLE001 - capture any parser failure gracefully, but never echo internals to the client
        logger.exception("Evidence parsing failed (evidence_id=%s)", evidence_file.id)
        evidence_file.parse_status = "failed"
        evidence_file.parse_error = "The file could not be parsed."
        warnings.append("Parsing failed: the file could not be parsed.")

    try:
        db.flush()

        if events_created > 0:
            extract_entities_and_relationships(db, investigation_id, evidence_file_id=evidence_file.id)

        record_audit_event(
            db,
            action="evidence.upload",
            target_type="evidence_file",
            target_id=evidence_file.id,
            investigation_id=investigation_id,
            outcome="success" if evidence_file.parse_status == "parsed" else "failed",
            details={
                "sha256": sha256,
                "file_type": evidence_file.file_type,
                "events_created": events_created,
                "duplicate_of": prior_dup_id,
            },
        )
        db.commit()
    except Exception:
        # Catastrophic failure past this point (e.g. entity extraction
        # raising) must not leave an orphaned artifact on disk once the DB
        # transaction is rolled back: the EvidenceFile/ForensicEvent rows
        # this file backs will no longer exist, so the raw bytes must not
        # either. Best-effort cleanup - a failure to remove the file here
        # must not mask the original error.
        db.rollback()
        try:
            if os.path.exists(stored_path):
                os.chmod(stored_path, 0o600)
            os.remove(stored_path)
        except OSError:
            pass
        raise

    db.refresh(evidence_file)
    return evidence_file, events_created, warnings
