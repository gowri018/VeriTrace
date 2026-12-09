import os
import re

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.database import get_db
from app.models.evidence_file import EvidenceFile
from app.models.investigation import Investigation
from app.models.user import User
from app.schemas.evidence import EvidenceFileOut

router = APIRouter(prefix="/evidence", tags=["evidence"])

# Characters allowed in the download filename we hand back to the browser.
# The original filename is untrusted (chosen by whoever uploaded the file),
# so it is sanitized before being echoed in Content-Disposition - it is
# never used to build a filesystem path.
_UNSAFE_DOWNLOAD_CHARS = re.compile(r"[^A-Za-z0-9._\- ]")


def _get_owned_evidence(evidence_id: str, db: Session, user: User) -> EvidenceFile:
    # Ownership is enforced in the query itself: evidence of other users' cases is a 404,
    # not a 403 - this avoids confirming to an unauthorized caller that the ID even exists.
    evidence = db.execute(
        select(EvidenceFile)
        .join(Investigation, Investigation.id == EvidenceFile.investigation_id)
        .where(EvidenceFile.id == evidence_id, Investigation.owner_id == user.id)
    ).scalar_one_or_none()
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence file not found")
    return evidence


@router.get("/{evidence_id}", response_model=EvidenceFileOut)
def get_evidence(evidence_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return _get_owned_evidence(evidence_id, db, user)


@router.get("/{evidence_id}/download")
def download_evidence(evidence_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """Securely returns the original uploaded artifact's raw bytes.

    - Requires authentication + investigation ownership (via `_get_owned_evidence`).
    - Never accepts or exposes a filesystem path from the client: the file
      is located entirely server-side from the stored record, whose name was
      itself generated with a random UUID at upload time (see
      `evidence_service.ingest_evidence_file`) and is never derived from the
      client-supplied filename - path traversal is structurally impossible.
    - Always served as `application/octet-stream` with `Content-Disposition:
      attachment`, regardless of the original declared content type, so a
      browser downloads it rather than rendering/executing it inline.
    - The original filename is sanitized before being echoed back; it is
      display-only and never used to locate the file on disk.
    """
    evidence = _get_owned_evidence(evidence_id, db, user)

    if not os.path.isfile(evidence.stored_path):
        # Should be unreachable in normal operation - the file is written
        # synchronously at upload time and never deleted by the app - but
        # never leak the missing path to the client.
        raise HTTPException(status_code=404, detail="Evidence artifact is not available")

    safe_name = _UNSAFE_DOWNLOAD_CHARS.sub("_", evidence.original_filename).strip() or "evidence"
    return FileResponse(
        path=evidence.stored_path,
        media_type="application/octet-stream",
        filename=safe_name,
    )
