"""Import every model so Base.metadata is complete (required by Alembic)."""
from app.models.user import User  # noqa: F401
from app.models.investigation import Investigation  # noqa: F401
from app.models.evidence_file import EvidenceFile  # noqa: F401
from app.models.forensic_event import ForensicEvent  # noqa: F401
from app.models.entity import Entity  # noqa: F401
from app.models.relationship import Relationship  # noqa: F401
from app.models.vector_index import VectorIndex, VectorIndexEntry  # noqa: F401

__all__ = ["User", "Investigation", "EvidenceFile", "ForensicEvent", "Entity", "Relationship", "VectorIndex", "VectorIndexEntry"]
