"""Import every model so Base.metadata is complete (required by Alembic)."""
from app.models.user import User  # noqa: F401
from app.models.investigation import Investigation  # noqa: F401
from app.models.evidence_file import EvidenceFile  # noqa: F401
from app.models.forensic_event import ForensicEvent  # noqa: F401
from app.models.entity import Entity  # noqa: F401
from app.models.relationship import Relationship  # noqa: F401
from app.models.vector_index import VectorIndex, VectorIndexEntry  # noqa: F401
from app.models.agent_trace import AgentRun, AgentTrace  # noqa: F401
from app.models.finding import Finding  # noqa: F401
from app.models.verification import VerificationClaim  # noqa: F401
from app.models.experiment import ExperimentRun  # noqa: F401
from app.models.audit_log import AuditLog  # noqa: F401

__all__ = [
    "User",
    "Investigation",
    "EvidenceFile",
    "ForensicEvent",
    "Entity",
    "Relationship",
    "VectorIndex",
    "VectorIndexEntry",
    "AgentRun",
    "AgentTrace",
    "Finding",
    "VerificationClaim",
    "ExperimentRun",
    "AuditLog",
]
