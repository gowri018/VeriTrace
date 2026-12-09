"""
FUTURE INTEGRATION POINT (Phase 7 + Phase 8 Explainable AI).

Will check each agent-produced Claim against its linked evidence and assign
a VerificationStatus (SUPPORTED / PARTIALLY_SUPPORTED / UNSUPPORTED /
CONTRADICTED). This is what makes the platform "verifiable" rather than
just an LLM narrating over a graph. Not implemented in Phase 1.
"""
from sqlalchemy.orm import Session

from app.verification.claim import Claim, VerificationStatus


class Verifier:
    def verify(self, db: Session, claim: Claim) -> VerificationStatus:
        raise NotImplementedError("Claim verification is a Phase 7 roadmap item")
