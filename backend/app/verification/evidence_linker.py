"""
FUTURE INTEGRATION POINT (Phase 7). Will resolve the evidence_ids referenced
by a Claim back into the actual ForensicEvent rows they point to, so the
verifier can check the claim text against real event data rather than
trusting the agent's citation.
"""
from sqlalchemy.orm import Session

from app.verification.claim import Claim


class EvidenceLinker:
    def resolve(self, db: Session, claim: Claim):
        raise NotImplementedError("Evidence linking is a Phase 7 roadmap item")
