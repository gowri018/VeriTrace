from enum import Enum

from app.verification.claims import ClaimExtractor, ExtractedClaim


class VerificationStatus(str, Enum):
    SUPPORTED = "SUPPORTED"
    PARTIALLY_SUPPORTED = "PARTIALLY_SUPPORTED"
    UNSUPPORTED = "UNSUPPORTED"
    CONTRADICTED = "CONTRADICTED"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


Claim = ExtractedClaim

__all__ = ["VerificationStatus", "Claim", "ExtractedClaim", "ClaimExtractor"]
