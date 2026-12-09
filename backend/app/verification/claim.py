"""
FUTURE INTEGRATION POINT (Phase 7: Evidence verification + provenance).

A Claim is a single factual assertion an agent makes about an investigation
(e.g. "PowerShell was used to download a payload"). It must always be
traceable to concrete evidence_ids so an analyst - or the verifier below -
can check it, rather than trusting an LLM's narrative at face value.
"""
from dataclasses import dataclass, field
from enum import Enum


class VerificationStatus(str, Enum):
    SUPPORTED = "SUPPORTED"
    PARTIALLY_SUPPORTED = "PARTIALLY_SUPPORTED"
    UNSUPPORTED = "UNSUPPORTED"
    CONTRADICTED = "CONTRADICTED"


@dataclass
class Claim:
    text: str
    evidence_ids: list[str] = field(default_factory=list)
    agent: str | None = None
    status: VerificationStatus | None = None  # populated by verifier.py
