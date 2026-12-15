"""
Provider-agnostic LLM abstraction (Phase 3).

Defines the clean interface (`BaseLLMProvider`, `LLMResponse`, `LLMConfig`)
used by Phase 3 investigation agents so no agent is hardwired to a single vendor.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field


@dataclass(frozen=True)
class LLMConfig:
    provider: str
    model: str
    mode: str  # "deterministic" | "llm"
    base_url: str | None = None
    temperature: float = 0.0
    timeout_seconds: float = 30.0


@dataclass(frozen=True)
class LLMResponse:
    content: str
    provider: str
    model: str
    mode: str  # "deterministic" | "llm"
    is_deterministic: bool
    usage: dict[str, int] = field(default_factory=dict)


class LLMProviderError(RuntimeError):
    """Raised when a configured external LLM provider fails."""


class BaseLLMProvider(ABC):
    """Abstract base class for LLM providers and deterministic development mode."""

    @property
    @abstractmethod
    def config(self) -> LLMConfig:
        ...

    @property
    def is_deterministic(self) -> bool:
        return self.config.mode == "deterministic"

    @abstractmethod
    def generate(self, system_prompt: str, user_prompt: str, *, context_data: dict | None = None) -> LLMResponse:
        ...
