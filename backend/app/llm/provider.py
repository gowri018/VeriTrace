"""
LLM Provider implementations & environment-based factory (Phase 3).

Supports:
  1. `OpenAICompatibleLLMProvider`: any OpenAI-compatible chat completions API
     configured via `LLM_API_KEY`, `LLM_BASE_URL`, `LLM_MODEL`.
  2. `DeterministicLLMProvider`: explicit deterministic development mode used when
     no LLM API key is configured (or `LLM_PROVIDER=deterministic`). Never
     fabricates AI reasoning — formats grounded facts directly from `context_data`
     and labels every output clearly as deterministic mode.
"""
from __future__ import annotations

import json
import logging

import httpx

from app.core.config import Settings, get_settings
from app.llm.base import BaseLLMProvider, LLMConfig, LLMProviderError, LLMResponse

logger = logging.getLogger(__name__)


class DeterministicLLMProvider(BaseLLMProvider):
    """Explicit deterministic development mode (no external LLM API key required)."""

    def __init__(self, model_label: str = "deterministic-rule-synthesizer"):
        self._config = LLMConfig(
            provider="deterministic",
            model=model_label,
            mode="deterministic",
        )

    @property
    def config(self) -> LLMConfig:
        return self._config

    def generate(self, system_prompt: str, user_prompt: str, *, context_data: dict | None = None) -> LLMResponse:
        # Never invent facts or pretend to be an LLM: summarize strictly what is in context_data.
        data = context_data or {}
        summary_lines = ["[Deterministic Development Mode - No LLM API Key Configured]"]
        if data.get("summary"):
            summary_lines.append(str(data["summary"]))
        elif data:
            summary_lines.append(json.dumps(data, default=str)[:800])
        else:
            summary_lines.append("Structured deterministic analysis executed directly over retrieved GraphRAG records.")
        return LLMResponse(
            content="\n".join(summary_lines),
            provider="deterministic",
            model=self._config.model,
            mode="deterministic",
            is_deterministic=True,
            usage={"prompt_tokens": 0, "completion_tokens": 0},
        )


class OpenAICompatibleLLMProvider(BaseLLMProvider):
    """Calls an OpenAI-compatible `/chat/completions` endpoint via httpx."""

    def __init__(
        self,
        *,
        api_key: str,
        model: str,
        base_url: str = "https://api.openai.com/v1",
        temperature: float = 0.0,
        timeout_seconds: float = 30.0,
        provider_name: str = "openai_compatible",
    ):
        self._api_key = api_key
        self._config = LLMConfig(
            provider=provider_name,
            model=model,
            mode="llm",
            base_url=base_url.rstrip("/"),
            temperature=temperature,
            timeout_seconds=timeout_seconds,
        )

    @property
    def config(self) -> LLMConfig:
        return self._config

    def generate(self, system_prompt: str, user_prompt: str, *, context_data: dict | None = None) -> LLMResponse:
        url = f"{self._config.base_url}/chat/completions"
        payload_user = user_prompt
        if context_data is not None:
            payload_user = f"{user_prompt}\n\nGrounded Context (JSON):\n{json.dumps(context_data, default=str)}"
        try:
            resp = httpx.post(
                url,
                headers={
                    "Authorization": f"Bearer {self._api_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": self._config.model,
                    "temperature": self._config.temperature,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": payload_user},
                    ],
                },
                timeout=self._config.timeout_seconds,
            )
            resp.raise_for_status()
            body = resp.json()
            text = body["choices"][0]["message"]["content"]
            usage = body.get("usage") or {}
            return LLMResponse(
                content=str(text),
                provider=self._config.provider,
                model=self._config.model,
                mode="llm",
                is_deterministic=False,
                usage={
                    "prompt_tokens": int(usage.get("prompt_tokens", 0)),
                    "completion_tokens": int(usage.get("completion_tokens", 0)),
                },
            )
        except Exception as exc:
            raise LLMProviderError(f"LLM request failed ({type(exc).__name__}: {exc})") from exc


def get_llm_provider(settings: Settings | None = None) -> BaseLLMProvider:
    """Factory resolving configured LLM provider or explicit deterministic development mode."""
    cfg = settings or get_settings()
    if cfg.llm_provider == "deterministic":
        return DeterministicLLMProvider()
    if cfg.llm_api_key and cfg.llm_api_key.strip():
        return OpenAICompatibleLLMProvider(
            api_key=cfg.llm_api_key.strip(),
            model=cfg.llm_model,
            base_url=cfg.llm_base_url,
            temperature=cfg.llm_temperature,
            timeout_seconds=cfg.llm_timeout_seconds,
            provider_name=cfg.llm_provider if cfg.llm_provider != "auto" else "openai_compatible",
        )
    if cfg.llm_provider in ("openai", "openai_compatible"):
        logger.warning("LLM_PROVIDER=%s requested but LLM_API_KEY is unset; falling back to deterministic mode", cfg.llm_provider)
    return DeterministicLLMProvider()
