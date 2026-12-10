"""Unified LLM provider factory with strict cost control and deterministic fallback.

Supports switching providers strictly via environment variables:
- LLM_PROVIDER=ollama | gemini | openai_compatible (default: ollama)
- OLLAMA_BASE_URL=http://host.docker.internal:11434
- OLLAMA_MODEL=qwen2.5:7b-instruct
- GEMINI_API_KEY=...
- GEMINI_MODEL=gemini-2.5-flash
- OPENAI_BASE_URL=... / OPENAI_API_KEY=... / OPENAI_MODEL=...
- LLM_MOCK_MODE=true | false

Design guarantees:
1. Event/batch-only calls: tracks call count and prompt bytes for cost auditing.
2. Strict Pydantic v2 Structured Output validation to block hallucinations.
3. Guaranteed static fallback whenever LLM calls fail or return invalid JSON.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Literal, Optional, Tuple, Type, TypeVar

import httpx
from pydantic import BaseModel, ValidationError

T = TypeVar("T", bound=BaseModel)
GenerationSource = Literal["llm", "mock", "static_fallback"]


@dataclass
class LLMConfig:
    """Environment-driven LLM provider configuration."""

    provider: str = "ollama"
    mock_mode: bool = True
    ollama_base_url: str = "http://host.docker.internal:11434"
    ollama_model: str = "qwen2.5:7b-instruct"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"
    openai_base_url: str = ""
    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"
    timeout_seconds: float = 20.0

    @classmethod
    def from_env(cls) -> LLMConfig:
        """Load configuration from environment variables."""
        return cls(
            provider=os.environ.get("LLM_PROVIDER", "ollama").strip().lower(),
            mock_mode=os.environ.get("LLM_MOCK_MODE", "true").strip().lower() == "true",
            ollama_base_url=os.environ.get(
                "OLLAMA_BASE_URL", "http://host.docker.internal:11434"
            ).rstrip("/"),
            ollama_model=os.environ.get("OLLAMA_MODEL", "qwen2.5:7b-instruct"),
            gemini_api_key=os.environ.get("GEMINI_API_KEY", "").strip(),
            gemini_model=os.environ.get("GEMINI_MODEL", "gemini-2.5-flash"),
            openai_base_url=os.environ.get("OPENAI_BASE_URL", "").rstrip("/"),
            openai_api_key=os.environ.get("OPENAI_API_KEY", "").strip(),
            openai_model=os.environ.get("OPENAI_MODEL", "gpt-4o-mini"),
            timeout_seconds=float(os.environ.get("LLM_TIMEOUT_SECONDS", "20.0")),
        )


@dataclass
class LLMUsageStats:
    """Cost and call-frequency audit metrics."""

    total_calls: int = 0
    llm_calls: int = 0
    mock_calls: int = 0
    fallback_calls: int = 0
    total_prompt_bytes: int = 0
    calls_by_task: Dict[str, int] = field(default_factory=dict)


class LLMFactory:
    """Provider-agnostic structured LLM client with Mock and static fallback."""

    def __init__(self, config: Optional[LLMConfig] = None) -> None:
        self.config = config or LLMConfig.from_env()
        self.stats = LLMUsageStats()

    def generate_structured(
        self,
        *,
        task_name: str,
        system_prompt: str,
        user_payload: Dict[str, Any],
        schema_model: Type[T],
        mock_fn: Callable[[Dict[str, Any]], T],
        fallback_fn: Callable[[Dict[str, Any]], T],
    ) -> Tuple[T, GenerationSource]:
        """Invoke LLM with compressed JSON input and validate against Pydantic schema.

        Never raises on provider outages: falls back deterministically to fallback_fn.
        """
        compact_json = json.dumps(user_payload, ensure_ascii=False, separators=(",", ":"))
        self.stats.total_calls += 1
        self.stats.total_prompt_bytes += len(compact_json.encode("utf-8"))
        self.stats.calls_by_task[task_name] = self.stats.calls_by_task.get(task_name, 0) + 1

        if self.config.mock_mode:
            self.stats.mock_calls += 1
            return mock_fn(user_payload), "mock"

        schema_json = json.dumps(schema_model.model_json_schema(), ensure_ascii=False)
        full_prompt = (
            f"{system_prompt}\n\n"
            f"Return ONLY valid JSON matching this JSON Schema:\n{schema_json}\n\n"
            f"Compressed Input Summary:\n{compact_json}"
        )

        try:
            raw_text = self._call_provider(system_prompt, full_prompt)
            parsed = self._extract_json(raw_text)
            validated = schema_model.model_validate(parsed)
            self.stats.llm_calls += 1
            return validated, "llm"
        except (httpx.HTTPError, ValueError, KeyError, ValidationError, RuntimeError):
            self.stats.fallback_calls += 1
            return fallback_fn(user_payload), "static_fallback"

    def _call_provider(self, system_prompt: str, user_prompt: str) -> str:
        """Dispatch to Ollama, Gemini, or OpenAI-compatible REST endpoint."""
        provider = self.config.provider
        if provider == "ollama":
            return self._call_ollama(system_prompt, user_prompt)
        if provider == "gemini":
            return self._call_gemini(system_prompt, user_prompt)
        if provider == "openai_compatible":
            return self._call_openai_compatible(system_prompt, user_prompt)
        raise ValueError(f"Unsupported LLM_PROVIDER: {provider}")

    def _call_ollama(self, system_prompt: str, user_prompt: str) -> str:
        """Call local or LAN Ollama /api/chat endpoint with JSON format lock."""
        url = f"{self.config.ollama_base_url}/api/chat"
        body = {
            "model": self.config.ollama_model,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.1},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        with httpx.Client(timeout=self.config.timeout_seconds) as client:
            resp = client.post(url, json=body)
            resp.raise_for_status()
            data = resp.json()
        return str(data["message"]["content"])

    def _call_gemini(self, system_prompt: str, user_prompt: str) -> str:
        """Call Google Gemini generateContent REST API using gemini-2.5-flash."""
        if not self.config.gemini_api_key:
            raise RuntimeError("GEMINI_API_KEY is not configured.")
        url = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"{self.config.gemini_model}:generateContent"
        )
        headers = {"x-goog-api-key": self.config.gemini_api_key}
        body = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": 0.1,
                "responseMimeType": "application/json",
            },
        }
        with httpx.Client(timeout=self.config.timeout_seconds) as client:
            resp = client.post(url, headers=headers, json=body)
            resp.raise_for_status()
            data = resp.json()
        return str(data["candidates"][0]["content"]["parts"][0]["text"])

    def _call_openai_compatible(self, system_prompt: str, user_prompt: str) -> str:
        """Call OpenAI-compatible /v1/chat/completions endpoint."""
        if not self.config.openai_base_url:
            raise RuntimeError("OPENAI_BASE_URL is not configured.")
        url = f"{self.config.openai_base_url}/v1/chat/completions"
        headers = {}
        if self.config.openai_api_key:
            headers["Authorization"] = f"Bearer {self.config.openai_api_key}"
        body = {
            "model": self.config.openai_model,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        with httpx.Client(timeout=self.config.timeout_seconds) as client:
            resp = client.post(url, headers=headers, json=body)
            resp.raise_for_status()
            data = resp.json()
        return str(data["choices"][0]["message"]["content"])

    @staticmethod
    def _extract_json(raw_text: str) -> Any:
        """Extract JSON object from plain or Markdown-fenced LLM output."""
        text = raw_text.strip()
        if text.startswith("```"):
            lines = text.splitlines()
            if lines and lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            text = "\n".join(lines).strip()
        return json.loads(text)
