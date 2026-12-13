"""Nebius Token Factory open-model client with real runtime telemetry."""

from __future__ import annotations

import asyncio
import time
from typing import Any

from openai import AsyncOpenAI

from .config import Settings


class NebiusClient:
    """Server-side Nebius Token Factory client using OpenAI-compatible SDK."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._client: AsyncOpenAI | None = None
        if settings.nebius_api_key:
            self._client = AsyncOpenAI(
                base_url=settings.nebius_base_url,
                api_key=settings.nebius_api_key,
                timeout=settings.nebius_timeout_seconds,
            )

    async def complete(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        fallback_text: str,
        max_tokens: int = 600,
        temperature: float = 0.2,
        timeout_override: float | None = None,
    ) -> dict[str, Any]:
        """Call Nebius Token Factory and return text + live {model, latencyMs, tokensPerSec} badge."""
        if not self._client or not self.settings.nebius_model_id:
            return {
                "text": fallback_text,
                "telemetry": {
                    "model": self.settings.nebius_model_id or "unconfigured",
                    "latencyMs": 0,
                    "tokensPerSec": 0.0,
                    "promptTokens": 0,
                    "completionTokens": 0,
                    "simulated": True,
                    "fallback": True,
                    "reason": "NEBIUS_API_KEY not configured",
                },
            }

        req_timeout = self.settings.nebius_timeout_seconds
        if timeout_override is not None:
            req_timeout = max(0.5, min(req_timeout, timeout_override))

        started = time.perf_counter()
        try:
            completion = await asyncio.wait_for(
                self._client.chat.completions.create(
                    model=self.settings.nebius_model_id,
                    messages=[
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    max_tokens=max_tokens,
                    temperature=temperature,
                    timeout=req_timeout,
                    extra_body={"chat_template_kwargs": {"thinking": False}},
                ),
                timeout=req_timeout + 0.2,
            )
            latency_ms = max(1, int((time.perf_counter() - started) * 1000))
            msg = completion.choices[0].message if completion.choices else None
            content = (msg.content or "").strip() if msg else ""
            if not content:
                return {
                    "text": fallback_text,
                    "telemetry": {
                        "model": completion.model or self.settings.nebius_model_id,
                        "latencyMs": latency_ms,
                        "tokensPerSec": 0.0,
                        "promptTokens": completion.usage.prompt_tokens if completion.usage else 0,
                        "completionTokens": completion.usage.completion_tokens if completion.usage else 0,
                        "simulated": False,
                        "fallback": True,
                        "reason": "empty_completion_content",
                    },
                }

            usage = completion.usage
            comp_tokens = usage.completion_tokens if usage and usage.completion_tokens else 0
            prompt_tokens = usage.prompt_tokens if usage and usage.prompt_tokens else 0
            tps = round(comp_tokens / (latency_ms / 1000.0), 1) if comp_tokens and latency_ms else 0.0

            return {
                "text": content,
                "telemetry": {
                    "model": completion.model or self.settings.nebius_model_id,
                    "latencyMs": latency_ms,
                    "tokensPerSec": tps,
                    "promptTokens": prompt_tokens,
                    "completionTokens": comp_tokens,
                    "simulated": False,
                    "fallback": False,
                },
            }
        except Exception as exc:
            latency_ms = max(1, int((time.perf_counter() - started) * 1000))
            return {
                "text": fallback_text,
                "telemetry": {
                    "model": self.settings.nebius_model_id,
                    "latencyMs": latency_ms,
                    "tokensPerSec": 0.0,
                    "promptTokens": 0,
                    "completionTokens": 0,
                    "simulated": False,
                    "fallback": True,
                    "reason": type(exc).__name__,
                },
            }
