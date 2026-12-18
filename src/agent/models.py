from __future__ import annotations

import threading
from typing import Any, Callable, Dict, Literal, Optional, Sequence, Type, TypeVar

from langchain_google_genai import ChatGoogleGenerativeAI
from pydantic import BaseModel

from src.config import Settings, get_settings

T = TypeVar("T", bound=BaseModel)


class ModelConfigurationError(RuntimeError):
    """Raised when LLM API credentials are missing or invalid."""


class BudgetExceededError(RuntimeError):
    """Raised when the global session token cap (`MAX_SESSION_TOKENS`) is reached."""


class SessionTokenTracker:
    """Thread-safe cumulative token & session budget tracker across Scout & Reasoning models."""

    def __init__(self, max_session_tokens: int = 150_000) -> None:
        self.max_session_tokens = max(1, int(max_session_tokens))
        self._lock = threading.Lock()
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.total_tokens = 0
        self.scout_tokens = 0
        self.reasoning_tokens = 0
        self.calls_count = 0

    def is_budget_exceeded(self) -> bool:
        with self._lock:
            return self.total_tokens >= self.max_session_tokens

    def record(
        self,
        role: Literal["scout", "reasoning", "critic"],
        prompt_tokens: int,
        completion_tokens: int,
    ) -> Dict[str, Any]:
        p = max(0, int(prompt_tokens))
        c = max(0, int(completion_tokens))
        tot = p + c
        with self._lock:
            self.prompt_tokens += p
            self.completion_tokens += c
            self.total_tokens += tot
            self.calls_count += 1
            if role == "scout":
                self.scout_tokens += tot
            else:
                self.reasoning_tokens += tot
        return self.snapshot()

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            pct = min(
                100.0,
                round((self.total_tokens / self.max_session_tokens) * 100.0, 2),
            )
            return {
                "prompt_tokens": self.prompt_tokens,
                "completion_tokens": self.completion_tokens,
                "total_tokens": self.total_tokens,
                "max_tokens": self.max_session_tokens,
                "percent_used": pct,
                "scout_tokens": self.scout_tokens,
                "reasoning_tokens": self.reasoning_tokens,
                "calls_count": self.calls_count,
                "budget_exceeded": self.total_tokens >= self.max_session_tokens,
            }


def _extract_usage_from_message(raw_msg: Any, fallback_prompt_chars: int = 0) -> tuple[int, int]:
    """Extract `(prompt_tokens, completion_tokens)` from LangChain AIMessage metadata."""
    if raw_msg is not None:
        usage = getattr(raw_msg, "usage_metadata", None)
        if isinstance(usage, dict):
            inp = int(usage.get("input_tokens") or usage.get("prompt_tokens") or 0)
            out = int(usage.get("output_tokens") or usage.get("completion_tokens") or 0)
            if inp or out:
                return inp, out
        resp_meta = getattr(raw_msg, "response_metadata", None)
        if isinstance(resp_meta, dict):
            u2 = resp_meta.get("usage_metadata") or resp_meta.get("token_usage") or {}
            if isinstance(u2, dict):
                inp = int(
                    u2.get("prompt_token_count")
                    or u2.get("input_tokens")
                    or u2.get("prompt_tokens")
                    or 0
                )
                out = int(
                    u2.get("candidates_token_count")
                    or u2.get("output_tokens")
                    or u2.get("completion_tokens")
                    or 0
                )
                if inp or out:
                    return inp, out
    # Conservative fallback estimate if provider omits metadata
    est_in = max(1, fallback_prompt_chars // 4) if fallback_prompt_chars else 0
    return est_in, 0


class ModelRouter:
    """
    Dual-Model LLM Router:
      - Fast Scout Model (default: gemini-2.5-flash) for log parsing, file window selection, and tool routing.
      - Deep Reasoning Model (default: gemini-2.5-pro) for root-cause localization, repro tests, patching, and Critic review.
    """

    def __init__(self, settings: Optional[Settings] = None) -> None:
        self.settings = settings or get_settings()

    def ensure_api_key(self) -> str:
        key = (self.settings.google_api_key or "").strip()
        if not key or key == "your-google-api-key-here":
            raise ModelConfigurationError(
                "GOOGLE_API_KEY is not configured. Set a valid Gemini API key in `.env`."
            )
        return key

    def get_scout_model(self, temperature: float = 0.0) -> ChatGoogleGenerativeAI:
        api_key = self.ensure_api_key()
        return ChatGoogleGenerativeAI(
            model=self.settings.scout_model,
            google_api_key=api_key,
            temperature=temperature,
            max_retries=2,
        )

    def get_reasoning_model(self, temperature: float = 0.1) -> ChatGoogleGenerativeAI:
        api_key = self.ensure_api_key()
        return ChatGoogleGenerativeAI(
            model=self.settings.reasoning_model,
            google_api_key=api_key,
            temperature=temperature,
            max_retries=2,
        )

    def get_critic_model(self) -> ChatGoogleGenerativeAI:
        """Independent zero-temperature reasoning model instance acting as the Diff Critic."""
        return self.get_reasoning_model(temperature=0.0)

    def invoke_structured(
        self,
        role: Literal["scout", "reasoning", "critic"],
        schema: Type[T],
        messages: Sequence[tuple[str, str]],
        token_tracker: Optional[SessionTokenTracker] = None,
        on_token_update: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> T:
        """
        Invoke a structured-output model call while enforcing `SessionTokenTracker`
        budget caps and streaming updated token counts.
        """
        if token_tracker is not None and token_tracker.is_budget_exceeded():
            raise BudgetExceededError(
                f"Session token budget ({token_tracker.max_session_tokens}) exhausted."
            )

        if role == "scout":
            model = self.get_scout_model()
        elif role == "critic":
            model = self.get_critic_model()
        else:
            model = self.get_reasoning_model()

        runnable = model.with_structured_output(schema, include_raw=True)
        result = runnable.invoke(list(messages))

        if isinstance(result, dict) and "parsed" in result:
            raw_msg = result.get("raw")
            parsed = result.get("parsed")
            parsing_err = result.get("parsing_error")
            if parsed is None and parsing_err is not None:
                raise RuntimeError(f"Structured output parsing failed: {parsing_err}")
        else:
            raw_msg = None
            parsed = result

        if token_tracker is not None:
            prompt_chars = sum(len(m[1]) for m in messages)
            p_tok, c_tok = _extract_usage_from_message(raw_msg, fallback_prompt_chars=prompt_chars)
            snap = token_tracker.record(role, p_tok, c_tok)
            if on_token_update is not None:
                on_token_update(snap)

        return parsed  # type: ignore[return-value]
