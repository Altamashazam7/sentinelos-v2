"""In-process LiteLLM router with scrubbing, bounded retry, JSON repair and cost ledger.

Production flow for a structured LLM call (``complete_json``):

1. Prompts are scrubbed (secrets + emails) **before** anything is sent to LiteLLM.
2. Models are tried in configured order (``LLM_MODEL`` then ``LLM_FALLBACK_MODELS``).
   Supported LiteLLM provider strings include NVIDIA NIM (``nvidia_nim/...``), Claude
   (``anthropic/...``), Gemini (``gemini/...``), OpenAI (``openai/...``), OpenRouter
   (``openrouter/...``) and local Ollama (``ollama/...`` / ``ollama_chat/...``).
3. Each provider call is retried with bounded exponential backoff on transient failures
   (timeouts, connection errors, HTTP 408 / 429 / 5xx). Non-transient errors move directly
   to the next fallback model.
4. Every completed provider response (including repair calls) is metered into
   ``usage_ledger`` with provider, model, token counts and estimated USD cost.
5. The response is parsed strictly as JSON and validated with the requested Pydantic
   model. On failure, exactly **one** repair request is sent with the validation error and
   the invalid draft; if that still fails, :class:`LLMSchemaError` is raised so the
   pipeline can visibly block the incident.

When ``org.zero_prompt_logging`` is true the LiteLLM call receives
``turn_off_message_logging=True`` and telemetry records metadata only.
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
import random
import re
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any
from uuid import UUID

import httpx
from pydantic import BaseModel, ValidationError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import get_session_factory
from app.models import Organization, UsageEventType, UsageLedger
from app.security import scrub_text
from app.services.telemetry import LLMTraceEvent, Telemetry
from app.settings import Settings, get_settings

CompletionFunction = Callable[..., Awaitable[Any]]
CostCalculator = Callable[[str, int, int, Any], float]
SleepFunction = Callable[[float], Awaitable[Any]]

MAX_LEDGER_MODEL_LENGTH = 128
MAX_LEDGER_PROVIDER_LENGTH = 64
MAX_ERROR_CHARS = 600
MAX_REPAIR_ERROR_CHARS = 2000
MAX_REPAIR_DRAFT_CHARS = 12_000
MAX_REPAIR_ERRORS = 20
DEFAULT_RETRY_AFTER_MAX_SECONDS = 15.0
DEFAULT_JITTER_FRACTION = 0.25

TRANSIENT_HTTP_STATUS_CODES: frozenset[int] = frozenset({408, 425, 429})

# LiteLLM model-string prefix -> canonical provider slug persisted in usage_ledger.
PROVIDER_PREFIXES: dict[str, str] = {
    "nvidia_nim": "nvidia_nim",
    "gemini": "gemini",
    "anthropic": "anthropic",
    "openai": "openai",
    "openrouter": "openrouter",
    "ollama": "ollama",
    "ollama_chat": "ollama",
}

SUPPORTED_PROVIDERS: tuple[str, ...] = (
    "nvidia_nim",
    "anthropic",
    "gemini",
    "openai",
    "openrouter",
    "ollama",
)

_TRANSIENT_CLASS_NAME_HINTS: tuple[str, ...] = (
    "timeout",
    "ratelimit",
    "serviceunavailable",
    "internalserver",
    "badgateway",
    "apiconnection",
    "connectionerror",
)

_FENCED_JSON_RE = re.compile(r"^```(?:json)?\s*\n?(.*?)\n?\s*```$", re.DOTALL | re.IGNORECASE)

# Gemini 3+/latest models deprecate temperature/top_p/top_k; omit sampling params there.
GEMINI_TEMPERATURE_UNSUPPORTED_PREFIXES: tuple[str, ...] = ("gemini-3", "gemini-4")
GEMINI_TEMPERATURE_UNSUPPORTED_MODELS: frozenset[str] = frozenset(
    {"gemini-flash-latest", "gemini-flash-lite-latest"}
)

_RESPONSE_FORMAT_REJECTION_HINTS: tuple[str, ...] = (
    "response_format",
    "response format",
    "json_object",
    "json mode",
    "json_mode",
    # Groq rejects strict JSON-mode generations that fail its own validator with
    # this error code; degrading to plain JSON output lets the repair flow run.
    "json_validate_failed",
)


# ===========================================================================
# Typed errors
# ===========================================================================
class LLMError(Exception):
    """Base class for typed LLM router failures."""


class LLMConfigurationError(LLMError):
    """Invalid router configuration (no models, bad response_model, ...)."""


class LLMLedgerError(LLMError):
    """A billable LLM response could not be recorded in ``usage_ledger``."""


@dataclass(frozen=True, slots=True)
class ModelCallFailure:
    """Scrubbed summary of one model's exhausted call attempts."""

    model: str
    provider: str
    attempts: int
    error_type: str
    status_code: int | None = None
    message: str = ""


class LLMUnavailableError(LLMError):
    """Every configured model failed before producing a valid response."""

    def __init__(
        self,
        message: str,
        *,
        failures: tuple[ModelCallFailure, ...] = (),
        attempts: int = 0,
        models_tried: tuple[str, ...] = (),
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        cost_usd: float = 0.0,
        ledger_ids: tuple[UUID, ...] = (),
    ) -> None:
        super().__init__(message)
        self.failures = failures
        self.attempts = attempts
        self.models_tried = models_tried
        self.prompt_tokens = prompt_tokens
        self.completion_tokens = completion_tokens
        self.cost_usd = cost_usd
        self.ledger_ids = ledger_ids


class LLMSchemaError(LLMError):
    """The model output failed strict Pydantic validation after the repair retry."""

    def __init__(
        self,
        message: str,
        *,
        task: str,
        provider: str,
        model: str,
        raw_outputs: tuple[str, ...],
        validation_errors: tuple[str, ...],
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        cost_usd: float = 0.0,
        ledger_ids: tuple[UUID, ...] = (),
        attempts: int = 0,
        schema_attempts: int = 0,
    ) -> None:
        super().__init__(message)
        self.task = task
        self.provider = provider
        self.model = model
        self.raw_outputs = raw_outputs
        self.raw_output = raw_outputs[-1] if raw_outputs else ""
        self.validation_errors = validation_errors
        self.validation_error = validation_errors[-1] if validation_errors else ""
        self.prompt_tokens = prompt_tokens
        self.completion_tokens = completion_tokens
        self.cost_usd = cost_usd
        self.ledger_ids = ledger_ids
        self.attempts = attempts
        self.schema_attempts = schema_attempts


# ===========================================================================
# Result types
# ===========================================================================
@dataclass(frozen=True, slots=True)
class LLMResult[TModel: BaseModel]:
    """Validated LLM output plus routing and billing metadata."""

    data: TModel
    task: str
    provider: str
    model: str
    prompt_tokens: int
    completion_tokens: int
    cost_usd: float
    latency_ms: int
    attempts: int
    schema_attempts: int
    repaired: bool
    used_fallback: bool
    ledger_ids: tuple[UUID, ...] = ()

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


@dataclass(frozen=True, slots=True)
class _CallOutcome:
    raw_text: str
    prompt_tokens: int
    completion_tokens: int
    cost_usd: float
    ledger_id: UUID
    attempts: int


class _ModelCallFailed(Exception):
    """Internal signal that one model exhausted its attempts."""

    def __init__(self, failure: ModelCallFailure) -> None:
        super().__init__(failure.message or failure.error_type)
        self.failure = failure


# ===========================================================================
# Pure helpers
# ===========================================================================
def provider_for_model(model: str) -> str:
    """Map a LiteLLM model string to the provider slug recorded in ``usage_ledger``."""

    cleaned = (model or "").strip()
    if not cleaned:
        return "unknown"
    prefix, separator, _rest = cleaned.partition("/")
    if separator:
        mapped = PROVIDER_PREFIXES.get(prefix.lower())
        if mapped is not None:
            return mapped
        return prefix.lower() or "unknown"
    lowered = cleaned.lower()
    if lowered.startswith(("claude", "anthropic")):
        return "anthropic"
    if lowered.startswith(("gemini", "gemma")):
        return "gemini"
    if lowered.startswith(("gpt-", "o1", "o3", "o4", "chatgpt-", "text-embedding")):
        return "openai"
    return "unknown"


def _normalized_model_name(model: str) -> str:
    name = (model or "").strip().lower()
    prefix, separator, rest = name.partition("/")
    if separator and prefix in {"gemini", "google", "vertex_ai"}:
        name = rest
    if name.startswith("models/"):
        name = name[len("models/") :]
    return name


def supports_temperature(model: str) -> bool:
    """Return False for Gemini 3+/latest models where Google deprecates sampling params."""

    name = _normalized_model_name(model)
    if not name.startswith("gemini"):
        return True
    if name.startswith(GEMINI_TEMPERATURE_UNSUPPORTED_PREFIXES):
        return False
    return name not in GEMINI_TEMPERATURE_UNSUPPORTED_MODELS


def _error_search_text(exc: BaseException) -> str:
    """Lowercased concatenation of exception text, body and response payload."""

    fragments: list[str] = [str(exc)]
    for attr in ("message", "body"):
        value = getattr(exc, attr, None)
        if value is None:
            continue
        if isinstance(value, str):
            fragments.append(value)
        else:
            try:
                fragments.append(json.dumps(value, default=str))
            except (TypeError, ValueError):
                fragments.append(str(value))
    response = getattr(exc, "response", None)
    if response is not None:
        try:
            text = getattr(response, "text", None)
        except Exception:
            text = None
        if isinstance(text, str):
            fragments.append(text)
    return " ".join(fragments).lower()


def is_response_format_rejection(exc: BaseException) -> bool:
    """True when a provider/mock rejected ``response_format`` (JSON mode) specifically.

    Also matches Groq's ``400 json_validate_failed`` strict-JSON validation failure,
    which is resolved by retrying once without ``response_format``.
    """

    status_code = extract_status_code(exc)
    if status_code is not None and status_code not in {400, 404, 422}:
        return False
    text = _error_search_text(exc)
    return any(hint in text for hint in _RESPONSE_FORMAT_REJECTION_HINTS)


def _get_field(obj: Any, key: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def extract_response_content(response: Any) -> str:
    """Extract assistant text from a LiteLLM ``ModelResponse`` (or a dict-like double)."""

    choices = _get_field(response, "choices")
    if not choices:
        return ""
    try:
        first = choices[0]
    except (TypeError, IndexError, KeyError):
        return ""
    message = _get_field(first, "message")
    content = _get_field(message, "content") if message is not None else None
    if content is None:
        content = _get_field(first, "text")
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, Sequence) and not isinstance(content, (str, bytes, bytearray)):
        parts: list[str] = []
        for part in content:
            if isinstance(part, str):
                parts.append(part)
            else:
                text = _get_field(part, "text")
                if isinstance(text, str):
                    parts.append(text)
        return "".join(parts)
    return str(content)


def _coerce_token_count(*values: Any) -> int:
    for value in values:
        if value is None or isinstance(value, bool):
            continue
        if isinstance(value, (int, float)):
            numeric = float(value)
            if math.isfinite(numeric):
                return max(0, int(numeric))
    return 0


def extract_token_usage(response: Any) -> tuple[int, int]:
    """Return ``(prompt_tokens, completion_tokens)``; missing usage counts as zero."""

    usage = _get_field(response, "usage")
    if usage is None:
        return 0, 0
    prompt_tokens = _coerce_token_count(
        _get_field(usage, "prompt_tokens"), _get_field(usage, "input_tokens")
    )
    completion_tokens = _coerce_token_count(
        _get_field(usage, "completion_tokens"), _get_field(usage, "output_tokens")
    )
    return prompt_tokens, completion_tokens


def normalize_cost_usd(value: Any) -> float:
    """Coerce a cost value to a finite, non-negative float (0.0 when unusable)."""

    try:
        cost = float(value)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(cost) or cost < 0:
        return 0.0
    return cost


def estimate_cost_usd(
    model: str,
    prompt_tokens: int,
    completion_tokens: int,
    response: Any = None,
) -> float:
    """Estimate USD cost from LiteLLM's reported cost or its local pricing map.

    Returns 0.0 for free/local models (e.g. Ollama) and for models without pricing data.
    """

    hidden = _get_field(response, "_hidden_params")
    if isinstance(hidden, Mapping):
        reported = hidden.get("response_cost")
        if reported is not None:
            return normalize_cost_usd(reported)
    if prompt_tokens <= 0 and completion_tokens <= 0:
        return 0.0
    try:
        import litellm

        prompt_cost, completion_cost = litellm.cost_per_token(
            model=model,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
        )
    except Exception:  # unknown/unmapped model pricing -> no invented cost
        return 0.0
    return normalize_cost_usd((prompt_cost or 0.0) + (completion_cost or 0.0))


def _status_code_from_exception(exc: BaseException) -> int | None:
    for attr in ("status_code", "status", "http_status"):
        value = getattr(exc, attr, None)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    response = getattr(exc, "response", None)
    if response is not None:
        value = getattr(response, "status_code", None)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    return None


def extract_status_code(exc: BaseException, *, _depth: int = 0) -> int | None:
    """Best-effort HTTP status extraction from a provider/LiteLLM exception chain."""

    code = _status_code_from_exception(exc)
    if code is not None or _depth >= 3:
        return code
    for attr in ("__cause__", "__context__"):
        nested = getattr(exc, attr, None)
        if isinstance(nested, BaseException) and nested is not exc:
            nested_code = extract_status_code(nested, _depth=_depth + 1)
            if nested_code is not None:
                return nested_code
    return None


def is_transient_error(exc: BaseException, *, _depth: int = 0) -> bool:
    """True for timeouts, connection failures and HTTP 408 / 429 / 5xx errors."""

    status_code = _status_code_from_exception(exc)
    if status_code is not None:
        return status_code in TRANSIENT_HTTP_STATUS_CODES or 500 <= status_code <= 599
    if isinstance(exc, (TimeoutError, ConnectionError, httpx.TransportError)):
        return True
    class_name = type(exc).__name__.lower()
    if any(hint in class_name for hint in _TRANSIENT_CLASS_NAME_HINTS):
        return True
    if _depth >= 3:
        return False
    for attr in ("__cause__", "__context__"):
        nested = getattr(exc, attr, None)
        if (
            isinstance(nested, BaseException)
            and nested is not exc
            and is_transient_error(nested, _depth=_depth + 1)
        ):
            return True
    return False


def _header_value(headers: Any, name: str) -> Any:
    if headers is None:
        return None
    target = name.lower()
    if isinstance(headers, Mapping):
        for key, value in headers.items():
            if str(key).lower() == target:
                return value
        return None
    getter = getattr(headers, "get", None)
    if callable(getter):
        for candidate in (name, name.lower(), name.upper()):
            try:
                value = getter(candidate)
            except Exception:
                value = None
            if value is not None:
                return value
    return None


def _parse_retry_after_value(raw: Any, *, now: datetime) -> float | None:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        numeric = float(raw)
        if not math.isfinite(numeric):
            return None
        return max(0.0, numeric)
    text = str(raw).strip()
    if not text:
        return None
    try:
        numeric = float(text)
    except ValueError:
        pass
    else:
        if not math.isfinite(numeric):
            return None
        return max(0.0, numeric)
    try:
        parsed = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return max(0.0, (parsed - now).total_seconds())


def extract_retry_after_seconds(
    exc: BaseException,
    *,
    now: datetime | None = None,
    _depth: int = 0,
) -> float | None:
    """Best-effort seconds from a provider ``Retry-After`` header (numeric or HTTP-date)."""

    current_now = now or datetime.now(UTC)
    response = getattr(exc, "response", None)
    for source in (exc, response):
        if source is None:
            continue
        direct = getattr(source, "retry_after", None)
        parsed = _parse_retry_after_value(direct, now=current_now)
        if parsed is not None:
            return parsed
        headers = getattr(source, "headers", None)
        if headers is None and isinstance(source, Mapping):
            headers = source.get("headers")
            if headers is None:
                headers = source
        parsed = _parse_retry_after_value(_header_value(headers, "retry-after"), now=current_now)
        if parsed is not None:
            return parsed
    if _depth < 3:
        for attr in ("__cause__", "__context__"):
            nested = getattr(exc, attr, None)
            if isinstance(nested, BaseException) and nested is not exc:
                parsed = extract_retry_after_seconds(nested, now=current_now, _depth=_depth + 1)
                if parsed is not None:
                    return parsed
    return None


def _redact_sensitive(
    text: str,
    *,
    api_key: str | None = None,
    prompt_contents: Sequence[str] = (),
) -> str:
    cleaned = scrub_text(text)
    if api_key and len(api_key) >= 4:
        cleaned = cleaned.replace(api_key, "[REDACTED:API_KEY]")
    for prompt in prompt_contents:
        if isinstance(prompt, str) and len(prompt) >= 8:
            cleaned = cleaned.replace(prompt, "[REDACTED:PROMPT]")
    return cleaned


def _describe_exception(
    exc: BaseException,
    *,
    api_key: str | None = None,
    prompt_contents: Sequence[str] = (),
) -> str:
    detail = _redact_sensitive(str(exc), api_key=api_key, prompt_contents=prompt_contents).strip()
    described = f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__
    return described[:MAX_ERROR_CHARS]


def _load_json_value(raw_text: str) -> Any:
    text = (raw_text or "").strip()
    if not text:
        raise ValueError("LLM returned an empty response")
    fenced = _FENCED_JSON_RE.match(text)
    if fenced:
        text = fenced.group(1).strip()
        if not text:
            raise ValueError("LLM returned an empty JSON code block")
    return json.loads(text)


def _format_validation_error(exc: Exception) -> str:
    """Scrubbed, bounded validation error text safe to send back to the model or store."""

    raw: str
    if isinstance(exc, ValidationError):
        try:
            lines: list[str] = []
            for item in exc.errors(include_url=False, include_context=False)[:MAX_REPAIR_ERRORS]:
                location = ".".join(str(part) for part in item.get("loc", ())) or "<root>"
                message = str(item.get("msg", "invalid value"))
                input_value = item.get("input")
                input_text = ""
                if input_value is not None:
                    rendered = (
                        input_value
                        if isinstance(input_value, str)
                        else json.dumps(input_value, default=str)
                    )
                    input_text = f" (input={rendered[:200]})"
                lines.append(f"{location}: {message}{input_text}")
            raw = "; ".join(lines)
        except Exception:
            raw = str(exc)
    else:
        detail = str(exc).strip()
        raw = f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__
    cleaned = scrub_text(raw).strip() or "invalid output"
    return cleaned[:MAX_REPAIR_ERROR_CHARS]


def _build_repair_messages(
    base_system: str,
    base_user: str,
    previous_output: str,
    validation_error: str,
) -> list[dict[str, str]]:
    """Conversation for the single repair retry: original prompts + draft + error."""

    assistant_content = scrub_text(previous_output or "").strip()
    if not assistant_content:
        assistant_content = "(empty response)"
    if len(assistant_content) > MAX_REPAIR_DRAFT_CHARS:
        assistant_content = (
            assistant_content[:MAX_REPAIR_DRAFT_CHARS] + "\n...[draft truncated for repair]"
        )
    repair_instruction = (
        "Your previous response did not satisfy the required JSON schema.\n"
        f"Validation error:\n{validation_error}\n\n"
        "Return ONLY a corrected JSON object as a single valid JSON object that strictly "
        "matches the schema. Escape every newline inside string values as \\n and every "
        'double quote inside string values as \\" (for example in unified diff content). '
        "Do not include markdown fences, commentary, or extra keys."
    )
    return [
        {"role": "system", "content": base_system},
        {"role": "user", "content": base_user},
        {"role": "assistant", "content": assistant_content},
        {"role": "user", "content": scrub_text(repair_instruction)},
    ]


def _elapsed_ms(started: float) -> int:
    return max(0, int((time.perf_counter() - started) * 1000))


# ===========================================================================
# Router
# ===========================================================================
class LLMRouter:
    """Async, testable LiteLLM wrapper used by every pipeline stage."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
        completion_fn: CompletionFunction | None = None,
        telemetry: Telemetry | None = None,
        cost_calculator: CostCalculator | None = None,
        sleep_fn: SleepFunction | None = None,
        max_attempts_per_model: int = 3,
        backoff_base_seconds: float = 1.0,
        backoff_max_seconds: float = 15.0,
        timeout_seconds: float | None = None,
        retry_after_max_seconds: float | None = None,
        jitter_fraction: float = DEFAULT_JITTER_FRACTION,
        random_fn: Callable[[], float] | None = None,
    ) -> None:
        if max_attempts_per_model < 1:
            raise ValueError("max_attempts_per_model must be >= 1")
        if backoff_base_seconds < 0:
            raise ValueError("backoff_base_seconds must be >= 0")
        if backoff_max_seconds < 0:
            raise ValueError("backoff_max_seconds must be >= 0")
        if timeout_seconds is not None and timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be > 0")
        if retry_after_max_seconds is not None and retry_after_max_seconds < 0:
            raise ValueError("retry_after_max_seconds must be >= 0")
        if not 0.0 <= jitter_fraction <= 1.0:
            raise ValueError("jitter_fraction must be between 0 and 1")
        self._settings = settings
        self._session_factory = session_factory
        self._completion_fn = completion_fn
        self._telemetry = telemetry
        self._cost_calculator = cost_calculator
        self._sleep_fn = sleep_fn
        self._max_attempts_per_model = max_attempts_per_model
        self._backoff_base_seconds = backoff_base_seconds
        self._backoff_max_seconds = backoff_max_seconds
        self._timeout_seconds = timeout_seconds
        self._retry_after_max_seconds = retry_after_max_seconds
        self._jitter_fraction = jitter_fraction
        self._random_fn = random_fn or random.random
        self._response_format_unsupported_models: set[str] = set()

    def _resolve_timeout_seconds(self, settings: Settings) -> float:
        if self._timeout_seconds is not None:
            return self._timeout_seconds
        configured = float(settings.llm_timeout_seconds)
        return configured if configured > 0 else 60.0

    def _resolve_retry_after_max_seconds(self, settings: Settings) -> float:
        if self._retry_after_max_seconds is not None:
            return max(0.0, float(self._retry_after_max_seconds))
        return max(0.0, float(settings.llm_retry_after_max_seconds))

    # -- outbound invocation -------------------------------------------------
    def _build_provider_kwargs(
        self,
        *,
        model: str,
        messages: list[dict[str, str]],
        zero_prompt_logging: bool,
        api_key: str | None,
        timeout_seconds: float,
    ) -> dict[str, Any]:
        kwargs: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "timeout": timeout_seconds,
            "drop_params": True,
            # LiteLLM must not run its own unbounded retry loop; this router owns retries.
            "num_retries": 0,
            "turn_off_message_logging": bool(zero_prompt_logging),
        }
        if model not in self._response_format_unsupported_models:
            kwargs["response_format"] = {"type": "json_object"}
        if supports_temperature(model):
            kwargs["temperature"] = 0.0
        if api_key:
            kwargs["api_key"] = api_key
        return kwargs

    async def _call_completion(self, **kwargs: Any) -> Any:
        if self._completion_fn is not None:
            return await self._completion_fn(**kwargs)
        # Imported lazily so injected test doubles never initialise the LiteLLM SDK.
        import litellm

        return await litellm.acompletion(**kwargs)

    async def _call_completion_bounded(self, kwargs: dict[str, Any], timeout_seconds: float) -> Any:
        # Every provider call is hard-bounded even if the SDK/provider ignores ``timeout``.
        return await asyncio.wait_for(self._call_completion(**kwargs), timeout=timeout_seconds)

    async def _call_with_format_degrade(
        self, kwargs: dict[str, Any], timeout_seconds: float
    ) -> Any:
        """Run one bounded call; retry once without ``response_format`` if rejected."""

        try:
            return await self._call_completion_bounded(kwargs, timeout_seconds)
        except Exception as exc:
            model = str(kwargs.get("model") or "")
            if "response_format" not in kwargs or not is_response_format_rejection(exc):
                raise
            self._response_format_unsupported_models.add(model)
            degraded = {key: value for key, value in kwargs.items() if key != "response_format"}
            return await self._call_completion_bounded(degraded, timeout_seconds)

    def _estimate_cost(
        self,
        model: str,
        prompt_tokens: int,
        completion_tokens: int,
        response: Any,
    ) -> float:
        calculator = self._cost_calculator or estimate_cost_usd
        try:
            return normalize_cost_usd(calculator(model, prompt_tokens, completion_tokens, response))
        except Exception:
            return 0.0

    def _backoff_delay(self, failed_attempt: int) -> float:
        if self._backoff_base_seconds <= 0 or self._backoff_max_seconds <= 0:
            return 0.0
        raw = self._backoff_base_seconds * (2 ** max(0, failed_attempt - 1))
        bounded = min(self._backoff_max_seconds, raw)
        if self._jitter_fraction <= 0:
            return bounded
        sample = self._random_fn()
        if not isinstance(sample, (int, float)) or not math.isfinite(float(sample)):
            sample = 0.0
        sample = min(1.0, max(0.0, float(sample)))
        return bounded * (1.0 - self._jitter_fraction * sample)

    def _retry_delay(
        self,
        exc: BaseException,
        failed_attempt: int,
        *,
        retry_after_max_seconds: float,
    ) -> float:
        delay = self._backoff_delay(failed_attempt)
        retry_after = extract_retry_after_seconds(exc)
        if retry_after is not None:
            capped = min(retry_after, max(0.0, retry_after_max_seconds))
            delay = max(delay, capped)
        return delay

    async def _record_usage(
        self,
        *,
        org_id: UUID,
        incident_id: UUID | None,
        provider: str,
        model: str,
        prompt_tokens: int,
        completion_tokens: int,
        cost_usd: float,
    ) -> UUID:
        factory = self._session_factory or get_session_factory()
        created_at = datetime.now(UTC)
        entry = UsageLedger(
            org_id=org_id,
            incident_id=incident_id,
            event_type=UsageEventType.LLM_CALL.value,
            provider=provider[:MAX_LEDGER_PROVIDER_LENGTH],
            model=model[:MAX_LEDGER_MODEL_LENGTH],
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            cost_usd=cost_usd,
            billing_period=created_at.strftime("%Y-%m"),
            created_at=created_at,
        )
        try:
            async with factory() as session:
                session.add(entry)
                await session.flush()
                ledger_id = entry.id
                await session.commit()
        except Exception as exc:
            raise LLMLedgerError(
                f"Failed to record LLM usage in usage_ledger: {type(exc).__name__}"
            ) from exc
        return ledger_id

    @staticmethod
    def _model_failed(
        model: str,
        provider: str,
        attempts: int,
        exc: BaseException,
        *,
        api_key: str | None = None,
        prompt_contents: Sequence[str] = (),
        include_detail: bool = True,
    ) -> _ModelCallFailed:
        return _ModelCallFailed(
            ModelCallFailure(
                model=model,
                provider=provider,
                attempts=attempts,
                error_type=type(exc).__name__,
                status_code=extract_status_code(exc),
                message=(
                    _describe_exception(
                        exc,
                        api_key=api_key,
                        prompt_contents=prompt_contents,
                    )
                    if include_detail
                    else ""
                ),
            )
        )

    async def _invoke_with_retries(
        self,
        *,
        model: str,
        provider: str,
        messages: list[dict[str, str]],
        zero_prompt_logging: bool,
        api_key: str | None,
        timeout_seconds: float,
        retry_after_max_seconds: float,
        org_id: UUID,
        incident_id: UUID | None,
    ) -> _CallOutcome:
        attempts = 0
        last_exc: Exception | None = None
        sleep_fn = self._sleep_fn or asyncio.sleep
        prompt_contents = tuple(
            str(message.get("content", "")) for message in messages if message.get("content")
        )
        for attempt_index in range(1, self._max_attempts_per_model + 1):
            attempts = attempt_index
            request_messages = [
                {"role": str(message["role"]), "content": str(message["content"])}
                for message in messages
            ]
            kwargs = self._build_provider_kwargs(
                model=model,
                messages=request_messages,
                zero_prompt_logging=zero_prompt_logging,
                api_key=api_key,
                timeout_seconds=timeout_seconds,
            )
            try:
                response = await self._call_with_format_degrade(kwargs, timeout_seconds)
            except Exception as exc:
                last_exc = exc
                if not is_transient_error(exc):
                    raise self._model_failed(
                        model,
                        provider,
                        attempts,
                        exc,
                        api_key=api_key,
                        prompt_contents=prompt_contents,
                        include_detail=not zero_prompt_logging,
                    ) from exc
                if attempt_index >= self._max_attempts_per_model:
                    break
                delay = self._retry_delay(
                    exc,
                    attempt_index,
                    retry_after_max_seconds=retry_after_max_seconds,
                )
                if delay > 0:
                    await sleep_fn(delay)
            else:
                raw_text = extract_response_content(response)
                prompt_tokens, completion_tokens = extract_token_usage(response)
                cost_usd = self._estimate_cost(model, prompt_tokens, completion_tokens, response)
                ledger_id = await self._record_usage(
                    org_id=org_id,
                    incident_id=incident_id,
                    provider=provider,
                    model=model,
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                    cost_usd=cost_usd,
                )
                return _CallOutcome(
                    raw_text=raw_text,
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                    cost_usd=cost_usd,
                    ledger_id=ledger_id,
                    attempts=attempts,
                )
        if last_exc is not None:
            raise self._model_failed(
                model,
                provider,
                attempts,
                last_exc,
                api_key=api_key,
                prompt_contents=prompt_contents,
                include_detail=not zero_prompt_logging,
            ) from last_exc
        raise _ModelCallFailed(
            ModelCallFailure(
                model=model,
                provider=provider,
                attempts=attempts,
                error_type="NoAttemptsMade",
            )
        )

    # -- public entrypoint ---------------------------------------------------
    async def complete_json[TModel: BaseModel](
        self,
        task: str,
        system_prompt: str,
        user_prompt: str,
        response_model: type[TModel],
        org: Organization,
        incident_id: UUID | None = None,
    ) -> LLMResult[TModel]:
        """Call an LLM with a scrubbed prompt and return a strictly validated model.

        Raises:
            LLMConfigurationError: no models configured or invalid arguments.
            LLMSchemaError: invalid output persisted after the single repair retry.
            LLMUnavailableError: every configured model failed at the provider level.
            LLMLedgerError: a completed response could not be recorded in usage_ledger.
        """

        if not (isinstance(response_model, type) and issubclass(response_model, BaseModel)):
            raise LLMConfigurationError("response_model must be a Pydantic BaseModel subclass")

        settings = self._settings or get_settings()
        telemetry = self._telemetry or Telemetry(settings)
        models = settings.llm_model_chain
        if not models:
            raise LLMConfigurationError(
                "No LLM models are configured (set LLM_MODEL and optionally LLM_FALLBACK_MODELS)"
            )

        org_id = org.id
        if not isinstance(org_id, UUID):
            raise LLMConfigurationError("org must be a persisted Organization with a UUID id")
        incident_uuid = incident_id
        incident_label = str(incident_uuid) if incident_uuid is not None else None
        zero_prompt_logging = bool(org.zero_prompt_logging)
        task_name = (task or "").strip() or "unspecified"

        # Scrub before anything can leave the process (LiteLLM egress and telemetry).
        scrubbed_system = scrub_text(system_prompt or "")
        scrubbed_user = scrub_text(user_prompt or "")
        base_messages: list[dict[str, str]] = [
            {"role": "system", "content": scrubbed_system},
            {"role": "user", "content": scrubbed_user},
        ]
        api_key = settings.llm_api_key.get_secret_value().strip() or None
        timeout_seconds = self._resolve_timeout_seconds(settings)
        retry_after_max_seconds = self._resolve_retry_after_max_seconds(settings)
        started = time.perf_counter()

        total_prompt_tokens = 0
        total_completion_tokens = 0
        total_cost_usd = 0.0
        ledger_ids: list[UUID] = []
        total_attempts = 0
        failures: list[ModelCallFailure] = []
        models_tried: list[str] = []

        for model_index, model in enumerate(models):
            provider = provider_for_model(model)
            models_tried.append(model)
            current_messages = base_messages
            schema_attempts = 0
            repaired = False
            raw_outputs: list[str] = []
            validation_errors: list[str] = []

            for schema_attempt in (1, 2):
                schema_attempts = schema_attempt
                try:
                    outcome = await self._invoke_with_retries(
                        model=model,
                        provider=provider,
                        messages=current_messages,
                        zero_prompt_logging=zero_prompt_logging,
                        api_key=api_key,
                        timeout_seconds=timeout_seconds,
                        retry_after_max_seconds=retry_after_max_seconds,
                        org_id=org_id,
                        incident_id=incident_uuid,
                    )
                except _ModelCallFailed as failed:
                    failures.append(failed.failure)
                    total_attempts += failed.failure.attempts
                    break

                total_attempts += outcome.attempts
                total_prompt_tokens += outcome.prompt_tokens
                total_completion_tokens += outcome.completion_tokens
                total_cost_usd += outcome.cost_usd
                ledger_ids.append(outcome.ledger_id)

                try:
                    parsed = _load_json_value(outcome.raw_text)
                    data = response_model.model_validate(parsed)
                except ValueError as exc:
                    scrubbed_raw = scrub_text(outcome.raw_text)
                    raw_outputs.append(scrubbed_raw)
                    error_text = _format_validation_error(exc)
                    validation_errors.append(error_text)
                    if schema_attempt == 1:
                        repaired = True
                        current_messages = _build_repair_messages(
                            scrubbed_system, scrubbed_user, outcome.raw_text, error_text
                        )
                        continue

                    latency_ms = _elapsed_ms(started)
                    await telemetry.trace_llm_call(
                        LLMTraceEvent(
                            task=task_name,
                            provider=provider,
                            model=model,
                            prompt_tokens=total_prompt_tokens,
                            completion_tokens=total_completion_tokens,
                            cost_usd=total_cost_usd,
                            latency_ms=latency_ms,
                            schema_passed=False,
                            schema_attempts=schema_attempts,
                            attempts=total_attempts,
                            repaired=True,
                            used_fallback=model_index > 0,
                            zero_prompt_logging=zero_prompt_logging,
                            org_id=str(org_id),
                            incident_id=incident_label,
                            input_messages=tuple(current_messages),
                            output_text=outcome.raw_text,
                            error_type="schema_validation_failed",
                            error_message=error_text,
                        )
                    )
                    telemetry.log(
                        "llm_schema_failed",
                        level=logging.ERROR,
                        task=task_name,
                        org_id=str(org_id),
                        incident_id=incident_label,
                        provider=provider,
                        model=model,
                        attempts=total_attempts,
                        schema_attempts=schema_attempts,
                        prompt_tokens=total_prompt_tokens,
                        completion_tokens=total_completion_tokens,
                        cost_usd=total_cost_usd,
                        latency_ms=latency_ms,
                        zero_prompt_logging=zero_prompt_logging,
                        error="schema_validation_failed" if zero_prompt_logging else error_text,
                    )
                    raise LLMSchemaError(
                        f"LLM output for task '{task_name}' failed {response_model.__name__} "
                        f"validation after repair retry: {error_text[:300]}",
                        task=task_name,
                        provider=provider,
                        model=model,
                        raw_outputs=tuple(raw_outputs),
                        validation_errors=tuple(validation_errors),
                        prompt_tokens=total_prompt_tokens,
                        completion_tokens=total_completion_tokens,
                        cost_usd=total_cost_usd,
                        ledger_ids=tuple(ledger_ids),
                        attempts=total_attempts,
                        schema_attempts=schema_attempts,
                    ) from None

                latency_ms = _elapsed_ms(started)
                result: LLMResult[TModel] = LLMResult(
                    data=data,
                    task=task_name,
                    provider=provider,
                    model=model,
                    prompt_tokens=total_prompt_tokens,
                    completion_tokens=total_completion_tokens,
                    cost_usd=total_cost_usd,
                    latency_ms=latency_ms,
                    attempts=total_attempts,
                    schema_attempts=schema_attempts,
                    repaired=repaired,
                    used_fallback=model_index > 0,
                    ledger_ids=tuple(ledger_ids),
                )
                await telemetry.trace_llm_call(
                    LLMTraceEvent(
                        task=task_name,
                        provider=provider,
                        model=model,
                        prompt_tokens=total_prompt_tokens,
                        completion_tokens=total_completion_tokens,
                        cost_usd=total_cost_usd,
                        latency_ms=latency_ms,
                        schema_passed=True,
                        schema_attempts=schema_attempts,
                        attempts=total_attempts,
                        repaired=repaired,
                        used_fallback=model_index > 0,
                        zero_prompt_logging=zero_prompt_logging,
                        org_id=str(org_id),
                        incident_id=incident_label,
                        input_messages=tuple(current_messages),
                        output_text=outcome.raw_text,
                    )
                )
                telemetry.log(
                    "llm_call_completed",
                    level=logging.INFO,
                    task=task_name,
                    org_id=str(org_id),
                    incident_id=incident_label,
                    provider=provider,
                    model=model,
                    attempts=total_attempts,
                    schema_attempts=schema_attempts,
                    repaired=repaired,
                    used_fallback=model_index > 0,
                    schema_passed=True,
                    prompt_tokens=total_prompt_tokens,
                    completion_tokens=total_completion_tokens,
                    cost_usd=total_cost_usd,
                    latency_ms=latency_ms,
                    zero_prompt_logging=zero_prompt_logging,
                )
                return result

        # Every configured model failed at the provider/transport level.
        latency_ms = _elapsed_ms(started)
        tried = tuple(models_tried)
        last_model = tried[-1] if tried else ""
        last_provider = provider_for_model(last_model) if last_model else "unknown"
        failure_summary = "; ".join(
            f"{failure.model} [{failure.provider}] {failure.error_type}"
            + (f" (status={failure.status_code})" if failure.status_code is not None else "")
            + f" after {failure.attempts} attempt(s)"
            for failure in failures
        )
        message = (
            f"All configured LLM models failed for task '{task_name}': {failure_summary}"
            if failure_summary
            else f"All configured LLM models failed for task '{task_name}'"
        )
        error_detail = "; ".join(
            f"{failure.error_type}: {failure.message}" for failure in failures
        )[:MAX_ERROR_CHARS]
        await telemetry.trace_llm_call(
            LLMTraceEvent(
                task=task_name,
                provider=last_provider,
                model=last_model,
                prompt_tokens=total_prompt_tokens,
                completion_tokens=total_completion_tokens,
                cost_usd=total_cost_usd,
                latency_ms=latency_ms,
                schema_passed=False,
                schema_attempts=0,
                attempts=total_attempts,
                repaired=False,
                used_fallback=len(tried) > 1,
                zero_prompt_logging=zero_prompt_logging,
                org_id=str(org_id),
                incident_id=incident_label,
                input_messages=tuple(base_messages),
                output_text=None,
                error_type="llm_unavailable",
                error_message=error_detail,
            )
        )
        telemetry.log(
            "llm_call_failed",
            level=logging.ERROR,
            task=task_name,
            org_id=str(org_id),
            incident_id=incident_label,
            models_tried=list(tried),
            attempts=total_attempts,
            failures=[
                {
                    "model": failure.model,
                    "provider": failure.provider,
                    "error_type": failure.error_type,
                    "status_code": failure.status_code,
                    "attempts": failure.attempts,
                    "message": "" if zero_prompt_logging else failure.message,
                }
                for failure in failures
            ],
            prompt_tokens=total_prompt_tokens,
            completion_tokens=total_completion_tokens,
            cost_usd=total_cost_usd,
            latency_ms=latency_ms,
            zero_prompt_logging=zero_prompt_logging,
        )
        raise LLMUnavailableError(
            message,
            failures=tuple(failures),
            attempts=total_attempts,
            models_tried=tried,
            prompt_tokens=total_prompt_tokens,
            completion_tokens=total_completion_tokens,
            cost_usd=total_cost_usd,
            ledger_ids=tuple(ledger_ids),
        )


async def complete_json[TModel: BaseModel](
    task: str,
    system_prompt: str,
    user_prompt: str,
    response_model: type[TModel],
    org: Organization,
    incident_id: UUID | None = None,
) -> LLMResult[TModel]:
    """Module-level convenience wrapper using current settings and the app DB engine."""

    router = LLMRouter()
    return await router.complete_json(
        task, system_prompt, user_prompt, response_model, org, incident_id
    )
