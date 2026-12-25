"""Phase 2 tests: LiteLLM router, scrubbing, retries, repair, ledger and telemetry."""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import time
from datetime import UTC, datetime, timedelta
from io import StringIO
from types import SimpleNamespace
from typing import Any
from uuid import UUID

# Keep LiteLLM's pricing map local so tests never attempt a network fetch.
os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")

import httpx  # noqa: E402
import litellm  # noqa: E402
import pytest  # noqa: E402
import respx  # noqa: E402
from litellm.types.utils import Choices, Message, ModelResponse, Usage  # noqa: E402
from pydantic import Field  # noqa: E402
from sqlalchemy import select  # noqa: E402
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker  # noqa: E402

from app import db as app_db  # noqa: E402
from app.models import Incident, IncidentSource, Organization, UsageLedger  # noqa: E402
from app.schemas import StrictLLMModel  # noqa: E402
from app.services import llm_router as llm_router_module  # noqa: E402
from app.services.llm_router import (  # noqa: E402
    SUPPORTED_PROVIDERS,
    LLMConfigurationError,
    LLMLedgerError,
    LLMResult,
    LLMRouter,
    LLMSchemaError,
    LLMUnavailableError,
    estimate_cost_usd,
    extract_response_content,
    extract_retry_after_seconds,
    extract_status_code,
    extract_token_usage,
    is_response_format_rejection,
    is_transient_error,
    normalize_cost_usd,
    provider_for_model,
    supports_temperature,
)
from app.services.telemetry import (  # noqa: E402
    LangfuseHttpHook,
    LLMTraceEvent,
    Telemetry,
    configure_json_logging,
    get_logger,
    log_event,
)
from app.settings import Settings, get_settings  # noqa: E402

# ===========================================================================
# Shared test data and doubles
# ===========================================================================
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
GITHUB_TOKEN = "ghp_" + "a1B2" * 9
OPENAI_KEY = "sk-proj-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
EMAIL = "alice.smith@example.com"
LANGFUSE_HOST = "https://langfuse.test"
LANGFUSE_INGESTION_URL = "https://langfuse.test/api/public/ingestion"


class Diagnosis(StrictLLMModel):
    summary: str = Field(min_length=3)
    confidence: float = Field(ge=0.0, le=1.0)
    files: list[str] = Field(min_length=1)


def valid_payload() -> dict[str, Any]:
    return {
        "summary": "Nil slice dereference in charge handler",
        "confidence": 0.86,
        "files": ["src/charges.py"],
    }


def make_response(
    content: str | dict[str, Any],
    *,
    prompt_tokens: int = 120,
    completion_tokens: int = 30,
    cost: float | None = 0.0125,
    model: str = "gpt-4o-mini",
) -> ModelResponse:
    text = content if isinstance(content, str) else json.dumps(content)
    response = ModelResponse(
        choices=[Choices(message=Message(content=text))],
        model=model,
        usage=Usage(
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=prompt_tokens + completion_tokens,
        ),
    )
    if cost is not None:
        response._hidden_params = {"response_cost": cost}
    return response


class RecordingLangfuseHook:
    """Captures Langfuse ingestion batches in memory."""

    def __init__(self) -> None:
        self.batches: list[list[dict[str, Any]]] = []

    async def send(self, batch: list[dict[str, Any]]) -> None:
        self.batches.append(batch)

    @property
    def last_batch(self) -> list[dict[str, Any]]:
        assert self.batches, "no Langfuse batch was captured"
        return self.batches[-1]


class FailingLangfuseHook:
    def __init__(self, message: str) -> None:
        self.message = message
        self.calls = 0

    async def send(self, batch: list[dict[str, Any]]) -> None:
        self.calls += 1
        raise RuntimeError(self.message)


class FakeCompletion:
    """Async scripted replacement for ``litellm.acompletion``."""

    def __init__(self, script: list[Any]) -> None:
        self.script = list(script)
        self.calls: list[dict[str, Any]] = []

    async def __call__(self, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        if not self.script:
            raise AssertionError("FakeCompletion ran out of scripted responses")
        item = self.script.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    @property
    def models_called(self) -> list[str]:
        return [str(call["model"]) for call in self.calls]


class ListHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)

    def events(self) -> list[str]:
        return [str(getattr(record, "event", record.getMessage())) for record in self.records]

    def fields_for(self, event: str) -> dict[str, Any]:
        for record in reversed(self.records):
            if getattr(record, "event", None) == event:
                return dict(getattr(record, "fields", {}))
        raise AssertionError(f"event {event!r} was not logged")


def capture_logger(name: str) -> tuple[logging.Logger, ListHandler]:
    logger = logging.getLogger(f"sentinelos.tests.{name}")
    logger.handlers.clear()
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    handler = ListHandler()
    logger.addHandler(handler)
    return logger, handler


def make_settings(
    monkeypatch: pytest.MonkeyPatch,
    *,
    llm_model: str = "openai/gpt-4o-mini",
    fallbacks: str = "",
    api_key: str = "",
) -> Settings:
    monkeypatch.setenv("LLM_MODEL", llm_model)
    monkeypatch.setenv("LLM_FALLBACK_MODELS", fallbacks)
    monkeypatch.setenv("LLM_API_KEY", api_key)
    get_settings.cache_clear()
    return get_settings()


def make_telemetry(
    settings: Settings,
    *,
    hook: RecordingLangfuseHook | FailingLangfuseHook | None = None,
    logger: logging.Logger | None = None,
) -> tuple[Telemetry, RecordingLangfuseHook]:
    recorder = hook if isinstance(hook, RecordingLangfuseHook) else RecordingLangfuseHook()
    return Telemetry(settings, logger=logger, langfuse_hook=hook or recorder), recorder


def build_router(
    settings: Settings,
    session_factory: async_sessionmaker[AsyncSession],
    completion: FakeCompletion,
    telemetry: Telemetry,
    *,
    sleep_fn: Any = None,
    max_attempts_per_model: int = 3,
    backoff_base_seconds: float = 0.5,
    backoff_max_seconds: float = 8.0,
    retry_after_max_seconds: float | None = None,
    random_fn: Any = None,
) -> tuple[LLMRouter, list[float]]:
    delays: list[float] = []

    async def record_sleep(delay: float) -> None:
        delays.append(delay)

    sleep = sleep_fn if sleep_fn is not None else record_sleep
    router = LLMRouter(
        settings,
        session_factory=session_factory,
        completion_fn=completion,
        telemetry=telemetry,
        sleep_fn=sleep,
        max_attempts_per_model=max_attempts_per_model,
        backoff_base_seconds=backoff_base_seconds,
        backoff_max_seconds=backoff_max_seconds,
        retry_after_max_seconds=retry_after_max_seconds,
        random_fn=random_fn if random_fn is not None else (lambda: 0.0),
    )
    return router, delays


async def create_org(
    session_factory: async_sessionmaker[AsyncSession], *, zero_prompt_logging: bool = False
) -> Organization:
    async with session_factory() as session:
        org = Organization(name="Acme Robotics", zero_prompt_logging=zero_prompt_logging)
        session.add(org)
        await session.commit()
        await session.refresh(org)
        return org


async def create_incident(
    session_factory: async_sessionmaker[AsyncSession], org: Organization
) -> Incident:
    async with session_factory() as session:
        incident = Incident(
            org_id=org.id,
            source=IncidentSource.MANUAL.value,
            title="Charge handler panic",
        )
        session.add(incident)
        await session.commit()
        await session.refresh(incident)
        return incident


async def ledger_rows(
    session_factory: async_sessionmaker[AsyncSession], org_id: UUID
) -> list[UsageLedger]:
    async with session_factory() as session:
        result = await session.execute(
            select(UsageLedger)
            .where(UsageLedger.org_id == org_id)
            .order_by(UsageLedger.created_at, UsageLedger.id)
        )
        return list(result.scalars().all())


def trace_bodies(batch: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]]:
    trace = next(item for item in batch if item["type"] == "trace-create")["body"]
    generation = next(item for item in batch if item["type"] == "generation-create")["body"]
    return trace, generation


@pytest.fixture
async def org(session_factory: async_sessionmaker[AsyncSession]) -> Organization:
    return await create_org(session_factory)


# ===========================================================================
# Pure helpers: provider mapping, response extraction, error classification
# ===========================================================================
@pytest.mark.parametrize(
    ("model", "expected"),
    [
        ("nvidia_nim/meta/llama-3.1-70b-instruct", "nvidia_nim"),
        ("gemini/gemini-2.0-flash", "gemini"),
        ("anthropic/claude-sonnet-4-5", "anthropic"),
        ("openai/gpt-4o-mini", "openai"),
        ("openrouter/anthropic/claude-3.5-sonnet", "openrouter"),
        ("ollama/qwen2.5-coder:7b", "ollama"),
        ("ollama_chat/qwen2.5-coder:7b", "ollama"),
        ("claude-3-5-sonnet-latest", "anthropic"),
        ("gemini-1.5-pro", "gemini"),
        ("gpt-4o-mini", "openai"),
        ("", "unknown"),
        ("   ", "unknown"),
        ("custom_provider/model-x", "custom_provider"),
    ],
)
def test_provider_for_model_maps_litellm_model_strings(model: str, expected: str) -> None:
    assert provider_for_model(model) == expected


def test_supported_providers_cover_blueprint_providers() -> None:
    assert {
        "nvidia_nim",
        "anthropic",
        "gemini",
        "openai",
        "openrouter",
        "ollama",
    }.issubset(set(SUPPORTED_PROVIDERS))


def test_extract_response_content_handles_model_response_and_dicts() -> None:
    response = make_response("hello world")
    assert extract_response_content(response) == "hello world"

    list_content = {
        "choices": [{"message": {"content": [{"type": "text", "text": "part1 "}, "part2"]}}]
    }
    assert extract_response_content(list_content) == "part1 part2"

    text_only = {"choices": [{"text": "legacy text"}]}
    assert extract_response_content(text_only) == "legacy text"
    assert extract_response_content({"choices": []}) == ""
    assert extract_response_content(SimpleDict({}, choices=None)) == ""
    assert extract_response_content({}) == ""


class SimpleDict(dict[str, Any]):
    """Dict-like double that exposes attribute-only fields for extraction tests."""

    def __getattr__(self, name: str) -> Any:
        try:
            return self[name]
        except KeyError as exc:  # pragma: no cover - defensive
            raise AttributeError(name) from exc


def test_extract_token_usage_supports_openai_and_anthropic_field_names() -> None:
    response = make_response("x", prompt_tokens=17, completion_tokens=9)
    assert extract_token_usage(response) == (17, 9)

    anthropic_style = {"usage": {"input_tokens": 42, "output_tokens": 11}}
    assert extract_token_usage(anthropic_style) == (42, 11)

    assert extract_token_usage({"usage": None}) == (0, 0)
    assert extract_token_usage({"usage": {"prompt_tokens": -5, "completion_tokens": "bad"}}) == (
        0,
        0,
    )
    assert extract_token_usage(None) == (0, 0)


def test_cost_helpers_use_reported_cost_then_local_pricing() -> None:
    assert normalize_cost_usd("0.25") == pytest.approx(0.25)
    assert normalize_cost_usd(-1) == 0.0
    assert normalize_cost_usd(float("nan")) == 0.0
    assert normalize_cost_usd("not-a-number") == 0.0

    reported = make_response("x", cost=0.0175)
    assert estimate_cost_usd("openai/gpt-4o-mini", 100, 20, reported) == pytest.approx(0.0175)

    priced = estimate_cost_usd("openai/gpt-4o-mini", 1000, 100, None)
    assert priced > 0.0
    assert estimate_cost_usd("ollama/qwen2.5-coder:7b", 1000, 100, None) == 0.0
    assert estimate_cost_usd("not-a-real-provider/model", 1000, 100, None) == 0.0
    assert estimate_cost_usd("openai/gpt-4o-mini", 0, 0, None) == 0.0


class StatusError(Exception):
    def __init__(self, message: str, status_code: int) -> None:
        super().__init__(message)
        self.status_code = status_code


class HeaderStatusError(StatusError):
    def __init__(
        self,
        message: str,
        status_code: int,
        headers: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message, status_code)
        self.response = SimpleNamespace(
            status_code=status_code,
            headers=headers or {},
        )


def test_transient_error_classification_and_status_extraction() -> None:
    rate_limited = litellm.RateLimitError(
        message="slow down", model="gpt-4o-mini", llm_provider="openai"
    )
    timed_out = litellm.Timeout(message="timed out", model="gpt-4o-mini", llm_provider="openai")
    unavailable = litellm.ServiceUnavailableError(
        message="down", llm_provider="openai", model="gpt-4o-mini"
    )
    unauthorized = litellm.AuthenticationError(
        message="bad key", model="gpt-4o-mini", llm_provider="openai"
    )

    assert extract_status_code(rate_limited) == 429
    assert extract_status_code(timed_out) == 408
    assert extract_status_code(unavailable) == 503
    assert extract_status_code(unauthorized) == 401

    assert is_transient_error(rate_limited) is True
    assert is_transient_error(timed_out) is True
    assert is_transient_error(unavailable) is True
    assert is_transient_error(StatusError("busy", 502)) is True
    assert is_transient_error(StatusError("too early", 425)) is True
    assert is_transient_error(TimeoutError("socket timed out")) is True
    assert is_transient_error(httpx.ConnectError("refused")) is True
    assert is_transient_error(unauthorized) is False
    assert is_transient_error(StatusError("bad request", 400)) is False
    assert is_transient_error(ValueError("not transient")) is False

    wrapped = RuntimeError("wrapper")
    wrapped.__cause__ = TimeoutError("inner timeout")
    assert extract_status_code(wrapped) is None
    assert is_transient_error(wrapped) is True

    wrapped_status = RuntimeError("wrapper")
    wrapped_status.__cause__ = StatusError("gateway", 504)
    assert extract_status_code(wrapped_status) == 504
    assert is_transient_error(wrapped_status) is True


def test_extract_retry_after_supports_headers_dates_and_invalid_values() -> None:
    assert extract_retry_after_seconds(HeaderStatusError("slow", 429, {"Retry-After": "7"})) == 7.0
    assert (
        extract_retry_after_seconds(HeaderStatusError("slow", 429, {"retry-after": "1.5"})) == 1.5
    )
    now = datetime(2026, 1, 1, tzinfo=UTC)
    future = now + timedelta(seconds=5)
    http_date = future.strftime("%a, %d %b %Y %H:%M:%S GMT")
    assert extract_retry_after_seconds(
        HeaderStatusError("slow", 429, {"Retry-After": http_date}), now=now
    ) == pytest.approx(5.0)

    direct = StatusError("slow", 429)
    direct.headers = {"Retry-After": "3"}  # type: ignore[attr-defined]
    assert extract_retry_after_seconds(direct) == 3.0

    wrapped = RuntimeError("wrapper")
    wrapped.__cause__ = HeaderStatusError("slow", 503, {"Retry-After": "2"})
    assert extract_retry_after_seconds(wrapped) == 2.0

    assert extract_retry_after_seconds(StatusError("busy", 503)) is None
    assert (
        extract_retry_after_seconds(HeaderStatusError("slow", 429, {"Retry-After": "nonsense"}))
        is None
    )
    assert extract_retry_after_seconds(HeaderStatusError("slow", 429, {"Retry-After": "-4"})) == 0.0
    assert (
        extract_retry_after_seconds(HeaderStatusError("slow", 429, {"Retry-After": "nan"})) is None
    )


def test_router_constructor_rejects_unbounded_configuration() -> None:
    with pytest.raises(ValueError, match="max_attempts_per_model"):
        LLMRouter(max_attempts_per_model=0)
    with pytest.raises(ValueError, match="backoff_base_seconds"):
        LLMRouter(backoff_base_seconds=-0.1)
    with pytest.raises(ValueError, match="backoff_max_seconds"):
        LLMRouter(backoff_max_seconds=-1.0)
    with pytest.raises(ValueError, match="timeout_seconds"):
        LLMRouter(timeout_seconds=0)
    with pytest.raises(ValueError, match="retry_after_max_seconds"):
        LLMRouter(retry_after_max_seconds=-1.0)
    with pytest.raises(ValueError, match="jitter_fraction"):
        LLMRouter(jitter_fraction=1.5)


# ===========================================================================
# complete_json: success, ledger writes, API key forwarding
# ===========================================================================
async def test_complete_json_success_returns_validated_model_and_writes_ledger(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
    org: Organization,
) -> None:
    settings = make_settings(monkeypatch, llm_model="openai/gpt-4o-mini")
    incident = await create_incident(session_factory, org)
    response = make_response(valid_payload(), prompt_tokens=140, completion_tokens=35, cost=0.0135)
    completion = FakeCompletion([response])
    telemetry, hook = make_telemetry(settings)
    router, delays = build_router(settings, session_factory, completion, telemetry)

    result = await router.complete_json(
        "diagnose",
        "You are a precise bug diagnostician.",
        "Stack trace: ZeroDivisionError in charges.py",
        Diagnosis,
        org,
        incident.id,
    )

    assert isinstance(result, LLMResult)
    assert result.data == Diagnosis.model_validate(valid_payload())
    assert result.task == "diagnose"
    assert result.provider == "openai"
    assert result.model == "openai/gpt-4o-mini"
    assert (result.prompt_tokens, result.completion_tokens) == (140, 35)
    assert result.total_tokens == 175
    assert result.cost_usd == pytest.approx(0.0135)
    assert result.attempts == 1
    assert result.schema_attempts == 1
    assert result.repaired is False
    assert result.used_fallback is False
    assert result.latency_ms >= 0
    assert len(result.ledger_ids) == 1
    assert delays == []

    assert len(completion.calls) == 1
    kwargs = completion.calls[0]
    assert kwargs["model"] == "openai/gpt-4o-mini"
    assert kwargs["messages"] == [
        {"role": "system", "content": "You are a precise bug diagnostician."},
        {"role": "user", "content": "Stack trace: ZeroDivisionError in charges.py"},
    ]
    assert kwargs["response_format"] == {"type": "json_object"}
    assert kwargs["temperature"] == 0.0
    assert kwargs["timeout"] == 60.0
    assert kwargs["drop_params"] is True
    assert kwargs["num_retries"] == 0
    assert kwargs["turn_off_message_logging"] is False
    assert "api_key" not in kwargs

    rows = await ledger_rows(session_factory, org.id)
    assert len(rows) == 1
    row = rows[0]
    assert row.id == result.ledger_ids[0]
    assert row.org_id == org.id
    assert row.incident_id == incident.id
    assert row.event_type == "llm_call"
    assert row.provider == "openai"
    assert row.model == "openai/gpt-4o-mini"
    assert (row.prompt_tokens, row.completion_tokens) == (140, 35)
    assert row.cost_usd == pytest.approx(0.0135)
    assert row.billing_period == datetime.now(UTC).strftime("%Y-%m")
    assert row.created_at is not None

    assert len(hook.batches) == 1
    trace, generation = trace_bodies(hook.last_batch)
    assert trace["input"] == kwargs["messages"]
    assert trace["output"] == json.dumps(valid_payload())
    assert trace["metadata"]["task"] == "diagnose"
    assert trace["metadata"]["org_id"] == str(org.id)
    assert trace["metadata"]["incident_id"] == str(incident.id)
    assert trace["metadata"]["prompt_tokens"] == 140
    assert trace["metadata"]["completion_tokens"] == 35
    assert trace["metadata"]["total_tokens"] == 175
    assert trace["metadata"]["cost_usd"] == pytest.approx(0.0135)
    assert trace["metadata"]["provider"] == "openai"
    assert trace["metadata"]["model"] == "openai/gpt-4o-mini"
    assert trace["metadata"]["schema_passed"] is True
    assert trace["metadata"]["schema_attempts"] == 1
    assert trace["metadata"]["attempts"] == 1
    assert trace["metadata"]["zero_prompt_logging"] is False
    assert trace["metadata"]["latency_ms"] >= 0
    assert generation["level"] == "DEFAULT"
    assert generation["usage"] == {
        "input": 140,
        "output": 35,
        "total": 175,
        "unit": "TOKENS",
    }
    assert generation["costDetails"] == {"total": pytest.approx(0.0135)}


async def test_complete_json_passes_json_object_response_format_for_structured_tasks(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
    org: Organization,
) -> None:
    settings = make_settings(monkeypatch, llm_model="gemini/gemini-2.0-flash")
    completion = FakeCompletion(
        [
            make_response(valid_payload()),
            make_response(valid_payload()),
            make_response(valid_payload()),
        ]
    )
    telemetry, _ = make_telemetry(settings)
    router, _ = build_router(settings, session_factory, completion, telemetry)

    for task in ("diagnose", "patch", "evolve"):
        await router.complete_json(task, "system", "user evidence", Diagnosis, org)

    assert len(completion.calls) == 3
    for call in completion.calls:
        assert call["response_format"] == {"type": "json_object"}
        assert call["temperature"] == 0.0


@pytest.mark.parametrize(
    "model",
    [
        "gemini/gemini-3-pro-preview",
        "gemini/gemini-3-flash-preview",
        "gemini/gemini-4-pro",
        "gemini/gemini-flash-latest",
        "gemini/gemini-flash-lite-latest",
    ],
)
async def test_gemini_3_and_latest_models_omit_temperature(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
    org: Organization,
    model: str,
) -> None:
    settings = make_settings(monkeypatch, llm_model=model)
    completion = FakeCompletion([make_response(valid_payload())])
    telemetry, _ = make_telemetry(settings)
    router, _ = build_router(settings, session_factory, completion, telemetry)

    result = await router.complete_json("diagnose", "system", "user", Diagnosis, org)

    assert result.model == model
    kwargs = completion.calls[0]
    assert kwargs["response_format"] == {"type": "json_object"}
    assert kwargs["timeout"] == 60.0
    assert "temperature" not in kwargs


def test_supports_temperature_only_skips_deprecated_gemini_models() -> None:
    assert supports_temperature("gemini/gemini-2.0-flash") is True
    assert supports_temperature("openai/gpt-4o-mini") is True
    assert supports_temperature("gemini/gemini-3-pro-preview") is False
    assert supports_temperature("gemini-3-flash-preview") is False
    assert supports_temperature("gemini/gemini-4-ultra") is False
    assert supports_temperature("gemini/gemini-flash-latest") is False
    assert supports_temperature("gemini/gemini-flash-lite-latest") is False


async def test_response_format_rejection_degrades_cleanly_without_json_mode(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
    org: Organization,
) -> None:
    settings = make_settings(monkeypatch, llm_model="openai/gpt-4o-mini")
    rejection = StatusError("response_format json_object is not supported", 400)
    completion = FakeCompletion(
        [rejection, make_response(valid_payload()), make_response(valid_payload())]
    )
    telemetry, _ = make_telemetry(settings)
    router, _ = build_router(settings, session_factory, completion, telemetry)

    first = await router.complete_json("diagnose", "system", "user", Diagnosis, org)
    second = await router.complete_json("diagnose", "system", "user", Diagnosis, org)

    assert first.data == Diagnosis.model_validate(valid_payload())
    assert second.data == Diagnosis.model_validate(valid_payload())
    assert len(completion.calls) == 3
    assert completion.calls[0]["response_format"] == {"type": "json_object"}
    assert "response_format" not in completion.calls[1]
    assert completion.calls[1]["temperature"] == 0.0
    assert "response_format" not in completion.calls[2]
    assert is_response_format_rejection(rejection) is True


def test_groq_json_validate_failed_error_is_detected_from_body() -> None:
    groq_rejection = litellm.BadRequestError(
        message=(
            "Failed to validate JSON. Please adjust your prompt. "
            "See 'failed_generation' for more details."
        ),
        model="qwen/qwen3.8-27b",
        llm_provider="groq",
        body={
            "error": {
                "message": "Failed to validate JSON.",
                "type": "invalid_request_error",
                "code": "json_validate_failed",
            }
        },
    )
    assert extract_status_code(groq_rejection) == 400
    assert is_response_format_rejection(groq_rejection) is True

    unrelated = litellm.BadRequestError(
        message="Invalid API key provided",
        model="qwen/qwen3.8-27b",
        llm_provider="groq",
        body={"error": {"code": "invalid_api_key"}},
    )
    assert is_response_format_rejection(unrelated) is False


async def test_groq_json_validate_failed_degrades_cleanly_without_json_mode(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
    org: Organization,
) -> None:
    model = "groq/qwen/qwen3.8-27b"
    settings = make_settings(monkeypatch, llm_model=model)
    rejection = litellm.BadRequestError(
        message=(
            "Failed to validate JSON. Please adjust your prompt. "
            "See 'failed_generation' for more details."
        ),
        model="qwen/qwen3.8-27b",
        llm_provider="groq",
        body={"error": {"code": "json_validate_failed"}},
    )
    completion = FakeCompletion(
        [rejection, make_response(valid_payload()), make_response(valid_payload())]
    )
    telemetry, _ = make_telemetry(settings)
    router, _ = build_router(settings, session_factory, completion, telemetry)

    first = await router.complete_json("patch", "system", "user", Diagnosis, org)
    second = await router.complete_json("patch", "system", "user", Diagnosis, org)

    assert first.data == Diagnosis.model_validate(valid_payload())
    assert second.data == Diagnosis.model_validate(valid_payload())
    assert len(completion.calls) == 3
    assert completion.calls[0]["response_format"] == {"type": "json_object"}
    assert "response_format" not in completion.calls[1]
    assert completion.calls[1]["model"] == model
    assert "response_format" not in completion.calls[2]


async def test_stalled_acompletion_times_out_cleanly_with_bounded_timeout(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
    org: Organization,
) -> None:
    monkeypatch.setenv("LLM_TIMEOUT_SECONDS", "0.05")
    settings = make_settings(monkeypatch, llm_model="openai/gpt-4o-mini")
    assert settings.llm_timeout_seconds == 0.05
    calls: list[dict[str, Any]] = []

    async def stalled_completion(**kwargs: Any) -> Any:
        calls.append(kwargs)
        await asyncio.sleep(10)
        return make_response(valid_payload())

    telemetry, _ = make_telemetry(settings)
    router, _ = build_router(
        settings,
        session_factory,
        stalled_completion,  # type: ignore[arg-type]
        telemetry,
        max_attempts_per_model=1,
    )

    started = time.perf_counter()
    with pytest.raises(LLMUnavailableError) as exc_info:
        await router.complete_json("diagnose", "system", "user", Diagnosis, org)
    elapsed = time.perf_counter() - started

    assert elapsed < 1.0
    assert len(calls) == 1
    assert calls[0]["timeout"] == 0.05
    assert calls[0]["response_format"] == {"type": "json_object"}
    failure = exc_info.value.failures[0]
    assert failure.error_type == "TimeoutError"
    assert failure.attempts == 1


async def test_complete_json_records_ledger_without_incident_and_forwards_llm_api_key(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
    org: Organization,
) -> None:
    settings = make_settings(
        monkeypatch,
        llm_model="openai/gpt-4o-mini",
        api_key="configured-llm-key-123",
    )
    completion = FakeCompletion([make_response(valid_payload(), cost=0.0)])
    telemetry, _ = make_telemetry(settings)
    router, _ = build_router(settings, session_factory, completion, telemetry)

    result = await router.complete_json("diagnose", "system", "user evidence", Diagnosis, org, None)

    assert result.data.confidence == pytest.approx(0.86)
    assert result.cost_usd == 0.0
    assert completion.calls[0]["api_key"] == "configured-llm-key-123"

    rows = await ledger_rows(session_factory, org.id)
    assert len(rows) == 1
    assert rows[0].incident_id is None
    assert rows[0].event_type == "llm_call"
    assert rows[0].cost_usd == 0.0
    assert rows[0].billing_period == datetime.now(UTC).strftime("%Y-%m")


async def test_complete_json_supports_all_documented_provider_model_strings(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    model_to_provider = {
        "nvidia_nim/meta/llama-3.1-70b-instruct": "nvidia_nim",
        "gemini/gemini-2.0-flash": "gemini",
        "anthropic/claude-sonnet-4-5": "anthropic",
        "openai/gpt-4o-mini": "openai",
        "openrouter/anthropic/claude-3.5-sonnet": "openrouter",
        "ollama/qwen2.5-coder:7b": "ollama",
    }
    org = await create_org(session_factory)
    for model, provider in model_to_provider.items():
        settings = make_settings(monkeypatch, llm_model=model)
        completion = FakeCompletion([make_response(valid_payload(), cost=0.001)])
        telemetry, _ = make_telemetry(settings)
        router, _ = build_router(settings, session_factory, completion, telemetry)
        result = await router.complete_json("diagnose", "s", "u", Diagnosis, org)
        assert result.model == model
        assert result.provider == provider
        assert completion.calls[0]["model"] == model

    rows = await ledger_rows(session_factory, org.id)
    assert sorted(row.provider for row in rows) == sorted(model_to_provider.values())
    assert all(row.event_type == "llm_call" for row in rows)


# ===========================================================================
# Zero-leak: scrubbing before LiteLLM and Langfuse; zero_prompt_logging
# ===========================================================================
async def test_complete_json_scrubs_secrets_and_pii_before_litellm_and_langfuse(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    settings = make_settings(monkeypatch, llm_model="openai/gpt-4o-mini")
    org = await create_org(session_factory, zero_prompt_logging=False)
    system_prompt = f"Diagnose without leaking {AWS_KEY} or {EMAIL}"
    user_prompt = (
        f"Authorization: Bearer {GITHUB_TOKEN}\n"
        f"api_key={OPENAI_KEY}\n"
        f"database password=hunter2 contact {EMAIL}\n"
        "Traceback: ValueError at line 42"
    )
    echoed_payload = {
        "summary": f"Echo {OPENAI_KEY} mail {EMAIL} aws {AWS_KEY}",
        "confidence": 0.7,
        "files": ["src/app.py"],
    }
    completion = FakeCompletion([make_response(echoed_payload, cost=0.002)])
    telemetry, hook = make_telemetry(settings)
    router, _ = build_router(settings, session_factory, completion, telemetry)

    result = await router.complete_json(
        "diagnose", system_prompt, user_prompt, Diagnosis, org, None
    )

    outbound_text = json.dumps(completion.calls[0]["messages"])
    for raw in (AWS_KEY, GITHUB_TOKEN, OPENAI_KEY, EMAIL, "hunter2"):
        assert raw not in outbound_text
    assert "[REDACTED:AWS_ACCESS_KEY]" in outbound_text
    assert "[REDACTED:EMAIL]" in outbound_text
    assert "[REDACTED:GITHUB_TOKEN]" in outbound_text
    assert "[REDACTED:OPENAI_KEY]" in outbound_text
    assert "[REDACTED:SECRET]" in outbound_text
    assert "Traceback: ValueError at line 42" in outbound_text

    # Model output is also scrubbed before it reaches telemetry or error surfaces.
    assert OPENAI_KEY in result.data.summary  # the caller receives the model's parsed output
    batch_text = json.dumps(hook.last_batch)
    for raw in (AWS_KEY, GITHUB_TOKEN, OPENAI_KEY, EMAIL, "hunter2"):
        assert raw not in batch_text
    trace, generation = trace_bodies(hook.last_batch)
    assert "[REDACTED:OPENAI_KEY]" in trace["output"]
    assert "[REDACTED:EMAIL]" in trace["output"]
    assert trace["input"][1]["content"] == completion.calls[0]["messages"][1]["content"]
    assert generation["output"] == trace["output"]


async def test_complete_json_zero_prompt_logging_disables_litellm_messages_and_traces_metadata_only(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    settings = make_settings(monkeypatch, llm_model="openai/gpt-4o-mini")
    org = await create_org(session_factory, zero_prompt_logging=True)
    incident = await create_incident(session_factory, org)
    marker = "SOURCE_CODE_MARKER_9f83"
    secret_prompt = f"{marker} function handler(): password=hunter2 {GITHUB_TOKEN} {EMAIL}"
    payload = {"summary": f"{marker} executed", "confidence": 0.9, "files": ["src/app.py"]}
    completion = FakeCompletion([make_response(payload, cost=0.004)])
    telemetry, hook = make_telemetry(settings)
    router, _ = build_router(settings, session_factory, completion, telemetry)

    result = await router.complete_json(
        "diagnose", f"system {marker}", secret_prompt, Diagnosis, org, incident.id
    )

    kwargs = completion.calls[0]
    assert kwargs["turn_off_message_logging"] is True
    outbound_text = json.dumps(kwargs["messages"])
    for raw in ("hunter2", GITHUB_TOKEN, EMAIL):
        assert raw not in outbound_text
    assert marker in outbound_text  # scrubbing removes secrets/PII, not source code

    trace, generation = trace_bodies(hook.last_batch)
    assert "input" not in trace
    assert "output" not in trace
    assert "input" not in generation
    assert "output" not in generation
    assert "statusMessage" not in generation
    batch_text = json.dumps(hook.last_batch)
    assert marker not in batch_text
    assert "hunter2" not in batch_text
    assert GITHUB_TOKEN not in batch_text
    assert EMAIL not in batch_text
    assert "handler()" not in batch_text

    for body in (trace, generation):
        metadata = body["metadata"]
        assert metadata["task"] == "diagnose"
        assert metadata["provider"] == "openai"
        assert metadata["model"] == "openai/gpt-4o-mini"
        assert metadata["prompt_tokens"] == 120
        assert metadata["completion_tokens"] == 30
        assert metadata["total_tokens"] == 150
        assert metadata["cost_usd"] == pytest.approx(0.004)
        assert metadata["latency_ms"] >= 0
        assert metadata["schema_passed"] is True
        assert metadata["zero_prompt_logging"] is True
        assert metadata["org_id"] == str(org.id)
        assert metadata["incident_id"] == str(incident.id)
    assert generation["level"] == "DEFAULT"
    assert generation["usage"]["total"] == 150
    assert result.data.summary == f"{marker} executed"


async def test_zero_prompt_logging_failure_traces_metadata_only_and_logs_no_error_detail(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    settings = make_settings(monkeypatch, llm_model="openai/gpt-4o-mini")
    org = await create_org(session_factory, zero_prompt_logging=True)
    logger, handler = capture_logger("zero_prompt_failure")
    completion = FakeCompletion(
        [
            litellm.AuthenticationError(
                message=f"key rejected {OPENAI_KEY}", model="m", llm_provider="openai"
            )
        ]
    )
    telemetry, hook = make_telemetry(settings, logger=logger)
    router, _ = build_router(settings, session_factory, completion, telemetry)

    with pytest.raises(LLMUnavailableError) as excinfo:
        await router.complete_json(
            "diagnose", f"system {OPENAI_KEY}", f"evidence {GITHUB_TOKEN}", Diagnosis, org
        )

    assert OPENAI_KEY not in str(excinfo.value)
    assert GITHUB_TOKEN not in str(excinfo.value)
    batch_text = json.dumps(hook.last_batch)
    for raw in (OPENAI_KEY, GITHUB_TOKEN):
        assert raw not in batch_text
    trace, generation = trace_bodies(hook.last_batch)
    assert "input" not in trace
    assert "output" not in trace
    assert "input" not in generation
    assert "output" not in generation
    assert generation["statusMessage"] == "llm_unavailable"
    assert generation["level"] == "ERROR"
    fields = handler.fields_for("llm_call_failed")
    assert fields["zero_prompt_logging"] is True
    assert fields["failures"][0]["message"] == ""
    for raw in (OPENAI_KEY, GITHUB_TOKEN):
        assert raw not in json.dumps(fields)


# ===========================================================================
# Retries, fallbacks and typed provider failures
# ===========================================================================
async def test_429_is_retried_with_bounded_exponential_backoff_then_succeeds(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
    org: Organization,
) -> None:
    settings = make_settings(monkeypatch, llm_model="openai/gpt-4o-mini")
    rate_limit = litellm.RateLimitError(
        message="rate limited", model="gpt-4o-mini", llm_provider="openai"
    )
    completion = FakeCompletion([rate_limit, rate_limit, make_response(valid_payload(), cost=0.01)])
    telemetry, hook = make_telemetry(settings)
    router, delays = build_router(
        settings,
        session_factory,
        completion,
        telemetry,
        max_attempts_per_model=3,
        backoff_base_seconds=0.5,
        backoff_max_seconds=1.0,
    )

    result = await router.complete_json("diagnose", "s", "u", Diagnosis, org)

    assert result.data == Diagnosis.model_validate(valid_payload())
    assert result.attempts == 3
    assert result.schema_attempts == 1
    assert delays == [0.5, 1.0]
    assert completion.models_called == ["openai/gpt-4o-mini"] * 3
    assert all(call["num_retries"] == 0 for call in completion.calls)

    rows = await ledger_rows(session_factory, org.id)
    assert len(rows) == 1
    assert rows[0].cost_usd == pytest.approx(0.01)
    assert trace_bodies(hook.last_batch)[0]["metadata"]["attempts"] == 3


async def test_429_retry_after_header_is_honored_and_capped(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
    org: Organization,
) -> None:
    settings = make_settings(monkeypatch, llm_model="openai/gpt-4o-mini")
    rate_limited = HeaderStatusError("slow down", 429, {"Retry-After": "120"})
    completion = FakeCompletion(
        [rate_limited, rate_limited, make_response(valid_payload(), cost=0.01)]
    )
    telemetry, _ = make_telemetry(settings)
    router, delays = build_router(
        settings,
        session_factory,
        completion,
        telemetry,
        max_attempts_per_model=3,
        backoff_base_seconds=0.5,
        backoff_max_seconds=1.0,
        retry_after_max_seconds=2.0,
    )

    result = await router.complete_json("diagnose", "s", "u", Diagnosis, org)

    assert result.attempts == 3
    assert delays == [2.0, 2.0]
    assert completion.models_called == ["openai/gpt-4o-mini"] * 3


async def test_retry_delay_uses_bounded_jittered_exponential_backoff_for_5xx(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
    org: Organization,
) -> None:
    settings = make_settings(monkeypatch, llm_model="openai/gpt-4o-mini")
    unavailable = StatusError("upstream unavailable", 503)
    completion = FakeCompletion(
        [unavailable, unavailable, make_response(valid_payload(), cost=0.01)]
    )
    telemetry, _ = make_telemetry(settings)
    router, delays = build_router(
        settings,
        session_factory,
        completion,
        telemetry,
        max_attempts_per_model=3,
        backoff_base_seconds=2.0,
        backoff_max_seconds=3.0,
        random_fn=lambda: 1.0,
    )

    result = await router.complete_json("diagnose", "s", "u", Diagnosis, org)

    assert result.attempts == 3
    # Raw bounded backoff is [2.0, 3.0]; with 25% jitter at sample=1.0 -> [1.5, 2.25].
    assert delays == [pytest.approx(1.5), pytest.approx(2.25)]
    assert all(delay > 0 for delay in delays)


async def test_provider_error_redacts_custom_api_key_and_prompt_payloads(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
    org: Organization,
) -> None:
    api_key = "custom-provider-secret-key-98765"
    settings = make_settings(monkeypatch, llm_model="openai/gpt-4o-mini", api_key=api_key)
    system_prompt = "SYSTEM_SOURCE_EVIDENCE_SENTINEL_12345"
    user_prompt = "USER_PROMPT_PAYLOAD_SENTINEL_67890"
    provider_error = StatusError(
        f"bad request for key {api_key} while handling {user_prompt} and {system_prompt}",
        401,
    )
    completion = FakeCompletion([provider_error])
    telemetry, _ = make_telemetry(settings)
    router, delays = build_router(
        settings,
        session_factory,
        completion,
        telemetry,
        max_attempts_per_model=1,
    )

    with pytest.raises(LLMUnavailableError) as excinfo:
        await router.complete_json("diagnose", system_prompt, user_prompt, Diagnosis, org)

    failure = excinfo.value.failures[0]
    assert delays == []
    assert api_key not in failure.message
    assert user_prompt not in failure.message
    assert system_prompt not in failure.message
    assert "[REDACTED:API_KEY]" in failure.message
    assert "[REDACTED:PROMPT]" in failure.message
    for raw in (api_key, user_prompt, system_prompt):
        assert raw not in str(excinfo.value)


async def test_429_exhaustion_falls_back_to_next_configured_model(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
    org: Organization,
) -> None:
    primary = "nvidia_nim/meta/llama-3.1-70b-instruct"
    fallback = "anthropic/claude-sonnet-4-5"
    settings = make_settings(monkeypatch, llm_model=primary, fallbacks=f"{fallback}, {primary}")
    rate_limit = litellm.RateLimitError(
        message="quota exceeded", model="meta/llama-3.1-70b-instruct", llm_provider="nvidia_nim"
    )
    completion = FakeCompletion(
        [rate_limit, rate_limit, make_response(valid_payload(), cost=0.021, model="claude")]
    )
    telemetry, hook = make_telemetry(settings)
    router, delays = build_router(
        settings,
        session_factory,
        completion,
        telemetry,
        max_attempts_per_model=2,
        backoff_base_seconds=0.25,
    )

    result = await router.complete_json("diagnose", "s", "u", Diagnosis, org)

    assert completion.models_called == [primary, primary, fallback]
    assert delays == [0.25]
    assert result.model == fallback
    assert result.provider == "anthropic"
    assert result.used_fallback is True
    assert result.attempts == 3
    assert result.schema_attempts == 1
    assert result.cost_usd == pytest.approx(0.021)

    rows = await ledger_rows(session_factory, org.id)
    assert len(rows) == 1
    assert rows[0].provider == "anthropic"
    assert rows[0].model == fallback
    trace, _ = trace_bodies(hook.last_batch)
    assert trace["metadata"]["used_fallback"] is True
    assert trace["metadata"]["attempts"] == 3
    assert trace["metadata"]["model"] == fallback


async def test_non_transient_error_moves_to_fallback_without_retrying(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
    org: Organization,
) -> None:
    primary = "openai/gpt-4o-mini"
    fallback = "gemini/gemini-2.0-flash"
    settings = make_settings(monkeypatch, llm_model=primary, fallbacks=fallback)
    unauthorized = litellm.AuthenticationError(
        message="bad credentials", model="gpt-4o-mini", llm_provider="openai"
    )
    completion = FakeCompletion([unauthorized, make_response(valid_payload(), cost=0.003)])
    telemetry, _ = make_telemetry(settings)
    router, delays = build_router(settings, session_factory, completion, telemetry)

    result = await router.complete_json("diagnose", "s", "u", Diagnosis, org)

    assert completion.models_called == [primary, fallback]
    assert delays == []
    assert result.provider == "gemini"
    assert result.used_fallback is True
    assert result.attempts == 2
    rows = await ledger_rows(session_factory, org.id)
    assert [row.provider for row in rows] == ["gemini"]


async def test_all_models_failing_raises_llm_unavailable_with_scrubbed_errors(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
    org: Organization,
) -> None:
    primary = "openai/gpt-4o-mini"
    fallback = "anthropic/claude-sonnet-4-5"
    settings = make_settings(monkeypatch, llm_model=primary, fallbacks=fallback)
    logger, handler = capture_logger("all_models_failed")
    primary_error = StatusError(f"upstream 503 for {GITHUB_TOKEN} owner {EMAIL}", 503)
    fallback_error = litellm.AuthenticationError(
        message="provider rejected credentials", model="claude-sonnet-4-5", llm_provider="anthropic"
    )
    completion = FakeCompletion([primary_error, primary_error, fallback_error])
    telemetry, hook = make_telemetry(settings, logger=logger)
    router, delays = build_router(
        settings,
        session_factory,
        completion,
        telemetry,
        max_attempts_per_model=2,
        backoff_base_seconds=0.25,
    )

    with pytest.raises(LLMUnavailableError) as excinfo:
        await router.complete_json(
            "diagnose",
            f"system with {AWS_KEY}",
            f"user with {EMAIL} and {GITHUB_TOKEN}",
            Diagnosis,
            org,
        )

    error = excinfo.value
    assert completion.models_called == [primary, primary, fallback]
    assert delays == [0.25]
    assert error.attempts == 3
    assert error.models_tried == (primary, fallback)
    assert len(error.failures) == 2
    first, second = error.failures
    assert (first.model, first.provider, first.attempts, first.status_code) == (
        primary,
        "openai",
        2,
        503,
    )
    assert first.error_type == "StatusError"
    assert GITHUB_TOKEN not in first.message
    assert EMAIL not in first.message
    assert "[REDACTED:GITHUB_TOKEN]" in first.message
    assert "[REDACTED:EMAIL]" in first.message
    assert (second.model, second.provider, second.attempts, second.status_code) == (
        fallback,
        "anthropic",
        1,
        401,
    )
    assert error.ledger_ids == ()
    assert error.prompt_tokens == 0
    assert error.cost_usd == 0.0
    message = str(error)
    assert "All configured LLM models failed" in message
    for raw in (AWS_KEY, GITHUB_TOKEN, EMAIL, "configured-key"):
        assert raw not in message
    assert await ledger_rows(session_factory, org.id) == []

    trace, generation = trace_bodies(hook.last_batch)
    assert trace["metadata"]["error_type"] == "llm_unavailable"
    assert trace["metadata"]["schema_passed"] is False
    assert trace["metadata"]["attempts"] == 3
    assert trace["metadata"]["used_fallback"] is True
    assert trace["metadata"]["provider"] == "anthropic"
    assert trace["metadata"]["model"] == fallback
    assert generation["level"] == "ERROR"
    assert "statusMessage" in generation
    batch_text = json.dumps(hook.last_batch)
    for raw in (AWS_KEY, GITHUB_TOKEN, EMAIL):
        assert raw not in batch_text
    assert "[REDACTED:EMAIL]" in trace["input"][1]["content"]

    assert "llm_call_failed" in handler.events()
    fields = handler.fields_for("llm_call_failed")
    assert fields["models_tried"] == [primary, fallback]
    assert fields["attempts"] == 3
    assert fields["failures"][0]["status_code"] == 503
    assert fields["failures"][1]["status_code"] == 401
    assert handler.records[-1].levelno == logging.ERROR
    for raw in (AWS_KEY, GITHUB_TOKEN, EMAIL):
        assert raw not in json.dumps(fields)


# ===========================================================================
# Strict JSON parsing and single repair-retry
# ===========================================================================
async def test_json_repair_retry_passes_validation_error_and_succeeds(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
    org: Organization,
) -> None:
    settings = make_settings(monkeypatch, llm_model="openai/gpt-4o-mini")
    invalid = make_response(
        {"summary": "Invalid confidence", "confidence": 2.5, "files": ["src/app.py"]},
        prompt_tokens=100,
        completion_tokens=20,
        cost=0.001,
    )
    valid = make_response(valid_payload(), prompt_tokens=150, completion_tokens=25, cost=0.002)
    completion = FakeCompletion([invalid, valid])
    telemetry, hook = make_telemetry(settings)
    router, delays = build_router(settings, session_factory, completion, telemetry)

    result = await router.complete_json(
        "diagnose", "diagnose system", "diagnose user evidence", Diagnosis, org
    )

    assert result.data == Diagnosis.model_validate(valid_payload())
    assert result.repaired is True
    assert result.schema_attempts == 2
    assert result.attempts == 2
    assert result.prompt_tokens == 250
    assert result.completion_tokens == 45
    assert result.total_tokens == 295
    assert result.cost_usd == pytest.approx(0.003)
    assert len(result.ledger_ids) == 2
    assert delays == []
    assert len(completion.calls) == 2

    first_messages = completion.calls[0]["messages"]
    assert [message["role"] for message in first_messages] == ["system", "user"]

    repair_messages = completion.calls[1]["messages"]
    assert [message["role"] for message in repair_messages] == [
        "system",
        "user",
        "assistant",
        "user",
    ]
    assert repair_messages[0]["content"] == "diagnose system"
    assert repair_messages[1]["content"] == "diagnose user evidence"
    assert repair_messages[2]["content"] == json.dumps(
        {"summary": "Invalid confidence", "confidence": 2.5, "files": ["src/app.py"]}
    )
    repair_instruction = repair_messages[3]["content"]
    assert "Validation error:" in repair_instruction
    assert "confidence" in repair_instruction
    assert "less than or equal to 1" in repair_instruction
    assert "Return ONLY a corrected JSON object" in repair_instruction
    assert "single valid JSON object" in repair_instruction
    assert "\\n" in repair_instruction
    assert '\\"' in repair_instruction

    rows = await ledger_rows(session_factory, org.id)
    assert len(rows) == 2
    assert [row.id for row in rows] == list(result.ledger_ids)
    assert all(row.event_type == "llm_call" for row in rows)
    assert all(row.provider == "openai" for row in rows)
    assert [row.cost_usd for row in rows] == pytest.approx([0.001, 0.002])
    assert [(row.prompt_tokens, row.completion_tokens) for row in rows] == [(100, 20), (150, 25)]

    assert len(hook.batches) == 1
    trace, generation = trace_bodies(hook.last_batch)
    assert trace["metadata"]["schema_passed"] is True
    assert trace["metadata"]["schema_attempts"] == 2
    assert trace["metadata"]["repaired"] is True
    assert trace["metadata"]["attempts"] == 2
    assert trace["metadata"]["prompt_tokens"] == 250
    assert trace["metadata"]["completion_tokens"] == 45
    assert trace["metadata"]["cost_usd"] == pytest.approx(0.003)
    assert trace["input"] == repair_messages
    assert trace["output"] == valid.choices[0].message.content
    assert generation["level"] == "DEFAULT"


async def test_repair_retry_scrubs_secret_draft_before_resending(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
    org: Organization,
) -> None:
    settings = make_settings(monkeypatch, llm_model="openai/gpt-4o-mini")
    malformed_draft = f'{{"summary": "leak {OPENAI_KEY} and {EMAIL}", "confidence": '
    completion = FakeCompletion(
        [
            make_response(malformed_draft, prompt_tokens=20, completion_tokens=10, cost=0.0005),
            make_response(valid_payload(), prompt_tokens=30, completion_tokens=15, cost=0.0007),
        ]
    )
    telemetry, _ = make_telemetry(settings)
    router, _ = build_router(settings, session_factory, completion, telemetry)

    result = await router.complete_json("diagnose", "system", "user", Diagnosis, org)

    assert result.repaired is True
    assert result.schema_attempts == 2
    repair_messages = completion.calls[1]["messages"]
    draft = repair_messages[2]["content"]
    assert OPENAI_KEY not in draft
    assert EMAIL not in draft
    assert "[REDACTED:OPENAI_KEY]" in draft
    assert "[REDACTED:EMAIL]" in draft
    assert "JSONDecodeError" in repair_messages[3]["content"]
    rows = await ledger_rows(session_factory, org.id)
    assert len(rows) == 2
    assert sum(row.cost_usd for row in rows) == pytest.approx(0.0012)


async def test_schema_failure_after_repair_retry_raises_and_blocks_without_fallback(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
    org: Organization,
) -> None:
    primary = "gemini/gemini-2.0-flash"
    fallback = "openai/gpt-4o-mini"
    settings = make_settings(monkeypatch, llm_model=primary, fallbacks=fallback)
    first_bad = make_response(
        {"summary": "Missing files", "confidence": 0.4},
        prompt_tokens=100,
        completion_tokens=20,
        cost=0.01,
    )
    second_bad = make_response(
        {"summary": "Extra key", "confidence": 0.4, "files": ["a.py"], "extra": True},
        prompt_tokens=110,
        completion_tokens=25,
        cost=0.02,
    )
    completion = FakeCompletion([first_bad, second_bad])
    telemetry, hook = make_telemetry(settings)
    router, delays = build_router(settings, session_factory, completion, telemetry)

    with pytest.raises(LLMSchemaError) as excinfo:
        await router.complete_json("diagnose", "system", "user", Diagnosis, org)

    error = excinfo.value
    assert completion.models_called == [primary, primary]
    assert delays == []
    assert error.task == "diagnose"
    assert error.provider == "gemini"
    assert error.model == primary
    assert error.schema_attempts == 2
    assert error.attempts == 2
    assert len(error.raw_outputs) == 2
    assert len(error.validation_errors) == 2
    assert "files" in error.validation_errors[0]
    assert "extra" in error.validation_errors[1]
    assert "Extra inputs are not permitted" in error.validation_error
    assert error.raw_output == second_bad.choices[0].message.content
    assert error.prompt_tokens == 210
    assert error.completion_tokens == 45
    assert error.cost_usd == pytest.approx(0.03)
    assert len(error.ledger_ids) == 2

    rows = await ledger_rows(session_factory, org.id)
    assert len(rows) == 2
    assert all(row.provider == "gemini" for row in rows)
    assert all(row.event_type == "llm_call" for row in rows)
    assert sum(row.cost_usd for row in rows) == pytest.approx(0.03)

    assert len(hook.batches) == 1
    trace, generation = trace_bodies(hook.last_batch)
    assert trace["metadata"]["schema_passed"] is False
    assert trace["metadata"]["schema_attempts"] == 2
    assert trace["metadata"]["error_type"] == "schema_validation_failed"
    assert trace["metadata"]["repaired"] is True
    assert trace["metadata"]["attempts"] == 2
    assert generation["level"] == "ERROR"
    assert "statusMessage" in generation
    assert "extra" in generation["statusMessage"]
    assert "Extra inputs are not permitted" in generation["statusMessage"]
    assert generation["output"] == second_bad.choices[0].message.content


async def test_fenced_json_response_is_accepted_without_repair(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
    org: Organization,
) -> None:
    settings = make_settings(monkeypatch, llm_model="openai/gpt-4o-mini")
    fenced = f"```json\n{json.dumps(valid_payload())}\n```"
    completion = FakeCompletion([make_response(fenced)])
    telemetry, _ = make_telemetry(settings)
    router, _ = build_router(settings, session_factory, completion, telemetry)

    result = await router.complete_json("diagnose", "system", "user", Diagnosis, org)

    assert result.data == Diagnosis.model_validate(valid_payload())
    assert result.repaired is False
    assert result.schema_attempts == 1
    assert result.attempts == 1
    assert len(completion.calls) == 1
    assert len(await ledger_rows(session_factory, org.id)) == 1


# ===========================================================================
# Failure paths: ledger errors, configuration validation
# ===========================================================================
class BrokenSessionFactory:
    def __call__(self) -> Any:
        raise RuntimeError("database offline")


async def test_usage_ledger_failure_raises_typed_error(
    monkeypatch: pytest.MonkeyPatch,
    org: Organization,
) -> None:
    settings = make_settings(monkeypatch, llm_model="openai/gpt-4o-mini")
    completion = FakeCompletion([make_response(valid_payload())])
    telemetry, hook = make_telemetry(settings)
    router = LLMRouter(
        settings,
        session_factory=BrokenSessionFactory(),  # type: ignore[arg-type]
        completion_fn=completion,
        telemetry=telemetry,
    )

    with pytest.raises(LLMLedgerError, match="RuntimeError"):
        await router.complete_json("diagnose", "system", "user", Diagnosis, org)

    assert len(completion.calls) == 1
    assert hook.batches == []


async def test_complete_json_rejects_unconfigured_models_and_invalid_response_model(
    monkeypatch: pytest.MonkeyPatch,
    session_factory: async_sessionmaker[AsyncSession],
    org: Organization,
) -> None:
    settings = make_settings(monkeypatch, llm_model="", fallbacks="")
    completion = FakeCompletion([])
    telemetry, _ = make_telemetry(settings)
    router, _ = build_router(settings, session_factory, completion, telemetry)

    with pytest.raises(LLMConfigurationError, match="No LLM models are configured"):
        await router.complete_json("diagnose", "system", "user", Diagnosis, org)

    configured = make_settings(monkeypatch, llm_model="openai/gpt-4o-mini")
    telemetry2, _ = make_telemetry(configured)
    router2, _ = build_router(configured, session_factory, completion, telemetry2)
    with pytest.raises(LLMConfigurationError, match="Pydantic BaseModel subclass"):
        await router2.complete_json(
            "diagnose",
            "system",
            "user",
            dict[str, Any],  # type: ignore[arg-type]
            org,
        )
    assert completion.calls == []


# ===========================================================================
# Telemetry: JSON logs, scrubbed Langfuse ingestion and failure isolation
# ===========================================================================
@pytest.fixture
def restore_global_logger() -> Any:
    logger = get_logger()
    original_handlers = list(logger.handlers)
    original_level = logger.level
    original_propagate = logger.propagate
    original_disabled = logger.disabled
    yield logger
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
    for handler in original_handlers:
        logger.addHandler(handler)
    logger.setLevel(original_level)
    logger.propagate = original_propagate
    logger.disabled = original_disabled


def test_structured_json_logging_is_single_line_json_and_scrubbed(
    restore_global_logger: logging.Logger,
) -> None:
    stream = StringIO()
    logger = configure_json_logging(level="DEBUG", stream=stream, force=True)
    assert logger is restore_global_logger

    log_event(
        "db_connected",
        token=GITHUB_TOKEN,
        message=f"user {EMAIL} key {OPENAI_KEY}",
        nested={"password": "hunter2", "safe": f"Bearer {AWS_KEY}"},
        count=3,
    )
    log_event(f"event leaked {GITHUB_TOKEN}", level=logging.WARNING)

    raw_output = stream.getvalue()
    for raw in (GITHUB_TOKEN, EMAIL, OPENAI_KEY, AWS_KEY, "hunter2"):
        assert raw not in raw_output

    lines = [line for line in raw_output.splitlines() if line.strip()]
    assert len(lines) == 2
    records = [json.loads(line) for line in lines]

    first = records[0]
    assert first["event"] == "db_connected"
    assert first["level"] == "INFO"
    assert first["logger"] == "sentinelos"
    assert first["timestamp"]
    assert first["count"] == 3
    assert first["token"] == "[REDACTED:SENSITIVE_VALUE]"
    assert "[REDACTED:EMAIL]" in first["message"]
    assert "[REDACTED:OPENAI_KEY]" in first["message"]
    assert first["nested"]["password"] == "[REDACTED:SENSITIVE_VALUE]"
    assert "[REDACTED:AWS_ACCESS_KEY]" in first["nested"]["safe"]

    second = records[1]
    assert second["level"] == "WARNING"
    assert "[REDACTED:GITHUB_TOKEN]" in second["event"]
    assert "[REDACTED:GITHUB_TOKEN]" in second["message"]


def test_structured_json_logging_never_emits_blank_fields_and_flushes(
    restore_global_logger: logging.Logger,
) -> None:
    class FlushingStream(StringIO):
        def __init__(self) -> None:
            super().__init__()
            self.flushes = 0

        def flush(self) -> None:
            self.flushes += 1
            super().flush()

    stream = FlushingStream()
    configure_json_logging(level="DEBUG", stream=stream, force=True)
    log_event("", level=logging.WARNING)
    get_logger("blank").info("")

    lines = [line for line in stream.getvalue().splitlines() if line]
    assert len(lines) == 2
    assert stream.flushes >= 2
    for line in lines:
        line.encode("utf-8")
        payload = json.loads(line)
        assert isinstance(payload["event"], str) and payload["event"].strip()
        assert isinstance(payload["message"], str) and payload["message"].strip()
    assert json.loads(lines[0])["level"] == "WARNING"
    assert json.loads(lines[1])["event"].strip()


async def test_langfuse_http_hook_posts_scrubbed_batch_with_basic_auth(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LANGFUSE_PUBLIC_KEY", "pk-lf-test")
    monkeypatch.setenv("LANGFUSE_SECRET_KEY", "sk-lf-test")
    monkeypatch.setenv("LANGFUSE_HOST", LANGFUSE_HOST)
    get_settings.cache_clear()
    settings = get_settings()
    telemetry = Telemetry(settings)
    assert telemetry.langfuse_enabled is True
    assert isinstance(telemetry._hook, LangfuseHttpHook)  # noqa: SLF001

    event = LLMTraceEvent(
        task="diagnose",
        provider="openai",
        model="openai/gpt-4o-mini",
        prompt_tokens=80,
        completion_tokens=20,
        cost_usd=0.0034,
        latency_ms=25,
        schema_passed=True,
        schema_attempts=1,
        attempts=1,
        repaired=False,
        used_fallback=False,
        zero_prompt_logging=False,
        org_id="org-123",
        incident_id="incident-456",
        input_messages=(
            {"role": "system", "content": f"system token {GITHUB_TOKEN}"},
            {"role": "user", "content": f"email {EMAIL} key {OPENAI_KEY}"},
        ),
        output_text=f"summary echoed {AWS_KEY} and {EMAIL}",
    )

    with respx.mock(assert_all_called=True) as mock:
        route = mock.post(LANGFUSE_INGESTION_URL).mock(
            return_value=httpx.Response(207, json={"successes": [], "errors": []})
        )
        await telemetry.trace_llm_call(event)

    assert route.call_count == 1
    request = route.calls[0].request
    expected_auth = base64.b64encode(b"pk-lf-test:sk-lf-test").decode("ascii")
    assert request.headers["authorization"] == f"Basic {expected_auth}"
    assert request.headers["content-type"].startswith("application/json")

    body = json.loads(request.content)
    assert isinstance(body["batch"], list)
    assert len(body["batch"]) == 2
    event_types = {item["type"] for item in body["batch"]}
    assert event_types == {"trace-create", "generation-create"}

    raw_request = request.content.decode("utf-8")
    for raw in (GITHUB_TOKEN, EMAIL, OPENAI_KEY, AWS_KEY):
        assert raw not in raw_request
    assert "[REDACTED:" in raw_request

    trace, generation = trace_bodies(body["batch"])
    assert trace["input"][0]["content"] == "system token [REDACTED:GITHUB_TOKEN]"
    assert "[REDACTED:EMAIL]" in trace["input"][1]["content"]
    assert "[REDACTED:OPENAI_KEY]" in trace["input"][1]["content"]
    assert "[REDACTED:EMAIL]" in trace["output"]
    assert "[REDACTED:AWS_ACCESS_KEY]" in trace["output"]
    assert "[REDACTED:AWS_ACCESS_KEY]" in generation["output"]
    assert "[REDACTED:OPENAI_KEY]" in generation["input"][1]["content"]
    assert "[REDACTED:EMAIL]" in generation["input"][1]["content"]
    assert trace["metadata"]["schema_passed"] is True
    assert trace["metadata"]["prompt_tokens"] == 80
    assert trace["metadata"]["completion_tokens"] == 20
    assert trace["metadata"]["cost_usd"] == pytest.approx(0.0034)
    assert trace["metadata"]["latency_ms"] == 25


async def test_langfuse_unconfigured_is_noop_and_metadata_guard_holds_over_http(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = get_settings()
    telemetry = Telemetry(settings)
    assert telemetry.langfuse_enabled is False

    event = LLMTraceEvent(
        task="diagnose",
        provider="openai",
        model="openai/gpt-4o-mini",
        prompt_tokens=10,
        completion_tokens=5,
        cost_usd=0.0005,
        latency_ms=3,
        schema_passed=True,
        schema_attempts=1,
        attempts=1,
        repaired=False,
        used_fallback=False,
        zero_prompt_logging=False,
        input_messages=({"role": "user", "content": "hello"},),
        output_text="world",
    )
    with respx.mock(assert_all_called=False) as mock:
        await telemetry.trace_llm_call(event)
        assert len(mock.calls) == 0

    monkeypatch.setenv("LANGFUSE_PUBLIC_KEY", "pk-lf-test")
    monkeypatch.setenv("LANGFUSE_SECRET_KEY", "sk-lf-test")
    monkeypatch.setenv("LANGFUSE_HOST", LANGFUSE_HOST)
    get_settings.cache_clear()
    guarded = Telemetry(get_settings())
    assert guarded.langfuse_enabled is True

    prompt_marker = "PROMPT_SOURCE_MARKER_42"
    output_marker = "OUTPUT_MARKER_99"
    guarded_event = LLMTraceEvent(
        task="diagnose",
        provider="openai",
        model="openai/gpt-4o-mini",
        prompt_tokens=30,
        completion_tokens=12,
        cost_usd=0.002,
        latency_ms=7,
        schema_passed=False,
        schema_attempts=2,
        attempts=2,
        repaired=True,
        used_fallback=False,
        zero_prompt_logging=True,
        input_messages=({"role": "user", "content": f"source {prompt_marker}"},),
        output_text=f"raw {output_marker}",
        error_type="schema_validation_failed",
        error_message=f"validation failed while reading {prompt_marker}",
    )

    with respx.mock(assert_all_called=True) as mock:
        route = mock.post(LANGFUSE_INGESTION_URL).mock(
            return_value=httpx.Response(207, json={"successes": [], "errors": []})
        )
        await guarded.trace_llm_call(guarded_event)

    assert route.call_count == 1
    raw_request = route.calls[0].request.content.decode("utf-8")
    assert prompt_marker not in raw_request
    assert output_marker not in raw_request
    body = json.loads(raw_request)
    trace, generation = trace_bodies(body["batch"])
    for event_body in (trace, generation):
        assert "input" not in event_body
        assert "output" not in event_body
        assert event_body["metadata"]["zero_prompt_logging"] is True
        assert event_body["metadata"]["schema_passed"] is False
        assert event_body["metadata"]["prompt_tokens"] == 30
        assert event_body["metadata"]["completion_tokens"] == 12
        assert event_body["metadata"]["cost_usd"] == pytest.approx(0.002)
        assert event_body["metadata"]["latency_ms"] == 7
    assert generation["statusMessage"] == "schema_validation_failed"
    assert generation["level"] == "ERROR"


async def test_langfuse_failure_is_swallowed_and_logged_scrubbed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(ValueError, match="public and secret keys"):
        LangfuseHttpHook(public_key="", secret_key="")

    logger, handler = capture_logger("langfuse_failure")
    failing = FailingLangfuseHook(f"ingestion down {OPENAI_KEY}")
    telemetry = Telemetry(get_settings(), logger=logger, langfuse_hook=failing)
    event = LLMTraceEvent(
        task="diagnose",
        provider="openai",
        model="openai/gpt-4o-mini",
        prompt_tokens=5,
        completion_tokens=5,
        cost_usd=0.0,
        latency_ms=5,
        schema_passed=True,
        schema_attempts=1,
        attempts=1,
        repaired=False,
        used_fallback=False,
        zero_prompt_logging=True,
    )

    await telemetry.trace_llm_call(event)

    assert failing.calls == 1
    assert "langfuse_trace_failed" in handler.events()
    fields = handler.fields_for("langfuse_trace_failed")
    assert fields["error_type"] == "RuntimeError"
    assert fields["task"] == "diagnose"
    assert fields["provider"] == "openai"
    assert fields["model"] == "openai/gpt-4o-mini"
    assert OPENAI_KEY not in json.dumps(fields)
    assert handler.records[-1].levelno == logging.WARNING


# ===========================================================================
# Module-level wrapper uses app settings and the app engine session factory
# ===========================================================================
async def test_module_level_complete_json_uses_app_engine_and_litellm(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    make_settings(monkeypatch, llm_model="openai/gpt-4o-mini")
    captured: list[dict[str, Any]] = []

    async def fake_acompletion(**kwargs: Any) -> ModelResponse:
        captured.append(kwargs)
        return make_response(valid_payload(), prompt_tokens=12, completion_tokens=8, cost=0.001)

    monkeypatch.setattr(litellm, "acompletion", fake_acompletion)
    await app_db.init_db()
    try:
        factory = app_db.get_session_factory()
        org = await create_org(factory)
        result = await llm_router_module.complete_json("diagnose", "system", "user", Diagnosis, org)
        assert result.data == Diagnosis.model_validate(valid_payload())
        assert result.provider == "openai"
        assert len(captured) == 1
        assert captured[0]["model"] == "openai/gpt-4o-mini"
        rows = await ledger_rows(factory, org.id)
        assert len(rows) == 1
        assert rows[0].id == result.ledger_ids[0]
        assert rows[0].provider == "openai"
        assert rows[0].billing_period == datetime.now(UTC).strftime("%Y-%m")
    finally:
        await app_db.dispose_db()
