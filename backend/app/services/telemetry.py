"""Structured JSON logging and optional, scrubbed Langfuse tracing.

Zero-leak rules enforced here (defense in depth on top of ``llm_router`` scrubbing):

* Every log line is a single JSON object and every field passes through
  :func:`app.security.scrub_payload` / :func:`app.security.scrub_text` before it is written.
* Every Langfuse event is scrubbed before it leaves the process.
* When ``org.zero_prompt_logging`` is true, Langfuse receives metadata only (task, model,
  provider, tokens, latency, USD cost, schema pass/fail, attempt flags). Prompt text,
  model output and raw validation errors are omitted entirely.

Langfuse delivery is optional: when ``LANGFUSE_PUBLIC_KEY`` / ``LANGFUSE_SECRET_KEY`` are
not configured, or when a custom hook is supplied, no network call is made. Delivery
failures are logged (scrubbed) and never break the calling pipeline.
"""

from __future__ import annotations

import json
import logging
import sys
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol, TextIO

import httpx

from app.security import scrub_payload, scrub_text
from app.settings import Settings, get_settings

TELEMETRY_LOGGER_NAME = "sentinelos"
LANGFUSE_INGESTION_PATH = "/api/public/ingestion"
_MAX_ERROR_DETAIL_CHARS = 600

logging.getLogger(TELEMETRY_LOGGER_NAME).addHandler(logging.NullHandler())


# ===========================================================================
# Structured JSON logging
# ===========================================================================
class JsonFormatter(logging.Formatter):
    """Render a ``LogRecord`` as a single-line JSON object (scrubbed)."""

    def format(self, record: logging.LogRecord) -> str:
        raw_message = record.getMessage()
        record_message = raw_message if isinstance(raw_message, str) else str(raw_message)
        raw_event = getattr(record, "event", None)
        if isinstance(raw_event, str) and raw_event.strip():
            event_value = raw_event
        elif record_message.strip():
            event_value = record_message
        else:
            event_value = f"{record.levelname} {record.name}"

        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "event": event_value,
        }
        fields: Any = getattr(record, "fields", None)
        if isinstance(fields, Mapping):
            for key, value in fields.items():
                if key not in payload:
                    payload[str(key)] = value
        message_value = payload.get("message")
        if message_value is None or (isinstance(message_value, str) and not message_value.strip()):
            payload["message"] = record_message.strip() or event_value
        elif not isinstance(message_value, str):
            payload["message"] = str(message_value)
        if record.exc_info:
            payload["exc_info"] = self.formatException(record.exc_info)
        # Scrub once more at the serialization boundary so no path can leak secrets/PII.
        clean = scrub_payload(payload)
        if not isinstance(clean, dict):
            clean = {
                "timestamp": payload["timestamp"],
                "level": payload["level"],
                "logger": payload["logger"],
                "event": event_value,
                "message": payload.get("message", event_value),
            }
        # Never emit blank Railway log rows: both fields are guaranteed non-empty
        # and re-scrubbed after all transformations.
        for key, fallback in (("event", event_value), ("message", str(payload["message"]))):
            value = clean.get(key)
            if not isinstance(value, str) or not value.strip():
                clean[key] = scrub_text(fallback).strip() or f"{record.levelname} {record.name}"
        return json.dumps(clean, ensure_ascii=True, separators=(",", ":"), default=str)


def get_logger(name: str | None = None) -> logging.Logger:
    """Return the SentinelOS logger (or a namespaced child logger)."""

    if not name:
        return logging.getLogger(TELEMETRY_LOGGER_NAME)
    if name.startswith(f"{TELEMETRY_LOGGER_NAME}."):
        return logging.getLogger(name)
    return logging.getLogger(f"{TELEMETRY_LOGGER_NAME}.{name}")


def configure_json_logging(
    level: str | int = "INFO",
    *,
    stream: TextIO | None = None,
    force: bool = False,
) -> logging.Logger:
    """Attach a scrubbed JSON handler to the ``sentinelos`` logger.

    ``force=True`` replaces existing handlers (used by tests and process entrypoints).
    The logger does not propagate to the root logger, so every emitted line stays valid
    single-line JSON.
    """

    logger = get_logger()
    if force:
        for handler in list(logger.handlers):
            logger.removeHandler(handler)
    if force or not any(getattr(h, "_sentinelos_json", False) for h in logger.handlers):
        handler = logging.StreamHandler(stream if stream is not None else sys.stdout)
        handler.setFormatter(JsonFormatter())
        handler._sentinelos_json = True  # type: ignore[attr-defined]
        logger.addHandler(handler)
    if isinstance(level, str):
        logger.setLevel(level.upper())
    else:
        logger.setLevel(level)
    logger.propagate = False
    return logger


def log_event(
    event: str,
    *,
    level: int = logging.INFO,
    logger: logging.Logger | None = None,
    **fields: Any,
) -> None:
    """Emit a structured, scrubbed JSON log event."""

    target = logger or get_logger()
    if not target.isEnabledFor(level):
        return
    scrubbed_fields = scrub_payload(fields)
    target.log(level, event, extra={"event": event, "fields": scrubbed_fields})


# ===========================================================================
# Langfuse tracing (optional, scrubbed, metadata-only under zero_prompt_logging)
# ===========================================================================
@dataclass(frozen=True, slots=True)
class LLMTraceEvent:
    """Everything the telemetry layer needs to trace one ``complete_json`` invocation."""

    task: str
    provider: str
    model: str
    prompt_tokens: int
    completion_tokens: int
    cost_usd: float
    latency_ms: int
    schema_passed: bool
    schema_attempts: int
    attempts: int
    repaired: bool
    used_fallback: bool
    zero_prompt_logging: bool
    org_id: str | None = None
    incident_id: str | None = None
    input_messages: tuple[dict[str, str], ...] = ()
    output_text: str | None = None
    error_type: str | None = None
    error_message: str | None = None


class LangfuseHook(Protocol):
    """Minimal async sink for Langfuse ingestion batches."""

    async def send(self, batch: list[dict[str, Any]]) -> None: ...


class LangfuseIngestionError(RuntimeError):
    """Raised when the Langfuse ingestion endpoint rejects a batch or is unreachable."""


class LangfuseHttpHook:
    """POST ``trace-create`` / ``generation-create`` events to Langfuse's ingestion API."""

    def __init__(
        self,
        *,
        public_key: str,
        secret_key: str,
        host: str = "https://cloud.langfuse.com",
        timeout_seconds: float = 3.0,
    ) -> None:
        if not public_key or not secret_key:
            raise ValueError("Langfuse public and secret keys are required")
        self._public_key = public_key
        self._secret_key = secret_key
        self._host = host.rstrip("/")
        self._timeout_seconds = timeout_seconds

    async def send(self, batch: list[dict[str, Any]]) -> None:
        url = f"{self._host}{LANGFUSE_INGESTION_PATH}"
        try:
            async with httpx.AsyncClient(
                auth=(self._public_key, self._secret_key),
                timeout=self._timeout_seconds,
            ) as client:
                response = await client.post(url, json={"batch": batch})
        except httpx.HTTPError as exc:
            raise LangfuseIngestionError(
                f"Langfuse ingestion request failed ({type(exc).__name__})"
            ) from exc
        if response.status_code >= 400:
            raise LangfuseIngestionError(f"Langfuse ingestion returned HTTP {response.status_code}")


def _build_langfuse_hook(settings: Settings) -> LangfuseHook | None:
    public_key = settings.langfuse_public_key.strip()
    secret_key = settings.langfuse_secret_key.get_secret_value().strip()
    if not public_key or not secret_key:
        return None
    return LangfuseHttpHook(
        public_key=public_key,
        secret_key=secret_key,
        host=settings.langfuse_host,
    )


def _utc_iso(moment: datetime) -> str:
    return moment.isoformat().replace("+00:00", "Z")


class Telemetry:
    """Structured logger + Langfuse tracer bound to one settings snapshot.

    Pass ``langfuse_hook`` to inject a custom sink (tests, or an SDK-backed hook).
    Otherwise a :class:`LangfuseHttpHook` is created only when both Langfuse keys are
    configured; unconfigured Langfuse is a silent no-op.
    """

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        logger: logging.Logger | None = None,
        langfuse_hook: LangfuseHook | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._logger = logger or get_logger()
        self._hook: LangfuseHook | None = (
            langfuse_hook if langfuse_hook is not None else _build_langfuse_hook(self._settings)
        )

    @property
    def langfuse_enabled(self) -> bool:
        return self._hook is not None

    def log(self, event: str, *, level: int = logging.INFO, **fields: Any) -> None:
        log_event(event, level=level, logger=self._logger, **fields)

    def _build_batch(self, event: LLMTraceEvent) -> list[dict[str, Any]]:
        total_tokens = max(0, event.prompt_tokens) + max(0, event.completion_tokens)
        metadata: dict[str, Any] = {
            "task": event.task,
            "provider": event.provider,
            "model": event.model,
            "prompt_tokens": event.prompt_tokens,
            "completion_tokens": event.completion_tokens,
            "total_tokens": total_tokens,
            "cost_usd": event.cost_usd,
            "latency_ms": event.latency_ms,
            "schema_passed": event.schema_passed,
            "schema_attempts": event.schema_attempts,
            "attempts": event.attempts,
            "repaired": event.repaired,
            "used_fallback": event.used_fallback,
            "zero_prompt_logging": event.zero_prompt_logging,
        }
        if event.org_id:
            metadata["org_id"] = event.org_id
        if event.incident_id:
            metadata["incident_id"] = event.incident_id
        if event.error_type:
            metadata["error_type"] = event.error_type

        now = datetime.now(UTC)
        end_time = now
        start_time = now - timedelta(milliseconds=max(0, event.latency_ms))
        start_iso = _utc_iso(start_time)
        end_iso = _utc_iso(end_time)
        trace_id = str(uuid.uuid4())
        generation_id = str(uuid.uuid4())
        trace_name = f"sentinelos.{scrub_text(event.task)}"
        failed = (not event.schema_passed) or bool(event.error_type)

        trace_body: dict[str, Any] = {
            "id": trace_id,
            "name": trace_name,
            "timestamp": start_iso,
            "metadata": metadata,
            "tags": ["sentinelos", scrub_text(event.task)],
        }
        generation_body: dict[str, Any] = {
            "id": generation_id,
            "traceId": trace_id,
            "name": f"{trace_name}.llm",
            "startTime": start_iso,
            "endTime": end_iso,
            "model": event.model,
            "level": "ERROR" if failed else "DEFAULT",
            "metadata": metadata,
            "usage": {
                "input": max(0, event.prompt_tokens),
                "output": max(0, event.completion_tokens),
                "total": total_tokens,
                "unit": "TOKENS",
            },
            "costDetails": {"total": event.cost_usd},
        }

        if event.zero_prompt_logging:
            # Metadata only: zero prompt text, zero source code, zero raw model output.
            if event.error_type:
                generation_body["statusMessage"] = event.error_type
        else:
            input_messages = scrub_payload(
                [
                    {
                        "role": str(message.get("role", "")),
                        "content": str(message.get("content", "")),
                    }
                    for message in event.input_messages
                ]
            )
            output_text = scrub_text(event.output_text) if event.output_text is not None else None
            trace_body["input"] = input_messages
            trace_body["output"] = output_text
            generation_body["input"] = input_messages
            generation_body["output"] = output_text
            if event.error_message:
                generation_body["statusMessage"] = scrub_text(event.error_message)[
                    :_MAX_ERROR_DETAIL_CHARS
                ]
            elif event.error_type:
                generation_body["statusMessage"] = event.error_type

        batch = [
            {
                "id": str(uuid.uuid4()),
                "type": "trace-create",
                "timestamp": start_iso,
                "body": trace_body,
            },
            {
                "id": str(uuid.uuid4()),
                "type": "generation-create",
                "timestamp": end_iso,
                "body": generation_body,
            },
        ]
        # Final scrub pass over the entire batch before it can leave the process.
        return scrub_payload(batch)

    async def trace_llm_call(self, event: LLMTraceEvent) -> None:
        """Record one LLM invocation. Never raises; missing config is a no-op."""

        if self._hook is None:
            return
        try:
            batch = self._build_batch(event)
            await self._hook.send(batch)
        except Exception as exc:
            # Delivery/telemetry failures must never break the pipeline; log scrubbed metadata only.
            self.log(
                "langfuse_trace_failed",
                level=logging.WARNING,
                error_type=type(exc).__name__,
                task=event.task,
                provider=event.provider,
                model=event.model,
            )
