"""Pydantic v2 request/response schemas and strict LLM output schemas."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.models import (
    ApprovalDecision,
    IncidentSource,
    IncidentStatus,
    Language,
    MemoryOutcome,
    PatchStatus,
    Plan,
    Role,
    SandboxProvider,
    TimelineEventType,
    UsageEventType,
)

SHA256_HEX_PATTERN = r"^[0-9a-f]{64}$"
REPOSITORY_FULL_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


# ---------------------------------------------------------------------------
# Base classes
# ---------------------------------------------------------------------------
class APIModel(BaseModel):
    """Base for REST schemas (ORM objects can be validated directly)."""

    model_config = ConfigDict(from_attributes=True)


class StrictLLMModel(BaseModel):
    """Base for LLM structured outputs: no extra keys, stripped strings."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------
IntegrationStatus = Literal["configured", "unconfigured", "disabled"]


class HealthResponse(APIModel):
    status: Literal["ok", "degraded"]
    service: str = "sentinelos-api"
    version: str
    env: Literal["local", "prod"]
    db: Literal["ok", "unavailable"]
    auth_enabled: bool
    sandbox_provider: SandboxProvider
    integrations: dict[str, IntegrationStatus]


# ---------------------------------------------------------------------------
# Organization / membership / repository
# ---------------------------------------------------------------------------
class OrganizationOut(APIModel):
    id: UUID
    name: str
    plan: Plan
    stripe_customer_id: str | None = None
    monthly_run_limit: int
    max_concurrent_sandboxes: int
    zero_prompt_logging: bool
    created_at: datetime


class OrganizationSettingsUpdate(APIModel):
    """Admin-only mutable non-billing organization settings.

    Any attempt to mutate billing-owned fields (``plan``, ``monthly_run_limit``,
    ``stripe_customer_id``) is rejected by strict ``extra='forbid'`` validation.
    """

    model_config = ConfigDict(from_attributes=True, extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=255)
    zero_prompt_logging: bool | None = None
    max_concurrent_sandboxes: int | None = Field(default=None, ge=1, le=50)

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("name must not be blank")
        return cleaned


class MembershipOut(APIModel):
    id: UUID
    org_id: UUID
    supabase_user_id: str
    email: str | None = None
    role: Role
    created_at: datetime


class RepositoryOut(APIModel):
    id: UUID
    org_id: UUID
    full_name: str
    default_branch: str
    language: Language
    test_command: str | None = None
    github_installation_id: int | None = None
    active: bool
    created_at: datetime


class RepositoryCreate(APIModel):
    """Admin-only repository onboarding payload (strict, normalized ``owner/repo``)."""

    model_config = ConfigDict(from_attributes=True, extra="forbid", str_strip_whitespace=True)

    full_name: str = Field(min_length=3, max_length=255)
    default_branch: str = Field(default="main", min_length=1, max_length=255)
    language: Language = Language.PYTHON
    test_command: str | None = Field(default=None, max_length=512)
    github_installation_id: int | None = Field(default=None, gt=0)
    active: bool = True

    @field_validator("full_name")
    @classmethod
    def _normalize_full_name(cls, value: str) -> str:
        cleaned = value.strip().strip("/")
        if not REPOSITORY_FULL_NAME_PATTERN.fullmatch(cleaned):
            raise ValueError("full_name must be 'owner/repo' using GitHub-safe characters")
        owner, repo = cleaned.split("/", 1)
        if owner in {".", ".."} or repo in {".", ".."}:
            raise ValueError("full_name must be 'owner/repo' using GitHub-safe characters")
        return cleaned

    @field_validator("default_branch")
    @classmethod
    def _branch_not_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("default_branch must not be blank")
        return cleaned

    @field_validator("test_command")
    @classmethod
    def _clean_test_command(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


class RepositoryUpdate(APIModel):
    """Admin-only partial update; ``full_name`` is immutable after onboarding."""

    model_config = ConfigDict(from_attributes=True, extra="forbid", str_strip_whitespace=True)

    default_branch: str | None = Field(default=None, min_length=1, max_length=255)
    language: Language | None = None
    test_command: str | None = Field(default=None, max_length=512)
    github_installation_id: int | None = Field(default=None, gt=0)
    active: bool | None = None

    @field_validator("default_branch")
    @classmethod
    def _branch_not_blank(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("default_branch must not be blank")
        return cleaned

    @field_validator("test_command")
    @classmethod
    def _clean_test_command(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


class OrganizationSettingsOut(APIModel):
    """Settings dashboard view: safe configuration metadata, never raw secrets."""

    organization: OrganizationOut
    repositories: list[RepositoryOut] = Field(default_factory=list)
    role: Role
    llm_model: str
    llm_fallback_models: list[str] = Field(default_factory=list)
    sandbox_provider: SandboxProvider
    integrations: dict[str, IntegrationStatus] = Field(default_factory=dict)
    runs_used: int = 0
    billing_period: str


# ---------------------------------------------------------------------------
# Incident requests
# ---------------------------------------------------------------------------
class IncidentCreate(APIModel):
    title: str = Field(min_length=1, max_length=512)
    repo_id: UUID | None = None
    source: IncidentSource = IncidentSource.MANUAL
    severity: str | None = Field(default=None, max_length=32)
    external_id: str | None = Field(default=None, max_length=255)
    raw_payload: dict[str, Any] | None = None

    @field_validator("title")
    @classmethod
    def _title_not_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("title must not be blank")
        return cleaned

    @model_validator(mode="after")
    def _external_id_for_webhook_sources(self) -> IncidentCreate:
        if self.source in {IncidentSource.GITHUB_ACTIONS, IncidentSource.SENTRY}:
            if not (self.external_id or "").strip():
                raise ValueError(f"external_id is required for source '{self.source.value}'")
        return self


class IncidentAnalyzeRequest(APIModel):
    """Stateless analysis payload (logs, trace, diff)."""

    title: str | None = Field(default=None, max_length=512)
    logs: str = ""
    stack_trace: str | None = None
    diff: str | None = None
    error_message: str | None = None
    repo_id: UUID | None = None
    language: Language | None = None

    @model_validator(mode="after")
    def _requires_some_evidence(self) -> IncidentAnalyzeRequest:
        evidence = [
            self.logs,
            self.stack_trace or "",
            self.diff or "",
            self.error_message or "",
        ]
        if not any(part.strip() for part in evidence):
            raise ValueError("Provide at least one of: logs, stack_trace, diff, error_message")
        return self


class ApplyFixRequest(APIModel):
    """Human approval payload; hashes must match the stored patch attempt exactly."""

    approved: bool
    approver: str = Field(min_length=1, max_length=255)
    patch_attempt_id: UUID
    diff_sha256: str = Field(pattern=SHA256_HEX_PATTERN)
    test_sha256: str = Field(pattern=SHA256_HEX_PATTERN)
    reason: str | None = Field(default=None, max_length=2000)

    @field_validator("approver")
    @classmethod
    def _approver_not_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("approver must not be blank")
        return cleaned


class EvolveRequest(APIModel):
    repo_id: UUID
    focus: str | None = Field(default=None, max_length=500)
    max_risks: int = Field(default=5, ge=1, le=20)


class WsTicketResponse(APIModel):
    ticket: str
    expires_in: int
    incident_id: UUID


# ---------------------------------------------------------------------------
# Incident responses
# ---------------------------------------------------------------------------
class TimelineEventOut(APIModel):
    id: UUID
    incident_id: UUID
    stage: str
    event_type: TimelineEventType
    actor: str
    message: str
    payload_json: dict[str, Any] | None = None
    created_at: datetime


class PatchAttemptOut(APIModel):
    id: UUID
    incident_id: UUID
    attempt_number: int
    target_files: list[str]
    unified_diff: str
    regression_test_path: str | None = None
    regression_test_code: str | None = None
    diff_sha256: str
    test_sha256: str
    files_changed: int
    lines_changed: int
    red_before_pass: bool | None = None
    green_after_pass: bool | None = None
    existing_tests_pass: bool | None = None
    sandbox_provider: SandboxProvider | None = None
    sandbox_duration_sec: float | None = None
    sandbox_stdout: str | None = None
    sandbox_stderr: str | None = None
    status: PatchStatus
    block_reason: str | None = None
    created_at: datetime


class ApplyFixResponse(APIModel):
    """Result of a human approval/rejection processed by ``POST /incident/apply-fix``."""

    incident_id: UUID
    patch_attempt_id: UUID
    approval_id: UUID
    decision: ApprovalDecision
    status: IncidentStatus
    pr_url: str | None = None
    branch: str | None = None
    commit_sha: str | None = None
    message: str | None = None


class ApprovalOut(APIModel):
    id: UUID
    incident_id: UUID
    patch_attempt_id: UUID
    approved_by: str
    decision: ApprovalDecision
    diff_sha256: str
    test_sha256: str
    reason: str | None = None
    created_at: datetime


class IncidentSummary(APIModel):
    id: UUID
    org_id: UUID
    repo_id: UUID | None = None
    source: IncidentSource
    external_id: str | None = None
    title: str
    status: IncidentStatus
    severity: str | None = None
    confidence: float | None = None
    pr_url: str | None = None
    error_message: str | None = None
    llm_cost_usd: float
    duration_ms: int | None = None
    enqueued_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class IncidentDetail(IncidentSummary):
    raw_payload_scrubbed: dict[str, Any] | None = None
    root_cause_json: dict[str, Any] | None = None
    timeline: list[TimelineEventOut] = Field(default_factory=list)
    patch_attempts: list[PatchAttemptOut] = Field(default_factory=list)
    approvals: list[ApprovalOut] = Field(default_factory=list)


class IncidentListResponse(APIModel):
    items: list[IncidentSummary]
    total: int
    limit: int
    offset: int


class IncidentStats(APIModel):
    """Org-scoped ROI aggregates computed from real persisted rows."""

    total_incidents: int
    verified_prs_opened: int
    prs_merged: int
    prs_rejected: int
    acceptance_rate_pct: float
    median_time_to_pr_sec: float
    avg_cost_usd: float


class IncidentAccepted(APIModel):
    incident_id: UUID
    status: IncidentStatus
    enqueued: bool


class WebhookAccepted(APIModel):
    """DB-first webhook acknowledgement (always returned with HTTP 202)."""

    status: Literal["accepted", "duplicate", "ignored", "updated"] = "accepted"
    incident_id: UUID | None = None
    duplicate: bool = False
    enqueued: bool = False
    detail: str | None = None


# ---------------------------------------------------------------------------
# Billing / usage / API keys
# ---------------------------------------------------------------------------
class BillingUsageOut(APIModel):
    """Org-scoped monthly usage, quota remaining and estimated overage."""

    plan: Plan
    billing_period: str
    runs_used: int
    monthly_run_limit: int
    remaining_runs: int
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    llm_cost_usd: float
    included_runs: int | None = None
    overage_runs: int = 0
    overage_usd_per_run: float = 0.0
    estimated_overage_usd: float = 0.0


class UsageLedgerOut(APIModel):
    id: UUID
    org_id: UUID
    incident_id: UUID | None = None
    event_type: UsageEventType
    provider: str | None = None
    model: str | None = None
    prompt_tokens: int
    completion_tokens: int
    cost_usd: float
    billing_period: str
    created_at: datetime


class RepoMemoryOut(APIModel):
    id: UUID
    repo_id: UUID | None = None
    error_signature: str
    root_cause_summary: str
    patch_summary: str | None = None
    outcome: MemoryOutcome
    feedback_reason: str | None = None
    created_at: datetime


class ApiKeyCreate(APIModel):
    model_config = ConfigDict(from_attributes=True, extra="forbid")

    name: str = Field(min_length=1, max_length=120)
    role: Role = Role.VIEWER

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("name must not be blank")
        return cleaned


class ApiKeyOut(APIModel):
    """API key metadata. Never includes the raw key or its hash."""

    id: UUID
    name: str
    prefix: str
    role: Role
    created_at: datetime
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None


class ApiKeyCreated(ApiKeyOut):
    """Returned exactly once when a key is created."""

    api_key: str = Field(description="Raw API key; shown once and never stored in plaintext.")


# ---------------------------------------------------------------------------
# Strict LLM output schemas (parsed with Pydantic; one repair-retry on failure)
# ---------------------------------------------------------------------------
class RootCauseHypothesis(StrictLLMModel):
    summary: str = Field(min_length=1, max_length=4000)
    error_signature: str = Field(min_length=3, max_length=512)
    target_files: list[str] = Field(min_length=1, max_length=20)
    fix_plan: list[str] = Field(min_length=1, max_length=20)
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_refs: list[str] = Field(default_factory=list, max_length=50)


class PatchProposal(StrictLLMModel):
    unified_diff: str = Field(min_length=1)
    target_files: list[str] = Field(min_length=1, max_length=20)
    regression_test_path: str = Field(min_length=1, max_length=1024)
    regression_test_code: str = Field(min_length=1)
    explanation: str = Field(default="", max_length=2000)


class ArchitectureRisk(StrictLLMModel):
    title: str = Field(min_length=1, max_length=200)
    severity: Literal["low", "medium", "high", "critical"]
    summary: str = Field(min_length=1, max_length=2000)
    evidence_refs: list[str] = Field(default_factory=list, max_length=50)


class RefactoringRFC(StrictLLMModel):
    title: str = Field(min_length=1, max_length=200)
    rationale: str = Field(min_length=1, max_length=2000)
    proposed_change: str = Field(min_length=1, max_length=4000)
    risk: Literal["low", "medium", "high"]
    estimated_effort: Literal["S", "M", "L", "XL"]


class EvolveReport(StrictLLMModel):
    summary: str = Field(min_length=1, max_length=2000)
    architecture_risks: list[ArchitectureRisk] = Field(max_length=20)
    mini_rfcs: list[RefactoringRFC] = Field(max_length=10)
    cost_notes: list[str] = Field(default_factory=list, max_length=20)


class IncidentAnalyzeResponse(APIModel):
    hypothesis: RootCauseHypothesis
    provider: str
    model: str
    cost_usd: float
    latency_ms: int
    evidence_estimated_tokens: int
    memory_matches: int = 0
