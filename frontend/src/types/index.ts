/**
 * Strict TypeScript contracts mirrored from backend Pydantic schemas.
 * UUIDs are represented as strings over the wire.
 */

export type UUID = string;
export type ISODateString = string;

export type Plan = 'free' | 'team' | 'growth' | 'enterprise';
export type Role = 'viewer' | 'approver' | 'admin';
export type IncidentSource = 'manual' | 'github_actions' | 'sentry' | 'demo';
export type IncidentStatus =
  | 'queued'
  | 'ingesting'
  | 'diagnosing'
  | 'patching'
  | 'validating'
  | 'awaiting_approval'
  | 'triaged'
  | 'applying'
  | 'pr_opened'
  | 'blocked'
  | 'failed';
export type TimelineEventType = 'stage_start' | 'stage_result' | 'warning' | 'error' | 'approval';
export type PatchStatus = 'proposed' | 'validated' | 'rejected' | 'blocked';
export type SandboxProvider = 'docker' | 'daytona';
export type ApprovalDecision = 'approved' | 'rejected';
export type MemoryOutcome = 'merged' | 'rejected' | 'closed';
export type UsageEventType = 'llm_call' | 'sandbox_run' | 'verified_pr';
export type Language = 'python' | 'node' | 'go';
export type IntegrationStatus = 'configured' | 'unconfigured' | 'disabled';
export type RiskSeverity = 'low' | 'medium' | 'high' | 'critical';
export type RFCLevel = 'low' | 'medium' | 'high';
export type Effort = 'S' | 'M' | 'L' | 'XL';

// ---------------------------------------------------------------------------
// Health
// ---------------------------------------------------------------------------
export interface HealthResponse {
  status: 'ok' | 'degraded';
  service: string;
  version: string;
  env: 'local' | 'prod';
  db: 'ok' | 'unavailable';
  auth_enabled: boolean;
  sandbox_provider: SandboxProvider;
  integrations: Record<string, IntegrationStatus>;
}

// ---------------------------------------------------------------------------
// Organization / repository
// ---------------------------------------------------------------------------
export interface OrganizationOut {
  id: UUID;
  name: string;
  plan: Plan;
  stripe_customer_id: string | null;
  monthly_run_limit: number;
  max_concurrent_sandboxes: number;
  zero_prompt_logging: boolean;
  created_at: ISODateString;
}

export interface OrganizationSettingsUpdate {
  zero_prompt_logging?: boolean | null;
  max_concurrent_sandboxes?: number | null;
}

export interface RepositoryOut {
  id: UUID;
  org_id: UUID;
  full_name: string;
  default_branch: string;
  language: Language;
  test_command: string | null;
  github_installation_id: number | null;
  active: boolean;
  created_at: ISODateString;
}

export interface RepositoryCreate {
  full_name: string;
  default_branch?: string;
  language?: Language;
  test_command?: string | null;
  github_installation_id?: number | null;
  active?: boolean;
}

export interface RepositoryUpdate {
  default_branch?: string | null;
  language?: Language | null;
  test_command?: string | null;
  github_installation_id?: number | null;
  active?: boolean | null;
}

export interface OrganizationSettingsOut {
  organization: OrganizationOut;
  repositories: RepositoryOut[];
  role: Role;
  llm_model: string;
  llm_fallback_models: string[];
  sandbox_provider: SandboxProvider;
  integrations: Record<string, IntegrationStatus>;
  runs_used: number;
  billing_period: string;
}

export interface ApiKeyOut {
  id: UUID;
  name: string;
  prefix: string;
  role: Role;
  created_at: ISODateString;
  last_used_at: ISODateString | null;
  revoked_at: ISODateString | null;
}

export interface ApiKeyCreate {
  name: string;
  role: Role;
}

export interface ApiKeyCreated extends ApiKeyOut {
  api_key: string;
}

// ---------------------------------------------------------------------------
// Incidents
// ---------------------------------------------------------------------------
export interface IncidentCreate {
  title: string;
  repo_id?: UUID | null;
  source?: IncidentSource;
  severity?: string | null;
  external_id?: string | null;
  raw_payload?: Record<string, unknown> | null;
}

export interface IncidentAccepted {
  incident_id: UUID;
  status: IncidentStatus;
  enqueued: boolean;
}

export interface TimelineEventOut {
  id: UUID;
  incident_id: UUID;
  stage: string;
  event_type: TimelineEventType;
  actor: string;
  message: string;
  payload_json: Record<string, unknown> | null;
  created_at: ISODateString;
}

export interface PatchAttemptOut {
  id: UUID;
  incident_id: UUID;
  attempt_number: number;
  target_files: string[];
  unified_diff: string;
  regression_test_path: string | null;
  regression_test_code: string | null;
  diff_sha256: string;
  test_sha256: string;
  files_changed: number;
  lines_changed: number;
  red_before_pass: boolean | null;
  green_after_pass: boolean | null;
  existing_tests_pass: boolean | null;
  sandbox_provider: SandboxProvider | null;
  sandbox_duration_sec: number | null;
  sandbox_stdout: string | null;
  sandbox_stderr: string | null;
  status: PatchStatus;
  block_reason: string | null;
  created_at: ISODateString;
}

export interface ApprovalOut {
  id: UUID;
  incident_id: UUID;
  patch_attempt_id: UUID;
  approved_by: string;
  decision: ApprovalDecision;
  diff_sha256: string;
  test_sha256: string;
  reason: string | null;
  created_at: ISODateString;
}

export interface IncidentSummary {
  id: UUID;
  org_id: UUID;
  repo_id: UUID | null;
  source: IncidentSource;
  external_id: string | null;
  title: string;
  status: IncidentStatus;
  severity: string | null;
  confidence: number | null;
  pr_url: string | null;
  error_message: string | null;
  llm_cost_usd: number;
  duration_ms: number | null;
  enqueued_at: ISODateString | null;
  created_at: ISODateString;
  updated_at: ISODateString;
}

export interface IncidentDetail extends IncidentSummary {
  raw_payload_scrubbed: Record<string, unknown> | null;
  root_cause_json: Record<string, unknown> | null;
  timeline: TimelineEventOut[];
  patch_attempts: PatchAttemptOut[];
  approvals: ApprovalOut[];
}

export interface IncidentListResponse {
  items: IncidentSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface IncidentStats {
  total_incidents: number;
  verified_prs_opened: number;
  prs_merged: number;
  prs_rejected: number;
  acceptance_rate_pct: number;
  median_time_to_pr_sec: number;
  avg_cost_usd: number;
}

export interface WsTicketResponse {
  ticket: string;
  expires_in: number;
  incident_id: UUID;
}

// ---------------------------------------------------------------------------
// Apply-fix / approvals
// ---------------------------------------------------------------------------
export interface ApplyFixRequest {
  approved: boolean;
  approver: string;
  patch_attempt_id: UUID;
  diff_sha256: string;
  test_sha256: string;
  reason?: string | null;
}

export interface ApplyFixResponse {
  incident_id: UUID;
  patch_attempt_id: UUID;
  approval_id: UUID;
  decision: ApprovalDecision;
  status: IncidentStatus;
  pr_url: string | null;
  branch: string | null;
  commit_sha: string | null;
  message: string | null;
}

// ---------------------------------------------------------------------------
// Analysis / evolution
// ---------------------------------------------------------------------------
export interface RootCauseHypothesis {
  summary: string;
  error_signature: string;
  target_files: string[];
  fix_plan: string[];
  confidence: number;
  evidence_refs: string[];
}

export interface IncidentAnalyzeRequest {
  title?: string | null;
  logs?: string;
  stack_trace?: string | null;
  diff?: string | null;
  error_message?: string | null;
  repo_id?: UUID | null;
  language?: Language | null;
}

export interface IncidentAnalyzeResponse {
  hypothesis: RootCauseHypothesis;
  provider: string;
  model: string;
  cost_usd: number;
  latency_ms: number;
  evidence_estimated_tokens: number;
  memory_matches: number;
}

export interface EvolveRequest {
  repo_id: UUID;
  focus?: string | null;
  max_risks?: number;
}

export interface ArchitectureRisk {
  title: string;
  severity: RiskSeverity;
  summary: string;
  evidence_refs: string[];
}

export interface RefactoringRFC {
  title: string;
  rationale: string;
  proposed_change: string;
  risk: RFCLevel;
  estimated_effort: Effort;
}

export interface EvolveReport {
  summary: string;
  architecture_risks: ArchitectureRisk[];
  mini_rfcs: RefactoringRFC[];
  cost_notes: string[];
}

// ---------------------------------------------------------------------------
// WebSocket frames
// ---------------------------------------------------------------------------
export interface WsTimelineEventFrame {
  type: 'timeline_event';
  event: TimelineEventOut;
}

export interface WsStreamEndFrame {
  type: 'stream_end';
  incident_id: UUID;
  status: IncidentStatus;
  event_count: number;
}

export interface WsErrorFrame {
  type: 'error';
  code: string;
  message: string;
}

export type WsReplayFrame = WsTimelineEventFrame | WsStreamEndFrame | WsErrorFrame;

// ---------------------------------------------------------------------------
// Webhooks
// ---------------------------------------------------------------------------
export interface WebhookAccepted {
  status: 'accepted' | 'duplicate' | 'ignored' | 'updated';
  incident_id: UUID | null;
  duplicate: boolean;
  enqueued: boolean;
  detail: string | null;
}
