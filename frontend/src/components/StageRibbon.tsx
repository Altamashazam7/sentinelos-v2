import { Fragment } from 'react';
import { formatTimeOfDay, statusBadgeClass, statusLabel } from '../lib/format';
import type { IncidentDetail, TimelineEventOut } from '../types';

export type RibbonStageKey =
  | 'ingest'
  | 'diagnose'
  | 'patch'
  | 'validate'
  | 'human_gate'
  | 'pr';

export type RibbonStageState = 'pending' | 'active' | 'completed' | 'blocked' | 'unavailable';

interface RibbonStage {
  key: RibbonStageKey;
  label: string;
  state: RibbonStageState;
  detail: string;
  timestamp: string | null;
}

const STAGE_LABELS: Record<RibbonStageKey, string> = {
  ingest: 'Ingest',
  diagnose: 'Diagnose',
  patch: 'Patch',
  validate: 'Validate',
  human_gate: 'Human Gate',
  pr: 'PR',
};

const BACKEND_STAGE_TO_RIBBON: Record<string, RibbonStageKey> = {
  queue: 'ingest',
  ingest: 'ingest',
  diagnose: 'diagnose',
  patch: 'patch',
  validate: 'validate',
  approval: 'human_gate',
  deliver: 'pr',
};

const STATE_LABEL: Record<RibbonStageState, string> = {
  pending: 'PENDING',
  active: 'ACTIVE',
  completed: 'COMPLETED',
  blocked: 'BLOCKED',
  unavailable: 'UNAVAILABLE',
};

function eventTime(event: TimelineEventOut): number {
  const parsed = Date.parse(event.created_at);
  return Number.isNaN(parsed) ? 0 : parsed;
}

function sortEvents(events: TimelineEventOut[]): TimelineEventOut[] {
  return [...events].sort((left, right) => {
    const delta = eventTime(left) - eventTime(right);
    if (delta !== 0) {
      return delta;
    }
    return left.id.localeCompare(right.id);
  });
}

function payloadString(payload: Record<string, unknown> | null, key: string): string | null {
  if (!payload) {
    return null;
  }
  const value = payload[key];
  return typeof value === 'string' && value.trim() ? value.trim() : null;
}

function mapErrorStage(events: TimelineEventOut[], index: number): RibbonStageKey {
  const direct = BACKEND_STAGE_TO_RIBBON[events[index].stage];
  if (direct) {
    return direct;
  }
  for (let cursor = index - 1; cursor >= 0; cursor -= 1) {
    const mapped = BACKEND_STAGE_TO_RIBBON[events[cursor].stage];
    if (mapped) {
      return mapped;
    }
  }
  return 'ingest';
}

function cardClass(key: RibbonStageKey, state: RibbonStageState): string {
  switch (state) {
    case 'completed':
      return 'border-emerald-400/25 bg-emerald-500/5 shadow-glow-emerald';
    case 'active':
      return key === 'human_gate'
        ? 'border-amber-400/40 bg-amber-500/10 shadow-glow-amber'
        : 'border-sky-400/40 bg-sky-500/10 shadow-glow-sky';
    case 'blocked':
      return 'border-rose-400/35 bg-rose-500/10 shadow-glow-rose';
    case 'unavailable':
      return 'border-dashed border-slate-700/70 bg-slate-900/30';
    default:
      return 'border-slate-800/90 bg-slate-900/40';
  }
}

function pillClass(state: RibbonStageState): string {
  switch (state) {
    case 'completed':
      return 'border-emerald-400/30 bg-emerald-500/10 text-emerald-200';
    case 'active':
      return 'border-sky-400/35 bg-sky-500/10 text-sky-200';
    case 'blocked':
      return 'border-rose-400/35 bg-rose-500/10 text-rose-200';
    case 'unavailable':
      return 'border-slate-700/70 bg-slate-900/40 text-slate-500';
    default:
      return 'border-slate-700 bg-slate-900/50 text-slate-400';
  }
}

function dotClass(state: RibbonStageState): string {
  switch (state) {
    case 'completed':
      return 'bg-emerald-300';
    case 'active':
      return 'animate-pulse-soft bg-sky-300';
    case 'blocked':
      return 'bg-rose-400';
    case 'unavailable':
      return 'bg-slate-600';
    default:
      return 'bg-slate-500';
  }
}

function deriveStages(incident: IncidentDetail): RibbonStage[] {
  const sorted = sortEvents(incident.timeline);
  const status = incident.status;
  const isTerminal = status === 'triaged' || status === 'blocked' || status === 'failed';

  const errorEventByStage = new Map<RibbonStageKey, TimelineEventOut>();
  sorted.forEach((event, index) => {
    if (event.event_type === 'error') {
      errorEventByStage.set(mapErrorStage(sorted, index), event);
    }
  });

  const hasEvent = (predicate: (event: TimelineEventOut) => boolean): boolean =>
    sorted.some(predicate);

  const hasIngestResult = hasEvent(
    (event) => event.stage === 'ingest' && event.event_type === 'stage_result',
  );
  const hasDiagnoseResult = hasEvent(
    (event) => event.stage === 'diagnose' && event.event_type === 'stage_result',
  );
  const diagnoseTriaged = hasEvent(
    (event) =>
      event.stage === 'diagnose' &&
      event.event_type === 'stage_result' &&
      payloadString(event.payload_json, 'outcome') === 'triaged',
  );
  const hasPatchStart = hasEvent(
    (event) => event.stage === 'patch' && event.event_type === 'stage_start',
  );
  const hasValidateStart = hasEvent(
    (event) => event.stage === 'validate' && event.event_type === 'stage_start',
  );
  const validatePassed = hasEvent(
    (event) =>
      event.stage === 'validate' &&
      event.event_type === 'stage_result' &&
      payloadString(event.payload_json, 'outcome') === 'awaiting_approval',
  );
  const validateTriaged = hasEvent(
    (event) =>
      event.stage === 'validate' &&
      event.event_type === 'stage_result' &&
      payloadString(event.payload_json, 'outcome') === 'triaged',
  );
  const hasDeliverStart = hasEvent(
    (event) => event.stage === 'deliver' && event.event_type === 'stage_start',
  );
  const deliverApproved = hasEvent(
    (event) =>
      event.stage === 'deliver' &&
      event.event_type === 'approval' &&
      payloadString(event.payload_json, 'decision') === 'approved',
  );

  const patchProduced = incident.patch_attempts.length > 0;
  const validatedPatch = incident.patch_attempts.some(
    (patch) =>
      patch.status === 'validated' ||
      (patch.red_before_pass === true &&
        patch.green_after_pass === true &&
        patch.existing_tests_pass === true),
  );
  const approvedDecision = incident.approvals.some((approval) => approval.decision === 'approved');
  const rejectedDecision = incident.approvals.some((approval) => approval.decision === 'rejected');

  const beyondIngest =
    [
      'diagnosing',
      'patching',
      'validating',
      'awaiting_approval',
      'applying',
      'pr_opened',
    ].includes(status) || hasDiagnoseResult;
  const beyondDiagnose =
    ['patching', 'validating', 'awaiting_approval', 'applying', 'pr_opened'].includes(status) ||
    hasPatchStart ||
    hasValidateStart ||
    patchProduced;
  const beyondPatch =
    ['validating', 'awaiting_approval', 'applying', 'pr_opened'].includes(status) ||
    hasValidateStart ||
    validatedPatch;
  const humanGateCompleted =
    hasDeliverStart ||
    status === 'applying' ||
    status === 'pr_opened' ||
    approvedDecision ||
    incident.pr_url !== null;

  const lastIncoming = (stages: string[]): TimelineEventOut | null => {
    for (let index = sorted.length - 1; index >= 0; index -= 1) {
      if (stages.includes(sorted[index].stage)) {
        return sorted[index];
      }
    }
    return null;
  };

  const custom = (
    state: RibbonStageState,
    detail: string,
    timestamp: string | null = null,
  ): { customDetail: string; customTime: string | null; state: RibbonStageState } => ({
    state,
    customDetail: detail,
    customTime: timestamp,
  });

  const build = (
    key: RibbonStageKey,
    state: RibbonStageState,
    event: TimelineEventOut | null,
    override?: { customDetail: string; customTime: string | null; state: RibbonStageState },
  ): RibbonStage => {
    const finalState = override?.state ?? state;
    let detail: string;
    if (override) {
      detail = override.customDetail;
    } else if (finalState === 'blocked') {
      detail = event?.message ?? 'Blocked in this stage.';
    } else if (finalState === 'active') {
      detail = event?.message ?? 'In progress.';
    } else if (finalState === 'completed') {
      detail = event?.message ?? 'Completed.';
    } else if (finalState === 'unavailable') {
      detail = 'Not reached by this incident.';
    } else {
      detail = 'Waiting for upstream stages.';
    }
    return {
      key,
      label: STAGE_LABELS[key],
      state: finalState,
      detail,
      timestamp: override ? override.customTime : (event?.created_at ?? null),
    };
  };

  // --- Ingest ---------------------------------------------------------------
  const ingestError = errorEventByStage.get('ingest') ?? null;
  const ingestEvent = lastIncoming(['ingest']);
  let ingestState: RibbonStageState;
  if (ingestError) {
    ingestState = 'blocked';
  } else if (hasIngestResult || beyondIngest) {
    ingestState = 'completed';
  } else if (status === 'ingesting') {
    ingestState = 'active';
  } else if (isTerminal) {
    ingestState = 'unavailable';
  } else {
    ingestState = 'pending';
  }

  // --- Diagnose -------------------------------------------------------------
  const diagnoseError = errorEventByStage.get('diagnose') ?? null;
  const diagnoseEvent = lastIncoming(['diagnose']);
  let diagnoseState: RibbonStageState;
  if (diagnoseError) {
    diagnoseState = 'blocked';
  } else if (hasDiagnoseResult || beyondDiagnose) {
    diagnoseState = 'completed';
  } else if (status === 'diagnosing') {
    diagnoseState = 'active';
  } else if (isTerminal) {
    diagnoseState = 'unavailable';
  } else {
    diagnoseState = 'pending';
  }

  // --- Patch ----------------------------------------------------------------
  const patchError = errorEventByStage.get('patch') ?? null;
  const patchEvent = lastIncoming(['patch']);
  let patchState: RibbonStageState;
  if (patchError) {
    patchState = 'blocked';
  } else if (status === 'patching') {
    patchState = 'active';
  } else if (beyondPatch || patchProduced) {
    patchState = 'completed';
  } else if (diagnoseTriaged || isTerminal) {
    patchState = 'unavailable';
  } else {
    patchState = 'pending';
  }

  // --- Validate -------------------------------------------------------------
  const validateError = errorEventByStage.get('validate') ?? null;
  const validateEvent = lastIncoming(['validate']);
  let validateState: RibbonStageState;
  if (validateError || validateTriaged) {
    validateState = 'blocked';
  } else if (
    validatePassed ||
    validatedPatch ||
    status === 'awaiting_approval' ||
    status === 'applying' ||
    status === 'pr_opened'
  ) {
    validateState = 'completed';
  } else if (status === 'validating') {
    validateState = 'active';
  } else if (diagnoseTriaged || isTerminal) {
    validateState = 'unavailable';
  } else {
    validateState = 'pending';
  }
  const validateEventForDisplay =
    validateError ??
    (validateTriaged
      ? [...sorted]
          .reverse()
          .find(
            (event) =>
              event.stage === 'validate' &&
              event.event_type === 'stage_result' &&
              payloadString(event.payload_json, 'outcome') === 'triaged',
          ) ?? validateEvent
      : validateEvent);

  // --- Human Gate -----------------------------------------------------------
  const rejectedEvent =
    [...sorted]
      .reverse()
      .find(
        (event) =>
          event.event_type === 'approval' &&
          payloadString(event.payload_json, 'decision') === 'rejected',
      ) ?? null;
  const rejectedApproval = incident.approvals.find((approval) => approval.decision === 'rejected');
  const approvedApproval = incident.approvals.find((approval) => approval.decision === 'approved');
  const deliverStartEvent = hasDeliverStart
    ? sorted.find((event) => event.stage === 'deliver' && event.event_type === 'stage_start') ??
      null
    : null;

  let humanGateState: RibbonStageState;
  if (rejectedDecision || rejectedEvent) {
    humanGateState = 'blocked';
  } else if (humanGateCompleted) {
    humanGateState = 'completed';
  } else if (status === 'awaiting_approval') {
    humanGateState = 'active';
  } else if (isTerminal) {
    humanGateState = 'unavailable';
  } else {
    humanGateState = 'pending';
  }

  let humanGateOverride: { customDetail: string; customTime: string | null; state: RibbonStageState };
  if (humanGateState === 'blocked') {
    const who = rejectedApproval?.approved_by ?? 'engineer';
    const reason = rejectedApproval?.reason ?? payloadString(rejectedEvent?.payload_json ?? null, 'reason');
    const when = rejectedApproval?.created_at ?? rejectedEvent?.created_at ?? null;
    humanGateOverride = custom(
      'blocked',
      reason ? `Rejected by ${who}: ${reason}` : `Rejected by ${who}.`,
      when,
    );
  } else if (humanGateState === 'completed') {
    if (approvedApproval) {
      humanGateOverride = custom(
        'completed',
        `Approved by ${approvedApproval.approved_by}`,
        approvedApproval.created_at,
      );
    } else if (deliverStartEvent) {
      humanGateOverride = custom(
        'completed',
        deliverStartEvent.message,
        deliverStartEvent.created_at,
      );
    } else {
      humanGateOverride = custom('completed', 'Approved for delivery.', null);
    }
  } else if (humanGateState === 'active') {
    humanGateOverride = custom(
      'active',
      'SentinelOS recommends. Engineers release. Awaiting decision.',
      null,
    );
  } else if (humanGateState === 'unavailable') {
    humanGateOverride = custom('unavailable', 'Not reached by this incident.', null);
  } else {
    humanGateOverride = custom('pending', 'Waiting for sandbox-validated patch.', null);
  }

  // --- PR -------------------------------------------------------------------
  const prError = errorEventByStage.get('pr') ?? null;
  const prEvent = lastIncoming(['deliver']);
  const prApprovalEvent =
    [...sorted]
      .reverse()
      .find(
        (event) =>
          event.stage === 'deliver' &&
          event.event_type === 'approval' &&
          payloadString(event.payload_json, 'decision') === 'approved',
      ) ?? null;
  let prState: RibbonStageState;
  if (prError) {
    prState = 'blocked';
  } else if (status === 'pr_opened' || incident.pr_url !== null || deliverApproved) {
    prState = 'completed';
  } else if (status === 'applying' || hasDeliverStart) {
    prState = 'active';
  } else if (isTerminal) {
    prState = 'unavailable';
  } else {
    prState = 'pending';
  }

  return [
    build('ingest', ingestState, ingestError ?? ingestEvent),
    build('diagnose', diagnoseState, diagnoseError ?? diagnoseEvent),
    build('patch', patchState, patchError ?? patchEvent),
    build('validate', validateState, validateEventForDisplay),
    build('human_gate', humanGateState, rejectedEvent ?? deliverStartEvent, humanGateOverride),
    build('pr', prState, prError ?? prApprovalEvent ?? prEvent),
  ];
}

function stateLabelFor(key: RibbonStageKey, state: RibbonStageState): string {
  // Awaiting human approval is the amber/queued-style active state.
  if (state === 'active' && key !== 'human_gate') {
    return STATE_LABEL.active;
  }
  return STATE_LABEL[state];
}

interface StageRibbonProps {
  incident: IncidentDetail;
}

export function StageRibbon({ incident }: StageRibbonProps) {
  const stages = deriveStages(incident);

  return (
    <section className="panel" aria-label="Stage execution ribbon">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">Stage Execution Ribbon</h2>
          <p className="mt-1 text-xs text-slate-500">
            Ingest → Diagnose → Patch → Validate → Human Gate → PR, derived from persisted
            timeline events and live incident status.
          </p>
        </div>
        <span
          className={`inline-flex rounded-md border px-2 py-0.5 text-[11px] font-semibold tracking-wide ${statusBadgeClass(incident.status)}`}
        >
          {statusLabel(incident.status)}
        </span>
      </div>

      <div className="p-4 sm:p-5">
        <ol className="flex flex-col gap-2 xl:flex-row xl:items-stretch">
          {stages.map((stage, index) => (
            <Fragment key={stage.key}>
              <li className="flex min-w-0 flex-1 flex-col">
                <div
                  className={`flex h-full flex-col rounded-xl border p-3 transition-colors ${cardClass(stage.key, stage.state)}`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[10px] tracking-[0.18em] text-slate-500">
                      {String(index + 1).padStart(2, '0')}
                    </span>
                    <span
                      className={`inline-flex items-center gap-1.5 rounded-md border px-1.5 py-0.5 font-mono text-[9px] font-semibold tracking-[0.12em] ${pillClass(stage.state)}`}
                    >
                      <span
                        className={`inline-block h-1.5 w-1.5 rounded-full ${
                          stage.state === 'blocked'
                            ? 'bg-rose-400'
                            : stage.state === 'active' && stage.key === 'human_gate'
                              ? 'animate-pulse-soft bg-amber-300'
                              : dotClass(stage.state)
                        }`}
                        aria-hidden="true"
                      />
                      {stateLabelFor(stage.key, stage.state)}
                    </span>
                  </div>
                  <p className="mt-2 text-sm font-semibold text-slate-100">{stage.label}</p>
                  <p
                    className="mt-1 line-clamp-2 text-[11px] leading-4 text-slate-400"
                    title={stage.detail}
                  >
                    {stage.detail}
                  </p>
                  <p className="mt-auto pt-2 font-mono text-[10px] text-slate-500">
                    {stage.timestamp ? formatTimeOfDay(stage.timestamp) : '—'}
                  </p>
                </div>
              </li>
              {index < stages.length - 1 ? (
                <li
                  aria-hidden="true"
                  className="hidden w-4 shrink-0 items-center justify-center text-slate-600 xl:flex"
                >
                  →
                </li>
              ) : null}
            </Fragment>
          ))}
        </ol>
      </div>
    </section>
  );
}
