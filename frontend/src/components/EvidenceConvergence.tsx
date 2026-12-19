import { useMemo } from 'react';
import { formatConfidence } from '../lib/format';
import type { IncidentDetail, TimelineEventOut } from '../types';

interface SignalNode {
  key: string;
  label: string;
  detail: string;
  recorded: boolean;
  present: boolean;
}

interface FoundText {
  key: string;
  text: string;
}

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

function payloadNumber(payload: Record<string, unknown> | null, key: string): number | null {
  if (!payload) {
    return null;
  }
  const value = payload[key];
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function payloadString(payload: Record<string, unknown> | null, key: string): string | null {
  if (!payload) {
    return null;
  }
  const value = payload[key];
  return typeof value === 'string' && value.trim() ? value.trim() : null;
}

function asString(value: unknown): string | null {
  return typeof value === 'string' && value.trim() ? value.trim() : null;
}

function asStringArray(value: unknown): string[] {
  if (Array.isArray(value)) {
    return value.filter((item): item is string => typeof item === 'string' && item.trim() !== '');
  }
  return [];
}

function collectTextByKeys(
  value: unknown,
  keys: Set<string>,
  depth = 0,
  output: FoundText[] = [],
  prefix = '',
): FoundText[] {
  if (depth > 4 || output.length >= 20 || value === null || value === undefined) {
    return output;
  }
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    return output;
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => {
      collectTextByKeys(item, keys, depth + 1, output, `${prefix}[${index}].`);
    });
    return output;
  }
  if (typeof value === 'object') {
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
      if (child === null || child === undefined) {
        continue;
      }
      const lower = key.toLowerCase();
      if (keys.has(lower) && typeof child === 'string' && child.trim()) {
        output.push({ key: `${prefix}${key}`, text: child });
      } else {
        collectTextByKeys(child, keys, depth + 1, output, `${prefix}${key}.`);
      }
    }
  }
  return output;
}

function countNonEmptyLines(text: string): number {
  return text.split(/\r?\n/).filter((line) => line.trim().length > 0).length;
}

function plural(count: number, singular: string, pluralForm?: string): string {
  return count === 1 ? singular : (pluralForm ?? `${singular}s`);
}

function signalCardClass(signal: SignalNode): string {
  if (signal.present) {
    return 'border-sky-400/25 bg-sky-500/5';
  }
  if (signal.recorded) {
    return 'border-slate-700/80 bg-slate-900/40';
  }
  return 'border-dashed border-slate-800 bg-transparent';
}

function signalBadgeClass(signal: SignalNode): string {
  if (signal.present) {
    return 'border-sky-400/30 bg-sky-500/10 text-sky-200';
  }
  if (signal.recorded) {
    return 'border-slate-700 bg-slate-900/50 text-slate-400';
  }
  return 'border-slate-800 bg-slate-900/30 text-slate-600';
}

function signalBadgeText(signal: SignalNode): string {
  if (signal.present) {
    return 'PRESENT';
  }
  if (signal.recorded) {
    return 'ZERO';
  }
  return 'N/A';
}

function confidenceTextClass(confidence: number | null): string {
  if (confidence === null) {
    return 'text-slate-400';
  }
  if (confidence >= 0.75) {
    return 'text-emerald-300';
  }
  if (confidence >= 0.5) {
    return 'text-amber-200';
  }
  return 'text-rose-200';
}

function confidenceBarClass(confidence: number | null): string {
  if (confidence === null) {
    return 'bg-slate-700';
  }
  if (confidence >= 0.75) {
    return 'bg-emerald-400';
  }
  if (confidence >= 0.5) {
    return 'bg-amber-400';
  }
  return 'bg-rose-400';
}

function buildSignals(incident: IncidentDetail): {
  signals: SignalNode[];
  estimatedTokens: number | null;
  truncated: boolean | null;
  model: string | null;
  provider: string | null;
} {
  const timeline = sortEvents(incident.timeline);
  const ingestResult =
    [...timeline]
      .reverse()
      .find((event) => event.stage === 'ingest' && event.event_type === 'stage_result') ?? null;
  const diagnoseResults = timeline.filter(
    (event) => event.stage === 'diagnose' && event.event_type === 'stage_result',
  );
  const memoryResult =
    [...diagnoseResults]
      .reverse()
      .find((event) => payloadNumber(event.payload_json, 'memory_matches') !== null) ?? null;
  const metadataResult =
    [...diagnoseResults]
      .reverse()
      .find((event) => payloadString(event.payload_json, 'model') !== null) ?? null;

  const raw = incident.raw_payload_scrubbed;

  const logTexts = collectTextByKeys(raw, new Set(['logs', 'log', 'output', 'stderr', 'stdout']));
  let logsSignal: SignalNode;
  if (logTexts.length > 0) {
    const lines = logTexts.reduce((total, item) => total + countNonEmptyLines(item.text), 0);
    logsSignal = {
      key: 'logs',
      label: 'Logs',
      detail: `${lines} ${plural(lines, 'line')} captured`,
      recorded: true,
      present: lines > 0,
    };
  } else {
    const errorTexts = collectTextByKeys(
      raw,
      new Set(['error_message', 'exception', 'error']),
    );
    if (errorTexts.length > 0) {
      logsSignal = {
        key: 'logs',
        label: 'Logs',
        detail: 'Error message captured',
        recorded: true,
        present: true,
      };
    } else {
      logsSignal = {
        key: 'logs',
        label: 'Logs',
        detail: 'Not recorded',
        recorded: false,
        present: false,
      };
    }
  }

  const stackFrameCount = payloadNumber(ingestResult?.payload_json ?? null, 'stack_frames');
  let stackSignal: SignalNode;
  if (stackFrameCount !== null) {
    stackSignal = {
      key: 'stack',
      label: 'Stack Trace',
      detail: `${stackFrameCount} ${plural(stackFrameCount, 'frame')} extracted`,
      recorded: true,
      present: stackFrameCount > 0,
    };
  } else {
    const rawFrames = raw?.frames;
    const stackTexts = collectTextByKeys(
      raw,
      new Set(['stack_trace', 'stacktrace', 'traceback']),
    );
    if (Array.isArray(rawFrames) && rawFrames.length > 0) {
      stackSignal = {
        key: 'stack',
        label: 'Stack Trace',
        detail: `${rawFrames.length} ${plural(rawFrames.length, 'frame')} captured`,
        recorded: true,
        present: true,
      };
    } else if (stackTexts.length > 0) {
      const lines = stackTexts.reduce((total, item) => total + countNonEmptyLines(item.text), 0);
      stackSignal = {
        key: 'stack',
        label: 'Stack Trace',
        detail: `${lines} ${plural(lines, 'line')} captured`,
        recorded: true,
        present: lines > 0,
      };
    } else {
      stackSignal = {
        key: 'stack',
        label: 'Stack Trace',
        detail: 'Not recorded',
        recorded: false,
        present: false,
      };
    }
  }

  const recentCommitCount = payloadNumber(ingestResult?.payload_json ?? null, 'recent_commits');
  let commitsSignal: SignalNode;
  if (recentCommitCount !== null) {
    commitsSignal = {
      key: 'commits',
      label: 'Recent Commits',
      detail: `${recentCommitCount} ${plural(recentCommitCount, 'commit')} inspected`,
      recorded: true,
      present: recentCommitCount > 0,
    };
  } else {
    const rawCommits = raw?.recent_commits ?? raw?.commits;
    if (Array.isArray(rawCommits)) {
      commitsSignal = {
        key: 'commits',
        label: 'Recent Commits',
        detail: `${rawCommits.length} ${plural(rawCommits.length, 'commit')} captured`,
        recorded: true,
        present: rawCommits.length > 0,
      };
    } else {
      commitsSignal = {
        key: 'commits',
        label: 'Recent Commits',
        detail: 'Not recorded',
        recorded: false,
        present: false,
      };
    }
  }

  const failingTestCount = payloadNumber(ingestResult?.payload_json ?? null, 'failing_tests');
  let testsSignal: SignalNode;
  if (failingTestCount !== null) {
    testsSignal = {
      key: 'tests',
      label: 'Failing Tests',
      detail: `${failingTestCount} failing ${plural(failingTestCount, 'test')} detected`,
      recorded: true,
      present: failingTestCount > 0,
    };
  } else {
    const rawFailing = raw?.failing_tests;
    if (Array.isArray(rawFailing)) {
      testsSignal = {
        key: 'tests',
        label: 'Failing Tests',
        detail: `${rawFailing.length} failing ${plural(rawFailing.length, 'test')} captured`,
        recorded: true,
        present: rawFailing.length > 0,
      };
    } else {
      const fromLogs = logTexts.reduce((total, item) => {
        const matches = item.text.match(/(?:^|\n)\s*(?:FAILED|ERROR)\s+[^\s]+/g);
        return total + (matches ? matches.length : 0);
      }, 0);
      if (fromLogs > 0) {
        testsSignal = {
          key: 'tests',
          label: 'Failing Tests',
          detail: `${fromLogs} failing ${plural(fromLogs, 'test')} parsed from logs`,
          recorded: true,
          present: true,
        };
      } else {
        testsSignal = {
          key: 'tests',
          label: 'Failing Tests',
          detail: 'Not recorded',
          recorded: false,
          present: false,
        };
      }
    }
  }

  const memoryMatches = payloadNumber(memoryResult?.payload_json ?? null, 'memory_matches');
  let memorySignal: SignalNode;
  if (memoryMatches !== null) {
    memorySignal = {
      key: 'memory',
      label: 'Repo Memory',
      detail:
        memoryMatches === 0
          ? 'No similar incident memories'
          : `${memoryMatches} similar incident ${plural(memoryMatches, 'match', 'matches')}`,
      recorded: true,
      present: memoryMatches > 0,
    };
  } else {
    memorySignal = {
      key: 'memory',
      label: 'Repo Memory',
      detail: 'Not recorded',
      recorded: false,
      present: false,
    };
  }

  return {
    signals: [logsSignal, stackSignal, commitsSignal, testsSignal, memorySignal],
    estimatedTokens: payloadNumber(ingestResult?.payload_json ?? null, 'estimated_tokens'),
    truncated:
      typeof ingestResult?.payload_json?.truncated === 'boolean'
        ? (ingestResult.payload_json.truncated as boolean)
        : null,
    model: payloadString(metadataResult?.payload_json ?? null, 'model'),
    provider: payloadString(metadataResult?.payload_json ?? null, 'provider'),
  };
}

interface EvidenceConvergenceProps {
  incident: IncidentDetail;
}

export function EvidenceConvergence({ incident }: EvidenceConvergenceProps) {
  const { signals, estimatedTokens, truncated, model, provider } = useMemo(
    () => buildSignals(incident),
    [incident],
  );

  const rootCause = incident.root_cause_json;
  const summary = asString(rootCause?.summary);
  const errorSignature = asString(rootCause?.error_signature);
  const targetFiles = asStringArray(rootCause?.target_files);
  const evidenceRefs = asStringArray(rootCause?.evidence_refs);
  const fixPlan = asStringArray(rootCause?.fix_plan);
  const payloadConfidence =
    typeof rootCause?.confidence === 'number' && Number.isFinite(rootCause.confidence)
      ? rootCause.confidence
      : null;
  const confidence = incident.confidence ?? payloadConfidence;

  const hasHypothesis =
    Boolean(summary) ||
    Boolean(errorSignature) ||
    targetFiles.length > 0 ||
    evidenceRefs.length > 0 ||
    confidence !== null;
  const presentCount = signals.filter((signal) => signal.present).length;
  const recordedCount = signals.filter((signal) => signal.recorded).length;
  const confidencePct =
    confidence === null ? 0 : Math.max(0, Math.min(100, Math.round(confidence * 100)));
  const yPositions = [30, 90, 150, 210, 270];
  const targetY = 150;

  return (
    <section className="panel" aria-label="Evidence convergence">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">Evidence Convergence</h2>
          <p className="mt-1 text-xs text-slate-500">
            Persisted ingest and diagnosis signals converging into the root-cause hypothesis —
            no synthetic evidence.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded-md border border-slate-700/80 bg-slate-900/50 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-slate-300">
            {presentCount}/{signals.length} signals present
          </span>
          {estimatedTokens !== null ? (
            <span
              className="rounded-md border border-slate-700/80 bg-slate-900/50 px-2 py-0.5 font-mono text-[10px] text-slate-400"
              title="Estimated evidence bundle size recorded by the ingest stage"
            >
              ~{estimatedTokens.toLocaleString()} tokens
            </span>
          ) : null}
          {truncated === true ? (
            <span className="rounded-md border border-amber-400/30 bg-amber-500/10 px-2 py-0.5 font-mono text-[10px] text-amber-200">
              truncated to budget
            </span>
          ) : null}
        </div>
      </div>

      <div className="p-4 sm:p-5">
        <div className="grid gap-4 lg:grid-cols-[minmax(0,0.95fr)_108px_minmax(0,1.1fr)] lg:items-stretch">
          <div className="flex flex-col gap-2">
            {signals.map((signal) => (
              <div
                key={signal.key}
                className={`flex items-center justify-between gap-3 rounded-lg border px-3 py-2.5 ${signalCardClass(signal)}`}
              >
                <div className="min-w-0">
                  <p className="mono-label text-slate-400">{signal.label}</p>
                  <p
                    className={`mt-0.5 truncate text-xs ${
                      signal.present ? 'text-slate-200' : 'text-slate-500'
                    }`}
                    title={signal.detail}
                  >
                    {signal.detail}
                  </p>
                </div>
                <span
                  className={`shrink-0 rounded-md border px-1.5 py-0.5 font-mono text-[9px] font-semibold tracking-[0.1em] ${signalBadgeClass(signal)}`}
                >
                  {signalBadgeText(signal)}
                </span>
              </div>
            ))}
          </div>

          <div className="hidden items-stretch lg:flex" aria-hidden="true">
            <svg
              className="h-full w-full"
              viewBox="0 0 108 300"
              preserveAspectRatio="none"
              focusable="false"
            >
              <defs>
                <linearGradient id="converge-gradient" x1="0" y1="0" x2="1" y2="0">
                  <stop offset="0%" stopColor="#38bdf8" stopOpacity="0.85" />
                  <stop offset="100%" stopColor="#34d399" stopOpacity="0.95" />
                </linearGradient>
              </defs>
              {signals.map((signal, index) => {
                const y = yPositions[index];
                const path = `M 0 ${y} C 42 ${y}, 62 ${targetY}, 108 ${targetY}`;
                return (
                  <g key={signal.key}>
                    <path
                      d={path}
                      fill="none"
                      stroke={signal.present ? 'url(#converge-gradient)' : '#334155'}
                      strokeWidth={signal.present ? 1.6 : 1}
                      strokeOpacity={signal.present ? 0.9 : signal.recorded ? 0.55 : 0.32}
                      strokeDasharray={signal.present ? undefined : '3 5'}
                      strokeLinecap="round"
                      vectorEffect="non-scaling-stroke"
                      className={signal.present ? 'converge-path' : undefined}
                    />
                    <circle
                      cx="1.5"
                      cy={y}
                      r="2.2"
                      fill={signal.present ? '#38bdf8' : '#475569'}
                    />
                  </g>
                );
              })}
              <circle cx="106" cy={targetY} r="7" fill="#34d399" fillOpacity="0.16" />
              <circle cx="106" cy={targetY} r="3" fill="#34d399" fillOpacity="0.95" />
            </svg>
          </div>

          <div
            className={`relative flex flex-col rounded-xl border p-4 ${
              hasHypothesis
                ? 'border-emerald-400/25 bg-emerald-500/5 shadow-glow-emerald'
                : 'border-dashed border-slate-700/80 bg-slate-900/30'
            }`}
          >
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <p className="mono-label text-emerald-200/80">Root Cause Hypothesis</p>
                <p className="mt-1 font-mono text-[10px] text-slate-500">
                  Converged from {recordedCount}/{signals.length} recorded evidence sources
                </p>
              </div>
              <div className="text-right">
                <p className="mono-label">Confidence</p>
                <p
                  className={`font-mono text-2xl font-semibold tabular-nums tracking-tight ${confidenceTextClass(confidence)}`}
                >
                  {formatConfidence(confidence)}
                </p>
              </div>
            </div>

            <div className="mt-3 h-1.5 overflow-hidden rounded-full border border-slate-800 bg-slate-950/80">
              <div
                className={`h-full transition-all ${confidenceBarClass(confidence)}`}
                style={{ width: `${confidencePct}%` }}
              />
            </div>

            <p className="mt-3 whitespace-pre-wrap text-sm leading-6 text-slate-200">
              {summary ?? 'No root cause hypothesis persisted yet.'}
            </p>

            {errorSignature ? (
              <p className="mt-2 break-words font-mono text-xs text-amber-200">{errorSignature}</p>
            ) : null}

            {targetFiles.length > 0 ? (
              <div className="mt-3">
                <p className="mono-label">Target files</p>
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  {targetFiles.map((file) => (
                    <span
                      key={file}
                      className="rounded border border-slate-700/80 bg-slate-950/60 px-2 py-0.5 font-mono text-[11px] text-slate-200"
                    >
                      {file}
                    </span>
                  ))}
                </div>
              </div>
            ) : null}

            <div className="mt-3">
              <p className="mono-label">Evidence refs</p>
              {evidenceRefs.length > 0 ? (
                <ul className="mt-1.5 max-h-32 space-y-1 overflow-auto pr-1">
                  {evidenceRefs.map((ref, index) => (
                    <li
                      key={`${ref}-${index}`}
                      className="break-words rounded-md border border-slate-800/80 bg-slate-950/50 px-2 py-1 font-mono text-[11px] text-slate-300"
                    >
                      {ref}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-1 text-xs text-slate-500">No evidence refs recorded.</p>
              )}
            </div>

            {fixPlan.length > 0 ? (
              <details className="mt-3">
                <summary className="cursor-pointer font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-400 hover:text-slate-200">
                  Fix plan ({fixPlan.length} step{fixPlan.length === 1 ? '' : 's'})
                </summary>
                <ol className="mt-2 list-decimal space-y-1 pl-5 text-xs leading-5 text-slate-300">
                  {fixPlan.map((step, index) => (
                    <li key={`${step}-${index}`}>{step}</li>
                  ))}
                </ol>
              </details>
            ) : null}

            {provider || model ? (
              <p className="mt-3 border-t border-slate-800/80 pt-2 font-mono text-[10px] text-slate-500">
                Diagnosis
                {provider ? ` · ${provider}` : ''}
                {model ? ` · ${model}` : ''}
              </p>
            ) : null}
          </div>
        </div>
      </div>
    </section>
  );
}
