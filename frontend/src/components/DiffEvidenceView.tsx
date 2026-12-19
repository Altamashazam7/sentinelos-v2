import { useEffect, useMemo, useState } from 'react';
import { formatDuration } from '../lib/format';
import type { IncidentDetail, PatchAttemptOut } from '../types';

interface EvidenceBlock {
  label: string;
  content: string;
}

function collectKeyedBlocks(
  value: unknown,
  matcher: (key: string) => boolean,
  prefix = '',
  depth = 0,
  output: EvidenceBlock[] = [],
): EvidenceBlock[] {
  if (depth > 5 || output.length >= 12 || value === null || value === undefined) {
    return output;
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => {
      collectKeyedBlocks(item, matcher, `${prefix}[${index}].`, depth + 1, output);
    });
    return output;
  }
  if (typeof value === 'object') {
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
      if (child === null || child === undefined || child === '') {
        continue;
      }
      if (matcher(key.toLowerCase())) {
        let content: string;
        if (typeof child === 'string') {
          content = child;
        } else {
          try {
            content = JSON.stringify(child, null, 2);
          } catch {
            content = String(child);
          }
        }
        if (content.trim()) {
          output.push({
            label: `${prefix}${key}`,
            content: content.length > 6000 ? `${content.slice(0, 6000)}\n… truncated` : content,
          });
        }
        if (output.length >= 12) {
          return output;
        }
      } else {
        collectKeyedBlocks(child, matcher, `${prefix}${key}.`, depth + 1, output);
      }
    }
  }
  return output;
}

const STACK_KEY_MATCHER = (key: string): boolean =>
  key.includes('stack') ||
  key.includes('traceback') ||
  key.includes('exception') ||
  key.includes('frames') ||
  key === 'logs';

const COMMIT_KEY_MATCHER = (key: string): boolean =>
  key === 'commit' ||
  key === 'commits' ||
  key === 'head_sha' ||
  key === 'sha' ||
  key === 'head_branch' ||
  key === 'ref' ||
  key === 'release' ||
  key === 'workflow_run';

function diffLineClass(line: string): string {
  if (
    line.startsWith('diff --git') ||
    line.startsWith('index ') ||
    line.startsWith('--- ') ||
    line.startsWith('+++ ')
  ) {
    return 'bg-slate-800/60 text-slate-300';
  }
  if (line.startsWith('@@')) {
    return 'bg-sky-950/60 text-sky-300';
  }
  if (line.startsWith('+')) {
    return 'bg-emerald-950/45 text-emerald-200';
  }
  if (line.startsWith('-')) {
    return 'bg-rose-950/45 text-rose-200';
  }
  return 'text-slate-300';
}

function ValidationBadge({
  label,
  flag,
  passText,
  failText,
}: {
  label: string;
  flag: boolean | null;
  passText: string;
  failText: string;
}) {
  const unknown = flag === null;
  const passed = flag === true;
  const tone = unknown
    ? 'border-slate-700/70 bg-slate-900/45 text-slate-300'
    : passed
      ? 'border-emerald-400/35 bg-emerald-500/10 text-emerald-100 shadow-glow-emerald'
      : 'border-rose-400/35 bg-rose-500/10 text-rose-100 shadow-glow-rose';
  const pillTone = unknown
    ? 'border-slate-600/60 bg-slate-800/70 text-slate-300'
    : passed
      ? 'border-emerald-400/40 bg-emerald-500/15 text-emerald-200'
      : 'border-rose-400/40 bg-rose-500/15 text-rose-200';
  const statusText = unknown ? 'NOT RECORDED' : passed ? 'PASS' : 'FAIL';
  return (
    <div className={`rounded-xl border px-3 py-3 ${tone}`}>
      <div className="flex items-center justify-between gap-2">
        <span className="font-mono text-[10px] font-semibold uppercase tracking-[0.14em]">
          {label}
        </span>
        <span
          className={`shrink-0 rounded-md border px-1.5 py-0.5 font-mono text-[10px] font-bold tracking-wide ${pillTone}`}
        >
          {statusText}
        </span>
      </div>
      <p className="mt-1.5 text-[11px] leading-4 opacity-90">
        {unknown ? 'No result stored.' : passed ? passText : failText}
      </p>
    </div>
  );
}

interface DiffEvidenceViewProps {
  incident: IncidentDetail;
}

export function DiffEvidenceView({ incident }: DiffEvidenceViewProps) {
  const patches = useMemo(
    () =>
      [...incident.patch_attempts].sort((left, right) => {
        if (left.attempt_number !== right.attempt_number) {
          return left.attempt_number - right.attempt_number;
        }
        return left.created_at.localeCompare(right.created_at);
      }),
    [incident.patch_attempts],
  );

  const [selectedPatchId, setSelectedPatchId] = useState<string | null>(
    () => patches[patches.length - 1]?.id ?? null,
  );

  useEffect(() => {
    if (patches.length === 0) {
      if (selectedPatchId !== null) {
        setSelectedPatchId(null);
      }
      return;
    }
    if (!selectedPatchId || !patches.some((patch) => patch.id === selectedPatchId)) {
      setSelectedPatchId(patches[patches.length - 1].id);
    }
  }, [patches, selectedPatchId]);

  const patch: PatchAttemptOut | null =
    patches.find((candidate) => candidate.id === selectedPatchId) ??
    patches[patches.length - 1] ??
    null;

  const stackBlocks = useMemo(
    () => collectKeyedBlocks(incident.raw_payload_scrubbed, STACK_KEY_MATCHER),
    [incident.raw_payload_scrubbed],
  );
  const commitBlocks = useMemo(
    () => collectKeyedBlocks(incident.raw_payload_scrubbed, COMMIT_KEY_MATCHER),
    [incident.raw_payload_scrubbed],
  );

  const validationState = !patch
    ? 'N/A'
    : patch.status === 'validated'
      ? 'VALIDATED'
      : patch.status === 'rejected' || patch.status === 'blocked'
        ? 'BLOCKED'
        : 'PROPOSED';
  const validationTone = !patch
    ? 'border-slate-700 bg-slate-900/50 text-slate-400'
    : patch.status === 'validated'
      ? 'border-emerald-400/35 bg-emerald-500/10 text-emerald-200'
      : patch.status === 'rejected' || patch.status === 'blocked'
        ? 'border-rose-400/35 bg-rose-500/10 text-rose-200'
        : 'border-sky-400/35 bg-sky-500/10 text-sky-200';

  return (
    <section className="panel" aria-label="Diff and validation proof">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">Validation Proof · Diff &amp; Evidence</h2>
          <p className="mt-1 text-xs text-slate-500">
            Minimal unified diff alongside sandbox-verified red→green evidence. Every log below is
            persisted from a real sandbox run.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span
            className={`inline-flex rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold tracking-wide ${validationTone}`}
          >
            {validationState}
          </span>
          {patches.length > 1 ? (
            <label className="flex items-center gap-2 text-xs text-slate-400">
              Attempt
              <select
                className="field w-auto py-1.5 text-xs"
                value={patch?.id ?? ''}
                onChange={(event) => setSelectedPatchId(event.target.value)}
              >
                {patches.map((candidate) => (
                  <option key={candidate.id} value={candidate.id}>
                    #{candidate.attempt_number} — {candidate.status}
                  </option>
                ))}
              </select>
            </label>
          ) : null}
        </div>
      </div>

      <div className="space-y-5 p-4 sm:p-5">
        {patch ? (
          <>
            <div className="flex flex-wrap items-center gap-2 font-mono text-[10px] text-slate-400">
              <span className="rounded-md border border-slate-700/80 bg-slate-900/70 px-2 py-1 font-semibold text-slate-200">
                ATTEMPT #{patch.attempt_number}
              </span>
              <span className="rounded-md border border-slate-800 bg-slate-950/60 px-2 py-1">
                status: {patch.status}
              </span>
              <span className="rounded-md border border-slate-800 bg-slate-950/60 px-2 py-1">
                {patch.files_changed} file{patch.files_changed === 1 ? '' : 's'} ·{' '}
                {patch.lines_changed} lines
              </span>
              {patch.sandbox_provider ? (
                <span className="rounded-md border border-slate-800 bg-slate-950/60 px-2 py-1">
                  sandbox: {patch.sandbox_provider}
                </span>
              ) : null}
              {patch.sandbox_duration_sec !== null ? (
                <span className="rounded-md border border-slate-800 bg-slate-950/60 px-2 py-1">
                  duration: {formatDuration(patch.sandbox_duration_sec)}
                </span>
              ) : null}
            </div>

            {patch.block_reason ? (
              <div className="rounded-xl border border-rose-500/30 bg-rose-950/25 px-4 py-3 text-sm text-rose-200 shadow-glow-rose">
                <span className="font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-rose-300">
                  BLOCKED
                </span>
                <span className="ml-2">{patch.block_reason}</span>
              </div>
            ) : null}

            <div className="grid gap-5 xl:grid-cols-[minmax(0,1.1fr)_minmax(0,0.9fr)]">
              <div className="flex min-w-0 flex-col">
                <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                  <h3 className="mono-label text-slate-300">Unified diff</h3>
                  <span className="break-all font-mono text-[11px] text-slate-500">
                    {patch.target_files.join(', ')}
                  </span>
                </div>
                <div className="flex-1 overflow-hidden rounded-xl border border-slate-800/90 bg-black/60 shadow-hairline">
                  <div className="flex items-center gap-2 border-b border-slate-800/80 bg-ink-950/70 px-3 py-2 font-mono text-[10px] text-slate-500">
                    <span className="h-2 w-2 rounded-full bg-emerald-400/80" aria-hidden="true" />
                    <span className="h-2 w-2 rounded-full bg-amber-300/80" aria-hidden="true" />
                    <span className="h-2 w-2 rounded-full bg-rose-400/80" aria-hidden="true" />
                    <span className="ml-1 uppercase tracking-[0.14em]">patch diff</span>
                  </div>
                  <div className="max-h-[30rem] overflow-auto">
                    {patch.unified_diff.split('\n').map((line, index) => (
                      <div
                        key={`${index}-${line.slice(0, 12)}`}
                        className={`flex ${diffLineClass(line)}`}
                      >
                        <span className="w-10 shrink-0 select-none border-r border-slate-800/70 px-2 py-0.5 text-right font-mono text-[11px] text-slate-600">
                          {index + 1}
                        </span>
                        <span className="whitespace-pre-wrap break-all px-3 py-0.5 font-mono text-xs leading-5">
                          {line || ' '}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              <div className="min-w-0 space-y-4">
                <div>
                  <h3 className="mono-label mb-2 text-slate-300">
                    Sandbox verification · RED → GREEN
                  </h3>
                  <div className="grid gap-2 sm:grid-cols-3 xl:grid-cols-1 2xl:grid-cols-3">
                    <ValidationBadge
                      label="RED · before patch"
                      flag={patch.red_before_pass}
                      passText="Regression test failed without the fix (expected red)."
                      failText="Regression test did not fail before the fix."
                    />
                    <ValidationBadge
                      label="GREEN · after patch"
                      flag={patch.green_after_pass}
                      passText="Patch + regression test passed in the sandbox."
                      failText="Patch + regression test did not pass."
                    />
                    <ValidationBadge
                      label="Existing tests"
                      flag={patch.existing_tests_pass}
                      passText="Existing affected tests stayed green."
                      failText="Existing affected tests regressed."
                    />
                  </div>
                </div>

                <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-1 2xl:grid-cols-2">
                  <div className="overflow-hidden rounded-xl border border-rose-500/25 bg-rose-950/15">
                    <div className="flex items-center justify-between gap-2 border-b border-rose-500/20 px-3 py-2">
                      <span className="font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-rose-200">
                        RED · before patch
                      </span>
                      <span className="font-mono text-[10px] text-rose-300/70">expected failure</span>
                    </div>
                    <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-words p-3 font-mono text-[11px] leading-5 text-rose-100/90">
                      {patch.sandbox_stdout?.trim() || 'No stdout recorded.'}
                    </pre>
                  </div>
                  <div className="overflow-hidden rounded-xl border border-emerald-500/25 bg-emerald-950/15">
                    <div className="flex items-center justify-between gap-2 border-b border-emerald-500/20 px-3 py-2">
                      <span className="font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-emerald-200">
                        GREEN · after patch
                      </span>
                      <span className="font-mono text-[10px] text-emerald-300/70">
                        sandbox output
                      </span>
                    </div>
                    <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-words p-3 font-mono text-[11px] leading-5 text-emerald-100/90">
                      {patch.sandbox_stderr?.trim() ||
                        patch.sandbox_stdout?.trim() ||
                        'No stderr recorded.'}
                    </pre>
                  </div>
                </div>

                {patch.regression_test_path ? (
                  <details className="rounded-xl border border-slate-800/90 bg-ink-950/50">
                    <summary className="cursor-pointer px-3 py-2.5 font-mono text-[11px] text-slate-300 hover:text-slate-100">
                      Regression test: <span className="text-emerald-200">{patch.regression_test_path}</span>
                    </summary>
                    <pre className="max-h-64 overflow-auto border-t border-slate-800 p-3 font-mono text-[11px] leading-5 text-slate-300">
                      {patch.regression_test_code || 'No regression test code stored.'}
                    </pre>
                  </details>
                ) : null}
              </div>
            </div>
          </>
        ) : (
          <p className="rounded-xl border border-dashed border-slate-700/80 px-4 py-8 text-center text-sm text-slate-400">
            No patch attempts yet. A unified diff, RED-before failure log, and GREEN-after pass log
            appear once the sandbox validates a generated patch.
          </p>
        )}

        <div className="grid gap-5 xl:grid-cols-2">
          <div className="space-y-3 rounded-xl border border-slate-800/80 bg-ink-950/40 p-4">
            <h3 className="mono-label text-slate-300">Stack trace &amp; commit evidence</h3>
            {stackBlocks.map((block, index) => (
              <div key={`stack-${block.label}-${index}`}>
                <p className="mb-1 font-mono text-[11px] text-slate-500">{block.label}</p>
                <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-rose-500/15 bg-black/45 p-3 font-mono text-[11px] leading-5 text-rose-100/80">
                  {block.content}
                </pre>
              </div>
            ))}
            {commitBlocks.map((block, index) => (
              <div key={`commit-${block.label}-${index}`}>
                <p className="mb-1 font-mono text-[11px] text-slate-500">{block.label}</p>
                <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-sky-500/15 bg-black/45 p-3 font-mono text-[11px] leading-5 text-sky-100/80">
                  {block.content}
                </pre>
              </div>
            ))}
            {stackBlocks.length === 0 && commitBlocks.length === 0 ? (
              <p className="text-xs text-slate-500">
                No stack trace or commit evidence captured in the scrubbed payload.
              </p>
            ) : null}
          </div>

          <div className="rounded-xl border border-slate-800/80 bg-ink-950/40 p-4">
            <h3 className="mono-label text-slate-300">Scrubbed source payload</h3>
            <p className="mt-1 text-xs text-slate-500">
              Secrets and PII are redacted before persistence and before any model or trace call.
            </p>
            {incident.raw_payload_scrubbed ? (
              <details className="mt-3" open>
                <summary className="cursor-pointer font-mono text-[11px] text-slate-400 hover:text-slate-200">
                  View scrubbed raw payload
                </summary>
                <pre className="mt-2 max-h-80 overflow-auto rounded-lg border border-slate-800 bg-black/50 p-3 font-mono text-[11px] leading-5 text-slate-300">
                  {JSON.stringify(incident.raw_payload_scrubbed, null, 2)}
                </pre>
              </details>
            ) : (
              <p className="mt-3 text-xs text-slate-500">No raw payload stored.</p>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
