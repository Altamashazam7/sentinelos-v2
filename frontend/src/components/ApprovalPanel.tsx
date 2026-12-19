import { useEffect, useMemo, useState } from 'react';
import { api, getErrorMessage } from '../api/client';
import { formatDateTime } from '../lib/format';
import { getCurrentUserEmail } from '../lib/supabase';
import type { ApplyFixResponse, IncidentDetail, PatchAttemptOut } from '../types';

const APPROVER_STORAGE = 'sentinelos.approver';

function loadStoredApprover(): string {
  try {
    return window.localStorage.getItem(APPROVER_STORAGE)?.trim() ?? '';
  } catch {
    return '';
  }
}

function storeApprover(value: string): void {
  try {
    const trimmed = value.trim();
    if (trimmed) {
      window.localStorage.setItem(APPROVER_STORAGE, trimmed);
    }
  } catch {
    // Ignore storage failures; the field still works for this session.
  }
}

interface ApprovalPanelProps {
  incident: IncidentDetail;
  onUpdated: () => void;
}

export function ApprovalPanel({ incident, onUpdated }: ApprovalPanelProps) {
  const validatedPatches = useMemo(
    () =>
      [...incident.patch_attempts]
        .filter((patch) => patch.status === 'validated')
        .sort((left, right) => {
          if (left.attempt_number !== right.attempt_number) {
            return left.attempt_number - right.attempt_number;
          }
          return left.created_at.localeCompare(right.created_at);
        }),
    [incident.patch_attempts],
  );
  const patch: PatchAttemptOut | null = validatedPatches[validatedPatches.length - 1] ?? null;

  const [approver, setApprover] = useState<string>(() => loadStoredApprover());
  const [reason, setReason] = useState('');
  const [submitting, setSubmitting] = useState<'approve' | 'reject' | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ApplyFixResponse | null>(null);

  useEffect(() => {
    if (approver.trim()) {
      return;
    }
    let active = true;
    void getCurrentUserEmail().then((email) => {
      if (active && email) {
        setApprover((previous) => (previous.trim() ? previous : email));
      }
    });
    return () => {
      active = false;
    };
  }, [approver]);

  const awaitingApproval = incident.status === 'awaiting_approval';
  const canDecide = awaitingApproval && patch !== null;
  const cleanApprover = approver.trim();
  const cleanReason = reason.trim();

  async function submit(approved: boolean) {
    if (!patch) {
      return;
    }
    if (!cleanApprover) {
      setError('Approver identity is required.');
      return;
    }
    if (!approved && !cleanReason) {
      setError('A rejection reason is required and will be saved to repo_memory.');
      return;
    }
    setSubmitting(approved ? 'approve' : 'reject');
    setError(null);
    setResult(null);
    try {
      const response = await api.applyFix({
        approved,
        approver: cleanApprover,
        patch_attempt_id: patch.id,
        diff_sha256: patch.diff_sha256,
        test_sha256: patch.test_sha256,
        reason: cleanReason || null,
      });
      storeApprover(cleanApprover);
      setResult(response);
      setReason('');
      onUpdated();
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setSubmitting(null);
    }
  }

  return (
    <section
      className={`panel ${awaitingApproval ? 'gate-active' : ''}`}
      aria-label="Human approval gate"
    >
      <div className="panel-header">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="mono-label text-amber-200/80">Human Gate</span>
            <span
              className={
                awaitingApproval
                  ? 'rounded-md border border-amber-400/40 bg-amber-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-amber-200'
                  : 'rounded-md border border-slate-700/80 bg-slate-900/60 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-300'
              }
            >
              {awaitingApproval ? 'Awaiting approval' : `Status: ${incident.status.toUpperCase()}`}
            </span>
          </div>
          <h2 className="panel-title mt-1.5">Release Decision</h2>
          <p className="mt-1 text-sm font-medium text-emerald-100/90">
            SentinelOS recommends. Engineers release.
          </p>
        </div>
        <div className="text-right font-mono text-[10px] leading-5 text-slate-500">
          <p>Exact diff + test SHA-256 hashes</p>
          <p>required on every decision</p>
          <p className="text-slate-600">PRs are never auto-merged</p>
        </div>
      </div>

      <div className="space-y-4 p-4 sm:p-5">
        {!awaitingApproval ? (
          <div className="rounded-xl border border-slate-800 bg-slate-900/40 px-4 py-3 text-sm text-slate-300">
            This incident is no longer awaiting approval. Decisions are immutable and listed below.
          </div>
        ) : null}

        {canDecide && patch ? (
          <>
            <div className="grid gap-3 md:grid-cols-2">
              <div className="rounded-xl border border-slate-800 bg-ink-950/60 p-3">
                <p className="mono-label text-slate-400">Diff SHA-256</p>
                <code className="hash-chip mt-1.5 block text-sky-200">{patch.diff_sha256}</code>
              </div>
              <div className="rounded-xl border border-slate-800 bg-ink-950/60 p-3">
                <p className="mono-label text-slate-400">Test SHA-256</p>
                <code className="hash-chip mt-1.5 block text-emerald-200">{patch.test_sha256}</code>
              </div>
            </div>

            <div className="grid gap-4 md:grid-cols-2">
              <div>
                <label htmlFor="approver-identity" className="label">
                  Approver identity
                </label>
                <input
                  id="approver-identity"
                  className="field"
                  type="text"
                  autoComplete="name"
                  placeholder="you@company.com"
                  value={approver}
                  onChange={(event) => setApprover(event.target.value)}
                  disabled={submitting !== null}
                />
                <p className="mt-1 text-xs text-slate-500">
                  Recorded in the immutable approvals audit row.
                </p>
              </div>
              <div>
                <label htmlFor="approval-reason" className="label">
                  Reason / review notes
                </label>
                <textarea
                  id="approval-reason"
                  className="field min-h-[78px] resize-y"
                  placeholder="Required for rejection — saved to repo_memory. Optional for approval."
                  value={reason}
                  onChange={(event) => setReason(event.target.value)}
                  disabled={submitting !== null}
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                className="btn btn-success"
                disabled={submitting !== null || !cleanApprover}
                onClick={() => void submit(true)}
              >
                {submitting === 'approve' ? 'Verifying & opening PR…' : 'Approve & Open PR'}
              </button>
              <button
                type="button"
                className="btn btn-danger"
                disabled={submitting !== null || !cleanApprover || !cleanReason}
                title={!cleanReason ? 'A rejection reason is required' : undefined}
                onClick={() => void submit(false)}
              >
                {submitting === 'reject'
                  ? 'Saving rejection…'
                  : 'Reject (reason saved to repo_memory)'}
              </button>
              {!cleanReason ? (
                <span className="text-xs text-slate-500">
                  Reject requires a written reason; approval notes are optional.
                </span>
              ) : null}
            </div>
          </>
        ) : awaitingApproval && !patch ? (
          <div className="rounded-xl border border-amber-500/30 bg-amber-950/25 px-4 py-3 text-sm text-amber-200">
            No sandbox-validated patch attempt is available to approve or reject yet.
          </div>
        ) : null}

        {error ? (
          <div
            className="rounded-xl border border-rose-500/30 bg-rose-950/30 px-4 py-3 text-sm text-rose-200 shadow-glow-rose"
            role="alert"
          >
            {error}
          </div>
        ) : null}

        {result ? (
          <div
            className={
              result.decision === 'approved'
                ? 'rounded-xl border border-emerald-500/30 bg-emerald-950/25 px-4 py-3 text-sm text-emerald-100 shadow-glow-emerald'
                : 'rounded-xl border border-amber-500/30 bg-amber-950/25 px-4 py-3 text-sm text-amber-100 shadow-glow-amber'
            }
            role="status"
          >
            <p className="font-semibold">
              {result.decision === 'approved'
                ? 'Approved — patch applied and delivered.'
                : 'Rejected — reason saved to repo_memory.'}
            </p>
            <p className="mt-1 font-mono text-[11px] opacity-90">
              Status: {result.status.toUpperCase()}
              {result.branch ? ` · branch ${result.branch}` : ''}
              {result.commit_sha ? ` · commit ${result.commit_sha.slice(0, 12)}` : ''}
            </p>
            {result.message ? <p className="mt-2 text-xs opacity-90">{result.message}</p> : null}
            {result.pr_url ? (
              <a
                href={result.pr_url}
                target="_blank"
                rel="noreferrer"
                className="mt-2 inline-flex font-medium text-emerald-200 underline underline-offset-2 hover:text-emerald-100"
              >
                Open pull request ↗
              </a>
            ) : null}
          </div>
        ) : null}

        <div>
          <h3 className="mono-label mb-2 text-slate-300">Approval history</h3>
          {incident.approvals.length === 0 ? (
            <p className="text-sm text-slate-500">No approval decisions recorded yet.</p>
          ) : (
            <ul className="space-y-2">
              {incident.approvals.map((approval) => (
                <li
                  key={approval.id}
                  className="rounded-xl border border-slate-800/90 bg-ink-950/50 px-3 py-2.5 text-xs"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={
                        approval.decision === 'approved'
                          ? 'rounded-md border border-emerald-400/40 bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-200'
                          : 'rounded-md border border-rose-400/40 bg-rose-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-rose-200'
                      }
                    >
                      {approval.decision.toUpperCase()}
                    </span>
                    <span className="text-slate-200">{approval.approved_by}</span>
                    <span className="font-mono text-[10px] text-slate-500">
                      {formatDateTime(approval.created_at)}
                    </span>
                  </div>
                  {approval.reason ? (
                    <p className="mt-1.5 whitespace-pre-wrap text-slate-300">{approval.reason}</p>
                  ) : null}
                  <p className="mt-1 break-all font-mono text-[10px] text-slate-600">
                    diff {approval.diff_sha256} · test {approval.test_sha256}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 pt-4 font-mono text-[10px] uppercase tracking-[0.14em] text-slate-500">
          <span className="text-emerald-200/80">SentinelOS recommends. Engineers release.</span>
          <span>Read-only investigation · approval-gated delivery</span>
        </div>
      </div>
    </section>
  );
}
