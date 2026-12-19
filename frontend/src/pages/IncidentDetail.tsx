import { useCallback, useEffect, useState, type MouseEvent } from 'react';
import { api, getErrorMessage } from '../api/client';
import { ApprovalPanel } from '../components/ApprovalPanel';
import { DiffEvidenceView } from '../components/DiffEvidenceView';
import { ReplayTimeline } from '../components/ReplayTimeline';
import {
  formatAge,
  formatConfidence,
  formatDuration,
  formatUsd,
  shortId,
  sourceBadgeClass,
  sourceLabel,
  statusBadgeClass,
  statusLabel,
} from '../lib/format';
import { navigate } from '../lib/router';
import type { IncidentDetail } from '../types';

interface IncidentDetailPageProps {
  incidentId: string;
}

function rootCauseSummary(incident: IncidentDetail): string | null {
  const value = incident.root_cause_json?.summary;
  return typeof value === 'string' && value.trim() ? value.trim() : null;
}

export function IncidentDetailPage({ incidentId }: IncidentDetailPageProps) {
  const [incident, setIncident] = useState<IncidentDetail | null>(null);
  const [repoName, setRepoName] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(
    async (silent = false) => {
      if (!silent) {
        setLoading(true);
      }
      try {
        const [detail, settings] = await Promise.all([
          api.getIncident(incidentId),
          api.getOrganizationSettings().catch(() => null),
        ]);
        setIncident(detail);
        setError(null);
        if (settings && detail.repo_id) {
          const repo = settings.repositories.find((item) => item.id === detail.repo_id);
          setRepoName(repo ? repo.full_name : null);
        } else {
          setRepoName(null);
        }
      } catch (err) {
        setError(getErrorMessage(err));
      } finally {
        setLoading(false);
      }
    },
    [incidentId],
  );

  useEffect(() => {
    setIncident(null);
    setRepoName(null);
    void load();
  }, [load]);

  const handleDetail = useCallback((detail: IncidentDetail) => {
    setIncident(detail);
  }, []);

  const handleApprovalUpdated = useCallback(() => {
    void load(true);
  }, [load]);

  function backToDashboard(event: MouseEvent<HTMLAnchorElement>) {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) {
      return;
    }
    event.preventDefault();
    navigate('/');
  }

  if (loading && !incident) {
    return (
      <div className="panel p-8 text-center text-sm text-slate-400" role="status">
        Loading incident {shortId(incidentId)}…
      </div>
    );
  }

  if (error && !incident) {
    return (
      <div className="panel space-y-4 p-6">
        <div className="rounded-lg border border-rose-500/30 bg-rose-950/30 px-4 py-3 text-sm text-rose-200">
          Could not load incident: {error}
        </div>
        <div className="flex flex-wrap gap-2">
          <a href="/" className="btn btn-ghost" onClick={backToDashboard}>
            ← Back to dashboard
          </a>
          <button type="button" className="btn btn-primary" onClick={() => void load()}>
            Retry
          </button>
        </div>
      </div>
    );
  }

  if (!incident) {
    return null;
  }

  const summary = rootCauseSummary(incident);
  const repoLabel = repoName ?? (incident.repo_id ? shortId(incident.repo_id, 12) : '—');

  return (
    <div className="space-y-6">
      <div>
        <a
          href="/"
          className="text-xs font-medium text-slate-400 hover:text-sky-300"
          onClick={backToDashboard}
        >
          ← Back to dashboard
        </a>
      </div>

      <section className="panel">
        <div className="panel-header">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`inline-flex rounded-md border px-2 py-0.5 text-[11px] font-semibold tracking-wide ${statusBadgeClass(incident.status)}`}
              >
                {statusLabel(incident.status)}
              </span>
              <span
                className={`inline-flex rounded-md border px-2 py-0.5 text-[11px] font-medium ${sourceBadgeClass(incident.source)}`}
              >
                {sourceLabel(incident.source)}
              </span>
              <span className="font-mono text-[11px] text-slate-500">{incident.id}</span>
            </div>
            <h1 className="mt-2 break-words text-2xl font-semibold tracking-tight text-slate-50">
              {incident.title}
            </h1>
            <p className="mt-1 text-xs text-slate-400">
              Repo <span className="font-mono text-slate-300">{repoLabel}</span> · created{' '}
              {formatAge(incident.created_at)} · updated {formatAge(incident.updated_at)}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {incident.pr_url ? (
              <a
                href={incident.pr_url}
                target="_blank"
                rel="noreferrer"
                className="btn btn-success"
              >
                View pull request ↗
              </a>
            ) : null}
            <button
              type="button"
              className="btn btn-ghost text-xs"
              onClick={() => void load(true)}
            >
              Refresh
            </button>
          </div>
        </div>

        <div className="space-y-4 p-5">
          <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
            <div className="rounded-lg border border-slate-800 bg-ink-950/50 p-3">
              <p className="text-[11px] uppercase tracking-wider text-slate-500">Confidence</p>
              <p className="mt-1 text-xl font-semibold tabular-nums text-slate-100">
                {formatConfidence(incident.confidence)}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-ink-950/50 p-3">
              <p className="text-[11px] uppercase tracking-wider text-slate-500">LLM cost</p>
              <p className="mt-1 text-xl font-semibold tabular-nums text-slate-100">
                {formatUsd(incident.llm_cost_usd)}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-ink-950/50 p-3">
              <p className="text-[11px] uppercase tracking-wider text-slate-500">Duration</p>
              <p className="mt-1 text-xl font-semibold tabular-nums text-slate-100">
                {incident.duration_ms !== null ? formatDuration(incident.duration_ms / 1000) : '—'}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-ink-950/50 p-3">
              <p className="text-[11px] uppercase tracking-wider text-slate-500">Severity</p>
              <p className="mt-1 text-xl font-semibold text-slate-100">
                {incident.severity || '—'}
              </p>
            </div>
          </div>

          {summary ? (
            <div className="rounded-lg border border-slate-800 bg-ink-950/50 p-4">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                Root cause summary
              </p>
              <p className="mt-1.5 whitespace-pre-wrap text-sm leading-6 text-slate-200">
                {summary}
              </p>
            </div>
          ) : null}

          {incident.error_message ? (
            <div className="rounded-lg border border-rose-500/30 bg-rose-950/25 px-4 py-3 text-sm text-rose-200">
              <span className="font-semibold">Pipeline error:</span> {incident.error_message}
            </div>
          ) : null}
        </div>
      </section>

      <ReplayTimeline
        incidentId={incident.id}
        initialEvents={incident.timeline}
        incidentStatus={incident.status}
        onDetail={handleDetail}
      />

      <DiffEvidenceView incident={incident} />

      <ApprovalPanel incident={incident} onUpdated={handleApprovalUpdated} />
    </div>
  );
}
