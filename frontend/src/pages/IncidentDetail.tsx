import { useCallback, useEffect, useState, type MouseEvent } from 'react';
import { api, getErrorMessage } from '../api/client';
import { ApprovalPanel } from '../components/ApprovalPanel';
import { BrandHero } from '../components/BrandHero';
import { DiffEvidenceView } from '../components/DiffEvidenceView';
import { EvidenceConvergence } from '../components/EvidenceConvergence';
import { ReplayTimeline } from '../components/ReplayTimeline';
import { StageRibbon } from '../components/StageRibbon';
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

function confidenceTextClass(confidence: number | null): string {
  if (confidence === null) {
    return 'text-slate-100';
  }
  if (confidence >= 0.75) {
    return 'text-emerald-300';
  }
  if (confidence >= 0.5) {
    return 'text-amber-200';
  }
  return 'text-rose-200';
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
        <div className="rounded-xl border border-rose-500/30 bg-rose-950/30 px-4 py-3 text-sm text-rose-200">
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

  const repoLabel = repoName ?? (incident.repo_id ? shortId(incident.repo_id, 12) : '—');
  const isTriaged = incident.status === 'triaged';
  const triagedWithoutPatch = isTriaged && Boolean(incident.error_message);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <a
          href="/"
          className="text-xs font-medium text-slate-400 hover:text-sky-300"
          onClick={backToDashboard}
        >
          ← Back to dashboard
        </a>
        <span className="font-mono text-[10px] uppercase tracking-[0.16em] text-slate-600">
          Incident command center
        </span>
      </div>

      <BrandHero>
        <p className="max-w-2xl text-sm leading-6 text-slate-400">
          Persisted evidence, sandbox verification, and the human release gate for this incident —
          streamed live from the pipeline and never fabricated.
        </p>
      </BrandHero>

      <section className="panel" aria-label="Incident overview">
        <div className="panel-header">
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`inline-flex rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold tracking-wide ${statusBadgeClass(incident.status)}`}
            >
              {triagedWithoutPatch ? 'TRIAGED · NO PATCH' : statusLabel(incident.status)}
            </span>
            <span
              className={`inline-flex rounded-md border px-2 py-0.5 font-mono text-[10px] font-medium ${sourceBadgeClass(incident.source)}`}
            >
              {sourceLabel(incident.source)}
            </span>
            <span className="font-mono text-[11px] text-slate-500">{incident.id}</span>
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

        <div className="space-y-4 p-4 sm:p-5">
          <div>
            <h2 className="break-words text-2xl font-semibold tracking-tight text-slate-50">
              {incident.title}
            </h2>
            <p className="mt-1.5 text-xs text-slate-400">
              Repo <span className="font-mono text-slate-200">{repoLabel}</span> · created{' '}
              {formatAge(incident.created_at)} · updated {formatAge(incident.updated_at)}
            </p>
          </div>

          <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
            <div className="rounded-xl border border-slate-800/90 bg-ink-950/50 p-3.5">
              <p className="mono-label">Confidence</p>
              <p
                className={`mt-1.5 font-mono text-2xl font-semibold tabular-nums tracking-tight ${confidenceTextClass(incident.confidence)}`}
              >
                {formatConfidence(incident.confidence)}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800/90 bg-ink-950/50 p-3.5">
              <p className="mono-label">LLM cost</p>
              <p className="mt-1.5 font-mono text-2xl font-semibold tabular-nums tracking-tight text-amber-200">
                {formatUsd(incident.llm_cost_usd)}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800/90 bg-ink-950/50 p-3.5">
              <p className="mono-label">Duration</p>
              <p className="mt-1.5 font-mono text-2xl font-semibold tabular-nums tracking-tight text-slate-100">
                {incident.duration_ms !== null ? formatDuration(incident.duration_ms / 1000) : '—'}
              </p>
            </div>
            <div className="rounded-xl border border-slate-800/90 bg-ink-950/50 p-3.5">
              <p className="mono-label">Severity</p>
              <p className="mt-1.5 font-mono text-2xl font-semibold tracking-tight text-slate-100">
                {incident.severity || '—'}
              </p>
            </div>
          </div>

          {incident.error_message ? (
            <div
              className={`rounded-xl border px-4 py-3 text-sm ${
                isTriaged
                  ? 'border-amber-400/30 bg-amber-950/25 text-amber-100'
                  : 'border-rose-500/30 bg-rose-950/25 text-rose-200 shadow-glow-rose'
              }`}
            >
              <span
                className={`font-mono text-[10px] font-semibold uppercase tracking-[0.14em] ${
                  isTriaged ? 'text-amber-300' : 'text-rose-300'
                }`}
              >
                {isTriaged ? 'Triage note · no patch opened' : 'Pipeline error'}
              </span>
              <span className="ml-2">{incident.error_message}</span>
            </div>
          ) : null}
        </div>
      </section>

      <StageRibbon incident={incident} />

      <EvidenceConvergence incident={incident} />

      <ReplayTimeline
        incidentId={incident.id}
        initialEvents={incident.timeline}
        incidentStatus={incident.status}
        incidentCreatedAt={incident.created_at}
        onDetail={handleDetail}
      />

      <DiffEvidenceView incident={incident} />

      <ApprovalPanel incident={incident} onUpdated={handleApprovalUpdated} />
    </div>
  );
}
