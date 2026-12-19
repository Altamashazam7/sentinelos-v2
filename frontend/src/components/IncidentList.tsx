import { useCallback, useEffect, useRef, useState, type MouseEvent } from 'react';
import { api, getErrorMessage } from '../api/client';
import {
  formatAge,
  formatConfidence,
  formatUsd,
  shortId,
  sourceBadgeClass,
  sourceLabel,
  statusBadgeClass,
  statusLabel,
} from '../lib/format';
import { navigate } from '../lib/router';
import type {
  IncidentListResponse,
  IncidentSource,
  IncidentStatus,
  IncidentSummary,
  RepositoryOut,
} from '../types';

const INCIDENT_STATUSES: IncidentStatus[] = [
  'queued',
  'ingesting',
  'diagnosing',
  'patching',
  'validating',
  'awaiting_approval',
  'triaged',
  'applying',
  'pr_opened',
  'blocked',
  'failed',
];

const INCIDENT_SOURCES: IncidentSource[] = ['manual', 'github_actions', 'sentry', 'demo'];
const PAGE_SIZE = 20;

export function IncidentList() {
  const [data, setData] = useState<IncidentListResponse | null>(null);
  const [repositories, setRepositories] = useState<Record<string, RepositoryOut>>({});
  const [statusFilter, setStatusFilter] = useState<IncidentStatus | ''>('');
  const [sourceFilter, setSourceFilter] = useState<IncidentSource | ''>('');
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);

  const requestSeq = useRef(0);
  const hasLoaded = useRef(false);

  const loadRepositories = useCallback(async () => {
    try {
      const settings = await api.getOrganizationSettings();
      const map: Record<string, RepositoryOut> = {};
      for (const repo of settings.repositories) {
        map[repo.id] = repo;
      }
      setRepositories(map);
    } catch {
      // Repository names are a convenience; the incident table still renders with ids.
    }
  }, []);

  const loadIncidents = useCallback(async () => {
    const seq = ++requestSeq.current;
    if (hasLoaded.current) {
      setRefreshing(true);
    } else {
      setLoading(true);
    }
    setError(null);
    try {
      const result = await api.listIncidents({
        status: statusFilter,
        source: sourceFilter,
        limit: PAGE_SIZE,
        offset,
      });
      if (seq !== requestSeq.current) {
        return;
      }
      setData(result);
      hasLoaded.current = true;
    } catch (err) {
      if (seq !== requestSeq.current) {
        return;
      }
      setError(getErrorMessage(err));
    } finally {
      if (seq === requestSeq.current) {
        setLoading(false);
        setRefreshing(false);
      }
    }
  }, [offset, sourceFilter, statusFilter]);

  useEffect(() => {
    void loadRepositories();
  }, [loadRepositories]);

  useEffect(() => {
    void loadIncidents();
  }, [loadIncidents, tick]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') {
        setTick((value) => value + 1);
      }
    }, 15000);
    return () => window.clearInterval(timer);
  }, []);

  const items = data?.items ?? [];
  const total = data?.total ?? 0;
  const pageStart = total === 0 ? 0 : offset + 1;
  const pageEnd = Math.min(offset + PAGE_SIZE, total);
  const hasActiveFilters = statusFilter !== '' || sourceFilter !== '';

  function clearFilters() {
    setStatusFilter('');
    setSourceFilter('');
    setOffset(0);
  }

  function openIncident(id: string, event?: MouseEvent<HTMLAnchorElement>) {
    if (event) {
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) {
        return;
      }
      event.preventDefault();
    }
    navigate(`/incidents/${id}`);
  }

  return (
    <section className="panel" aria-label="Incidents">
      <div className="panel-header">
        <div>
          <p className="mono-label">Incident Queue</p>
          <h2 className="panel-title mt-1">Live incidents</h2>
          <p className="mt-1 text-xs text-slate-500">
            {loading
              ? 'Loading incidents…'
              : `${total.toLocaleString()} incident${total === 1 ? '' : 's'} · showing ${pageStart}–${pageEnd}`}
            {refreshing ? <span className="ml-2 text-sky-300">Refreshing…</span> : null}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <label className="sr-only" htmlFor="incident-status-filter">
            Filter by status
          </label>
          <select
            id="incident-status-filter"
            className="field w-auto py-1.5 text-xs"
            value={statusFilter}
            onChange={(event) => {
              setStatusFilter(event.target.value as IncidentStatus | '');
              setOffset(0);
            }}
          >
            <option value="">All statuses</option>
            {INCIDENT_STATUSES.map((status) => (
              <option key={status} value={status}>
                {statusLabel(status)}
              </option>
            ))}
          </select>

          <label className="sr-only" htmlFor="incident-source-filter">
            Filter by source
          </label>
          <select
            id="incident-source-filter"
            className="field w-auto py-1.5 text-xs"
            value={sourceFilter}
            onChange={(event) => {
              setSourceFilter(event.target.value as IncidentSource | '');
              setOffset(0);
            }}
          >
            <option value="">All sources</option>
            {INCIDENT_SOURCES.map((source) => (
              <option key={source} value={source}>
                {sourceLabel(source)}
              </option>
            ))}
          </select>

          {hasActiveFilters ? (
            <button type="button" className="btn btn-ghost py-1.5 text-xs" onClick={clearFilters}>
              Clear filters
            </button>
          ) : null}

          <button
            type="button"
            className="btn btn-ghost py-1.5 text-xs"
            onClick={() => setTick((value) => value + 1)}
          >
            Refresh
          </button>
        </div>
      </div>

      <div className="p-4 sm:p-5">
        {error ? (
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-500/30 bg-rose-950/30 px-4 py-3 text-sm text-rose-200 shadow-glow-rose">
            <span>Could not load incidents: {error}</span>
            <button
              type="button"
              className="btn btn-ghost py-1 text-xs"
              onClick={() => setTick((value) => value + 1)}
            >
              Retry
            </button>
          </div>
        ) : null}

        {loading && items.length === 0 ? (
          <div
            className="rounded-xl border border-dashed border-slate-800 bg-ink-950/40 px-6 py-12 text-center text-sm text-slate-400"
            role="status"
          >
            Loading incidents…
          </div>
        ) : null}

        {!loading && items.length === 0 ? (
          error ? (
            <div className="rounded-xl border border-dashed border-rose-500/25 bg-rose-950/15 px-6 py-10 text-center text-sm text-rose-200/90">
              Incidents are unavailable right now. Retry above; persisted data appears as soon as the
              API responds.
            </div>
          ) : hasActiveFilters ? (
            <div className="flex flex-col items-center gap-3 rounded-xl border border-dashed border-slate-800 bg-ink-950/40 px-6 py-12 text-center">
              <p className="text-sm font-medium text-slate-200">
                No incidents match the current filters.
              </p>
              <p className="max-w-md text-xs leading-5 text-slate-500">
                Try a different status or source, or clear the filters to see every persisted
                incident in your organization.
              </p>
              <button type="button" className="btn btn-ghost text-xs" onClick={clearFilters}>
                Clear filters
              </button>
            </div>
          ) : (
            <div className="overflow-hidden rounded-xl border border-dashed border-slate-800 bg-ink-950/40">
              <div className="border-b border-slate-800/80 px-6 py-6 text-center">
                <p className="mono-label text-sky-200/80">No incidents recorded yet</p>
                <h3 className="mt-2 text-lg font-semibold tracking-tight text-slate-100">
                  Waiting for real incident evidence.
                </h3>
                <p className="mx-auto mt-2 max-w-xl text-sm leading-6 text-slate-400">
                  SentinelOS never seeds fake incidents or sample timelines. Trigger a real workflow
                  and its evidence will appear here with live pipeline status, confidence, and cost.
                </p>
              </div>
              <ol className="divide-y divide-slate-800/70">
                <li className="flex flex-col gap-2 px-6 py-4 sm:flex-row sm:items-start sm:gap-4">
                  <span className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-sky-400/30 bg-sky-500/10 font-mono text-[11px] font-semibold text-sky-200">
                    1
                  </span>
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-slate-200">
                      Connect a real trigger — GitHub Actions or Sentry webhooks
                    </p>
                    <p className="mt-1 text-xs leading-5 text-slate-500">
                      HMAC-verified events post to{' '}
                      <code className="font-mono text-slate-300">POST /webhooks/github</code> and{' '}
                      <code className="font-mono text-slate-300">POST /webhooks/sentry</code>, are
                      scrubbed, stored DB-first, and enqueued for the worker.
                    </p>
                  </div>
                </li>
                <li className="flex flex-col gap-2 px-6 py-4 sm:flex-row sm:items-start sm:gap-4">
                  <span className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-sky-400/30 bg-sky-500/10 font-mono text-[11px] font-semibold text-sky-200">
                    2
                  </span>
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-slate-200">
                      Or create an incident from the API with real failure evidence
                    </p>
                    <p className="mt-1 text-xs leading-5 text-slate-500">
                      Use <code className="font-mono text-slate-300">POST /incidents</code> (approver
                      role) or run a stateless analysis with{' '}
                      <code className="font-mono text-slate-300">POST /incident/analyze</code>.
                    </p>
                  </div>
                </li>
                <li className="flex flex-col gap-2 px-6 py-4 sm:flex-row sm:items-start sm:gap-4">
                  <span className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-emerald-400/30 bg-emerald-500/10 font-mono text-[11px] font-semibold text-emerald-200">
                    3
                  </span>
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-slate-200">
                      Prepare the disposable demo repository
                    </p>
                    <p className="mt-1 text-xs leading-5 text-slate-500">
                      Run <code className="font-mono text-emerald-200">python demo-repo/setup_demo.py</code>{' '}
                      to create a temporary Git repository with a real failing test, then use its
                      printed path to exercise the pipeline end to end.
                    </p>
                  </div>
                </li>
              </ol>
              <div className="border-t border-slate-800/80 px-6 py-3 text-center font-mono text-[10px] uppercase tracking-[0.14em] text-slate-500">
                Read-only investigation · sandbox-validated patches · human-approved PRs
              </div>
            </div>
          )
        ) : null}

        {items.length > 0 ? (
          <div className="overflow-x-auto rounded-xl border border-slate-800/90 bg-ink-950/30 shadow-hairline">
            <table className="min-w-full divide-y divide-slate-800/80 text-left text-sm">
              <thead className="bg-ink-950/80 font-mono text-[10px] uppercase tracking-[0.14em] text-slate-400">
                <tr>
                  <th className="px-3 py-3 font-semibold">Status</th>
                  <th className="px-3 py-3 font-semibold">Source</th>
                  <th className="px-3 py-3 font-semibold">Incident</th>
                  <th className="px-3 py-3 font-semibold">Repository</th>
                  <th className="px-3 py-3 text-right font-semibold">Confidence</th>
                  <th className="px-3 py-3 text-right font-semibold">Cost</th>
                  <th className="px-3 py-3 text-right font-semibold">Age</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {items.map((incident: IncidentSummary) => {
                  const repo = incident.repo_id ? repositories[incident.repo_id] : undefined;
                  const repoLabel = repo
                    ? repo.full_name
                    : incident.repo_id
                      ? shortId(incident.repo_id)
                      : '—';
                  return (
                    <tr
                      key={incident.id}
                      className="cursor-pointer transition-colors hover:bg-slate-900/60"
                      onClick={() => openIncident(incident.id)}
                    >
                      <td className="whitespace-nowrap px-3 py-3">
                        <span
                          className={`inline-flex rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold tracking-wide ${statusBadgeClass(incident.status)}`}
                        >
                          {statusLabel(incident.status)}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-3 py-3">
                        <span
                          className={`inline-flex rounded-md border px-2 py-0.5 font-mono text-[10px] font-medium ${sourceBadgeClass(incident.source)}`}
                        >
                          {sourceLabel(incident.source)}
                        </span>
                      </td>
                      <td className="max-w-xl px-3 py-3">
                        <a
                          href={`/incidents/${incident.id}`}
                          className="font-medium text-slate-100 hover:text-sky-300"
                          onClick={(event) => {
                            event.stopPropagation();
                            openIncident(incident.id, event);
                          }}
                        >
                          {incident.title}
                        </a>
                        <div className="mt-0.5 font-mono text-[11px] text-slate-500">
                          {shortId(incident.id, 12)}
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-3 py-3 font-mono text-xs text-slate-300">
                        {repoLabel}
                      </td>
                      <td className="whitespace-nowrap px-3 py-3 text-right font-mono tabular-nums text-slate-200">
                        {formatConfidence(incident.confidence)}
                      </td>
                      <td className="whitespace-nowrap px-3 py-3 text-right font-mono tabular-nums text-slate-200">
                        {formatUsd(incident.llm_cost_usd)}
                      </td>
                      <td
                        className="whitespace-nowrap px-3 py-3 text-right font-mono tabular-nums text-slate-400"
                        title={incident.created_at}
                      >
                        {formatAge(incident.created_at)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : null}

        {total > 0 ? (
          <div className="mt-4 flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-slate-400">
            <span>
              Page {Math.floor(offset / PAGE_SIZE) + 1} of{' '}
              {Math.max(1, Math.ceil(total / PAGE_SIZE))}
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                className="btn btn-ghost py-1 text-xs"
                disabled={offset === 0 || loading}
                onClick={() => setOffset((value) => Math.max(0, value - PAGE_SIZE))}
              >
                Previous
              </button>
              <button
                type="button"
                className="btn btn-ghost py-1 text-xs"
                disabled={offset + PAGE_SIZE >= total || loading}
                onClick={() => setOffset((value) => value + PAGE_SIZE)}
              >
                Next
              </button>
            </div>
          </div>
        ) : null}
      </div>
    </section>
  );
}
