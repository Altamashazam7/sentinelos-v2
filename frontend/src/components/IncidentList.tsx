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
          <h2 className="panel-title">Incidents</h2>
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

          <button
            type="button"
            className="btn btn-ghost py-1.5 text-xs"
            onClick={() => setTick((value) => value + 1)}
          >
            Refresh
          </button>
        </div>
      </div>

      <div className="p-5">
        {error ? (
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-rose-500/30 bg-rose-950/30 px-4 py-3 text-sm text-rose-200">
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

        <div className="overflow-x-auto rounded-lg border border-slate-800">
          <table className="min-w-full divide-y divide-slate-800 text-left text-sm">
            <thead className="bg-ink-950/70 text-[11px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-3 py-2.5 font-semibold">Status</th>
                <th className="px-3 py-2.5 font-semibold">Source</th>
                <th className="px-3 py-2.5 font-semibold">Incident</th>
                <th className="px-3 py-2.5 font-semibold">Repository</th>
                <th className="px-3 py-2.5 text-right font-semibold">Confidence</th>
                <th className="px-3 py-2.5 text-right font-semibold">Cost</th>
                <th className="px-3 py-2.5 text-right font-semibold">Age</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {loading && items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-slate-400">
                    Loading incidents…
                  </td>
                </tr>
              ) : null}

              {!loading && items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-slate-400">
                    {error
                      ? 'Incidents unavailable.'
                      : 'No incidents match the current filters.'}
                  </td>
                </tr>
              ) : null}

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
                    className="cursor-pointer transition-colors hover:bg-slate-900/70"
                    onClick={() => openIncident(incident.id)}
                  >
                    <td className="whitespace-nowrap px-3 py-3">
                      <span
                        className={`inline-flex rounded-md border px-2 py-0.5 text-[11px] font-semibold tracking-wide ${statusBadgeClass(incident.status)}`}
                      >
                        {statusLabel(incident.status)}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-3 py-3">
                      <span
                        className={`inline-flex rounded-md border px-2 py-0.5 text-[11px] font-medium ${sourceBadgeClass(incident.source)}`}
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
                    <td className="whitespace-nowrap px-3 py-3 text-right tabular-nums text-slate-200">
                      {formatConfidence(incident.confidence)}
                    </td>
                    <td className="whitespace-nowrap px-3 py-3 text-right tabular-nums text-slate-200">
                      {formatUsd(incident.llm_cost_usd)}
                    </td>
                    <td
                      className="whitespace-nowrap px-3 py-3 text-right tabular-nums text-slate-400"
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

        <div className="mt-4 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
          <span>
            Page {Math.floor(offset / PAGE_SIZE) + 1} of {Math.max(1, Math.ceil(total / PAGE_SIZE))}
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
      </div>
    </section>
  );
}
