import { useCallback, useEffect, useState } from 'react';
import { api, getErrorMessage } from '../api/client';
import { formatDuration, formatPct, formatUsd } from '../lib/format';
import type { IncidentStats } from '../types';

interface MetricCardProps {
  label: string;
  value: string;
  detail: string;
  accent?: string;
  glow?: string;
}

function MetricCard({
  label,
  value,
  detail,
  accent = 'text-slate-100',
  glow = 'border-slate-800/90',
}: MetricCardProps) {
  return (
    <div
      className={`rounded-xl border bg-ink-950/50 p-4 transition-colors hover:bg-slate-900/40 ${glow}`}
    >
      <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-400">
        {label}
      </p>
      <p className={`mt-2 font-mono text-2xl font-semibold tabular-nums tracking-tight ${accent}`}>
        {value}
      </p>
      <p className="mt-1 text-[11px] leading-4 text-slate-500">{detail}</p>
    </div>
  );
}

export function RoiScorecard() {
  const [stats, setStats] = useState<IncidentStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const result = await api.getIncidentStats();
      setStats(result);
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const hasStats = stats !== null;
  const mergedRejected = hasStats ? `${stats.prs_merged} / ${stats.prs_rejected}` : '—';
  const acceptance = hasStats ? formatPct(stats.acceptance_rate_pct) : '—';
  const medianTime = hasStats ? formatDuration(stats.median_time_to_pr_sec) : '—';
  const avgCost = hasStats ? formatUsd(stats.avg_cost_usd) : '—';

  return (
    <section className="panel" aria-label="ROI scorecard">
      <div className="panel-header">
        <div>
          <p className="mono-label">Proof of Value</p>
          <h2 className="panel-title mt-1">ROI Scorecard</h2>
          <p className="mt-1 text-xs text-slate-500">
            Live org-scoped aggregates from{' '}
            <code className="font-mono text-slate-400">GET /incidents/stats</code>
          </p>
        </div>
        <button type="button" className="btn btn-ghost text-xs" onClick={() => void load()}>
          {loading ? 'Refreshing…' : 'Refresh stats'}
        </button>
      </div>

      <div className="p-4 sm:p-5">
        {error ? (
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-500/30 bg-rose-950/30 px-4 py-3 text-sm text-rose-200 shadow-glow-rose">
            <span>Could not load stats: {error}</span>
            <button type="button" className="btn btn-ghost py-1 text-xs" onClick={() => void load()}>
              Retry
            </button>
          </div>
        ) : null}

        <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
          <MetricCard
            label="Incidents"
            value={hasStats ? stats.total_incidents.toLocaleString() : loading ? '…' : '—'}
            detail="All persisted incidents in this org"
          />
          <MetricCard
            label="Verified PRs"
            value={hasStats ? stats.verified_prs_opened.toLocaleString() : loading ? '…' : '—'}
            detail="Opened after red→green validation"
            accent="text-emerald-300"
            glow="border-emerald-400/25 shadow-glow-emerald"
          />
          <MetricCard
            label="Merged / Rejected"
            value={mergedRejected}
            detail="Feedback synced from GitHub PRs"
          />
          <MetricCard
            label="Acceptance"
            value={acceptance}
            detail="Merged share of decided PRs"
            accent="text-sky-300"
            glow="border-sky-400/25"
          />
          <MetricCard
            label="Median time to PR"
            value={medianTime}
            detail="Incident creation → PR opened"
          />
          <MetricCard
            label="Avg cost / incident"
            value={avgCost}
            detail="LLM spend recorded per incident"
            accent="text-amber-200"
            glow="border-amber-400/25"
          />
        </div>

        {!loading && hasStats && stats.total_incidents === 0 ? (
          <p className="mt-4 rounded-xl border border-slate-800/90 bg-ink-950/40 px-4 py-3 text-xs text-slate-400">
            No incidents recorded yet. Connect GitHub Actions or Sentry webhooks, or create an
            incident via <code className="font-mono text-slate-300">POST /incidents</code> — real
            metrics appear here once a workflow runs.
          </p>
        ) : null}
      </div>
    </section>
  );
}
