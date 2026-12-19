import { useCallback, useEffect, useState } from 'react';
import { api, getErrorMessage } from '../api/client';
import { formatDuration, formatPct, formatUsd } from '../lib/format';
import type { IncidentStats } from '../types';

interface MetricCardProps {
  label: string;
  value: string;
  detail: string;
  accent?: string;
}

function MetricCard({ label, value, detail, accent = 'text-slate-100' }: MetricCardProps) {
  return (
    <div className="rounded-lg border border-slate-800/80 bg-ink-950/50 p-4">
      <p className="text-[11px] font-semibold uppercase tracking-[0.14em] text-slate-400">
        {label}
      </p>
      <p className={`mt-2 text-2xl font-semibold tabular-nums tracking-tight ${accent}`}>{value}</p>
      <p className="mt-1 text-xs text-slate-500">{detail}</p>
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
          <h2 className="panel-title">ROI Scorecard</h2>
          <p className="mt-1 text-xs text-slate-500">
            Live org-scoped aggregates from <code className="font-mono">GET /incidents/stats</code>
          </p>
        </div>
        <button type="button" className="btn btn-ghost text-xs" onClick={() => void load()}>
          {loading ? 'Refreshing…' : 'Refresh stats'}
        </button>
      </div>

      <div className="p-5">
        {error ? (
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-rose-500/30 bg-rose-950/30 px-4 py-3 text-sm text-rose-200">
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
            detail="All incident rows in this org"
          />
          <MetricCard
            label="Verified PRs"
            value={hasStats ? stats.verified_prs_opened.toLocaleString() : loading ? '…' : '—'}
            detail="PRs opened after red→green validation"
            accent="text-emerald-300"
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
          />
        </div>

        {!loading && hasStats && stats.total_incidents === 0 ? (
          <p className="mt-4 rounded-lg border border-slate-800 bg-ink-950/40 px-4 py-3 text-xs text-slate-400">
            No incidents recorded yet. Connect GitHub Actions or Sentry webhooks, or create an
            incident via <code className="font-mono">POST /incidents</code> — real metrics will
            appear here.
          </p>
        ) : null}
      </div>
    </section>
  );
}
