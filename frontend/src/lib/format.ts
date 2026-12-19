import type { IncidentSource, IncidentStatus } from '../types';

export function formatUsd(value: number | null | undefined): string {
  if (value === null || value === undefined || Number.isNaN(value)) {
    return '—';
  }
  if (value === 0) {
    return '$0.00';
  }
  if (Math.abs(value) < 0.01) {
    return `$${value.toFixed(4)}`;
  }
  return `$${value.toFixed(2)}`;
}

export function formatDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || Number.isNaN(seconds) || seconds <= 0) {
    return '—';
  }
  if (seconds < 1) {
    return `${Math.round(seconds * 1000)}ms`;
  }
  if (seconds < 60) {
    return `${seconds.toFixed(seconds < 10 ? 1 : 0)}s`;
  }
  const minutes = Math.floor(seconds / 60);
  const remainder = Math.round(seconds % 60);
  if (minutes < 60) {
    return `${minutes}m ${remainder}s`;
  }
  const hours = Math.floor(minutes / 60);
  return `${hours}h ${minutes % 60}m`;
}

export function formatAge(iso: string | null | undefined, nowMs: number = Date.now()): string {
  if (!iso) {
    return '—';
  }
  const timestamp = Date.parse(iso);
  if (Number.isNaN(timestamp)) {
    return '—';
  }
  const deltaSeconds = Math.max(0, Math.floor((nowMs - timestamp) / 1000));
  if (deltaSeconds < 60) {
    return `${deltaSeconds}s ago`;
  }
  const deltaMinutes = Math.floor(deltaSeconds / 60);
  if (deltaMinutes < 60) {
    return `${deltaMinutes}m ago`;
  }
  const deltaHours = Math.floor(deltaMinutes / 60);
  if (deltaHours < 24) {
    return `${deltaHours}h ago`;
  }
  const deltaDays = Math.floor(deltaHours / 24);
  return `${deltaDays}d ago`;
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) {
    return '—';
  }
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  return date.toLocaleString();
}

export function formatTimeOfDay(iso: string | null | undefined): string {
  if (!iso) {
    return '—';
  }
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  return date.toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function formatDeltaMs(milliseconds: number | null | undefined): string {
  if (milliseconds === null || milliseconds === undefined || Number.isNaN(milliseconds)) {
    return '—';
  }
  if (milliseconds < 0) {
    return '—';
  }
  if (milliseconds < 1000) {
    return `${Math.round(milliseconds)}ms`;
  }
  if (milliseconds < 60_000) {
    return `${(milliseconds / 1000).toFixed(milliseconds < 10_000 ? 2 : 1)}s`;
  }
  const minutes = Math.floor(milliseconds / 60_000);
  const seconds = Math.round((milliseconds % 60_000) / 1000);
  return `${minutes}m ${seconds}s`;
}

export function formatConfidence(value: number | null | undefined): string {
  if (value === null || value === undefined || Number.isNaN(value)) {
    return '—';
  }
  return `${Math.round(value * 100)}%`;
}

export function formatPct(value: number | null | undefined, digits = 1): string {
  if (value === null || value === undefined || Number.isNaN(value)) {
    return '—';
  }
  return `${value.toFixed(digits)}%`;
}

export function statusLabel(status: IncidentStatus): string {
  return status.replace(/_/g, ' ').toUpperCase();
}

export function statusBadgeClass(status: IncidentStatus): string {
  switch (status) {
    case 'pr_opened':
      return 'border-emerald-400/40 bg-emerald-500/15 text-emerald-200';
    case 'awaiting_approval':
    case 'queued':
      return 'border-amber-400/40 bg-amber-500/15 text-amber-200';
    case 'blocked':
    case 'failed':
      return 'border-rose-400/40 bg-rose-500/15 text-rose-200';
    case 'triaged':
      return 'border-cyan-400/40 bg-cyan-500/15 text-cyan-200';
    case 'applying':
      return 'border-violet-400/40 bg-violet-500/15 text-violet-200';
    default:
      return 'border-sky-400/40 bg-sky-500/15 text-sky-200';
  }
}

export function sourceLabel(source: IncidentSource): string {
  switch (source) {
    case 'github_actions':
      return 'GitHub Actions';
    case 'sentry':
      return 'Sentry';
    case 'demo':
      return 'Demo';
    default:
      return 'Manual';
  }
}

export function sourceBadgeClass(source: IncidentSource): string {
  switch (source) {
    case 'github_actions':
      return 'border-indigo-400/40 bg-indigo-500/15 text-indigo-200';
    case 'sentry':
      return 'border-fuchsia-400/40 bg-fuchsia-500/15 text-fuchsia-200';
    case 'demo':
      return 'border-teal-400/40 bg-teal-500/15 text-teal-200';
    default:
      return 'border-slate-500/40 bg-slate-500/15 text-slate-200';
  }
}

export function shortId(value: string, length = 8): string {
  return value.length > length ? `${value.slice(0, length)}…` : value;
}
