import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { api, getErrorMessage } from '../api/client';
import { formatDateTime } from '../lib/format';
import type {
  ApiKeyOut,
  IntegrationStatus,
  Language,
  OrganizationSettingsOut,
  RepositoryOut,
  Role,
  SandboxProvider,
} from '../types';

const INTEGRATION_LABELS: Record<string, string> = {
  llm: 'LLM router',
  github_app: 'GitHub App',
  sentry: 'Sentry webhooks',
  stripe: 'Stripe billing',
  langfuse: 'Langfuse tracing',
  supabase_auth: 'Supabase Auth',
};

function integrationLabel(key: string): string {
  return INTEGRATION_LABELS[key] ?? key.replace(/_/g, ' ');
}

function integrationBadgeClass(status: IntegrationStatus): string {
  switch (status) {
    case 'configured':
      return 'border-emerald-400/40 bg-emerald-500/15 text-emerald-200';
    case 'unconfigured':
      return 'border-amber-400/40 bg-amber-500/15 text-amber-200';
    default:
      return 'border-slate-600/60 bg-slate-800/60 text-slate-300';
  }
}

function sandboxLabel(provider: SandboxProvider): string {
  return provider === 'docker' ? 'Hardened Docker (local)' : 'Daytona cloud (burst-only)';
}

function planBadgeClass(plan: OrganizationSettingsOut['organization']['plan']): string {
  switch (plan) {
    case 'enterprise':
      return 'border-violet-400/40 bg-violet-500/15 text-violet-200';
    case 'growth':
      return 'border-sky-400/40 bg-sky-500/15 text-sky-200';
    case 'team':
      return 'border-emerald-400/40 bg-emerald-500/15 text-emerald-200';
    default:
      return 'border-slate-500/40 bg-slate-500/15 text-slate-200';
  }
}

function sortRepositories(repositories: RepositoryOut[]): RepositoryOut[] {
  return [...repositories].sort(
    (left, right) =>
      left.full_name.localeCompare(right.full_name) || left.id.localeCompare(right.id),
  );
}

export function Settings() {
  const [data, setData] = useState<OrganizationSettingsOut | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const [repoFullName, setRepoFullName] = useState('');
  const [repoBranch, setRepoBranch] = useState('main');
  const [repoLanguage, setRepoLanguage] = useState<Language>('python');
  const [repoTestCommand, setRepoTestCommand] = useState('');
  const [repoSubmitting, setRepoSubmitting] = useState(false);
  const [repoBusyId, setRepoBusyId] = useState<string | null>(null);
  const [repoError, setRepoError] = useState<string | null>(null);
  const [repoNotice, setRepoNotice] = useState<string | null>(null);
  const [apiKeys, setApiKeys] = useState<ApiKeyOut[]>([]);
  const [apiKeysLoading, setApiKeysLoading] = useState(false);
  const [apiKeysError, setApiKeysError] = useState<string | null>(null);
  const [newKeyName, setNewKeyName] = useState('');
  const [newKeyRole, setNewKeyRole] = useState<Role>('viewer');
  const [creatingKey, setCreatingKey] = useState(false);
  const [createdKey, setCreatedKey] = useState<{ id: string; apiKey: string } | null>(null);
  const [revokingKeyId, setRevokingKeyId] = useState<string | null>(null);
  const [keyNotice, setKeyNotice] = useState<string | null>(null);

  const loadApiKeys = useCallback(async () => {
    setApiKeysLoading(true);
    setApiKeysError(null);
    try {
      setApiKeys(await api.listApiKeys());
    } catch (err) {
      setApiKeysError(getErrorMessage(err));
    } finally {
      setApiKeysLoading(false);
    }
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const result = await api.getOrganizationSettings();
      setData(result);
      if (result.role === 'admin') {
        await loadApiKeys();
      } else {
        setApiKeys([]);
      }
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [loadApiKeys]);

  useEffect(() => {
    void load();
  }, [load]);

  async function toggleZeroPromptLogging() {
    if (!data || saving) {
      return;
    }
    if (data.role !== 'admin') {
      setSaveError('Only organization admins can change zero-prompt logging.');
      return;
    }
    setSaving(true);
    setSaveError(null);
    setSavedNotice(null);
    try {
      const updated = await api.updateOrganizationSettings({
        zero_prompt_logging: !data.organization.zero_prompt_logging,
      });
      setData(updated);
      setSavedNotice(
        updated.organization.zero_prompt_logging
          ? 'Zero-prompt logging enabled — traces send metadata only.'
          : 'Zero-prompt logging disabled — prompts remain scrubbed before LiteLLM and Langfuse.',
      );
    } catch (err) {
      setSaveError(getErrorMessage(err));
    } finally {
      setSaving(false);
    }
  }

  async function connectRepository(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!data || repoSubmitting) {
      return;
    }
    if (data.role !== 'admin') {
      setRepoError('Only organization admins can connect repositories.');
      return;
    }
    const fullName = repoFullName.trim();
    if (!fullName) {
      setRepoError('Repository name is required in owner/repo format.');
      return;
    }
    setRepoSubmitting(true);
    setRepoError(null);
    setRepoNotice(null);
    try {
      const created = await api.createRepository({
        full_name: fullName,
        default_branch: repoBranch.trim() || 'main',
        language: repoLanguage,
        test_command: repoTestCommand.trim() || null,
      });
      setData((current) =>
        current
          ? {
              ...current,
              repositories: sortRepositories([...current.repositories, created]),
            }
          : current,
      );
      setRepoFullName('');
      setRepoBranch(created.default_branch);
      setRepoTestCommand('');
      setRepoNotice(`Connected ${created.full_name}.`);
    } catch (err) {
      setRepoError(getErrorMessage(err));
    } finally {
      setRepoSubmitting(false);
    }
  }

  async function toggleRepository(repository: RepositoryOut) {
    if (!data || repoBusyId !== null) {
      return;
    }
    if (data.role !== 'admin') {
      setRepoError('Only organization admins can update repositories.');
      return;
    }
    setRepoBusyId(repository.id);
    setRepoError(null);
    setRepoNotice(null);
    try {
      const updated = await api.updateRepository(repository.id, { active: !repository.active });
      setData((current) =>
        current
          ? {
              ...current,
              repositories: current.repositories.map((item) =>
                item.id === updated.id ? updated : item,
              ),
            }
          : current,
      );
      setRepoNotice(
        `${updated.full_name} is now ${updated.active ? 'active' : 'inactive'}.`,
      );
    } catch (err) {
      setRepoError(getErrorMessage(err));
    } finally {
      setRepoBusyId(null);
    }
  }

  async function removeRepository(repository: RepositoryOut) {
    if (!data || repoBusyId !== null) {
      return;
    }
    if (data.role !== 'admin') {
      setRepoError('Only organization admins can remove repositories.');
      return;
    }
    if (!window.confirm(`Remove ${repository.full_name} from this organization?`)) {
      return;
    }
    setRepoBusyId(repository.id);
    setRepoError(null);
    setRepoNotice(null);
    try {
      await api.deleteRepository(repository.id);
      setData((current) =>
        current
          ? {
              ...current,
              repositories: current.repositories.filter((item) => item.id !== repository.id),
            }
          : current,
      );
      setRepoNotice(`Removed ${repository.full_name}.`);
    } catch (err) {
      setRepoError(getErrorMessage(err));
    } finally {
      setRepoBusyId(null);
    }
  }

  async function createApiKey(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!data || creatingKey) {
      return;
    }
    if (data.role !== 'admin') {
      setApiKeysError('Only organization admins can create API keys.');
      return;
    }
    const name = newKeyName.trim();
    if (!name) {
      setApiKeysError('API key name is required.');
      return;
    }
    setCreatingKey(true);
    setApiKeysError(null);
    setKeyNotice(null);
    setCreatedKey(null);
    try {
      const created = await api.createApiKey({ name, role: newKeyRole });
      const { api_key, ...metadata } = created;
      setApiKeys((current) => [metadata, ...current]);
      setCreatedKey({ id: created.id, apiKey: api_key });
      setNewKeyName('');
      setNewKeyRole('viewer');
    } catch (err) {
      setApiKeysError(getErrorMessage(err));
    } finally {
      setCreatingKey(false);
    }
  }

  async function copyCreatedKey() {
    if (!createdKey) {
      return;
    }
    if (!navigator.clipboard) {
      setKeyNotice('Clipboard unavailable — select and copy the key manually.');
      return;
    }
    try {
      await navigator.clipboard.writeText(createdKey.apiKey);
      setKeyNotice('API key copied to clipboard.');
    } catch {
      setKeyNotice('Clipboard unavailable — select and copy the key manually.');
    }
  }

  function dismissCreatedKey() {
    setCreatedKey(null);
    setKeyNotice(null);
  }

  async function revokeApiKey(apiKey: ApiKeyOut) {
    if (!data || revokingKeyId !== null) {
      return;
    }
    if (data.role !== 'admin') {
      setApiKeysError('Only organization admins can revoke API keys.');
      return;
    }
    if (
      !window.confirm(
        `Revoke API key "${apiKey.name}"? Existing clients using it will fail with 401 immediately.`,
      )
    ) {
      return;
    }
    setRevokingKeyId(apiKey.id);
    setApiKeysError(null);
    setKeyNotice(null);
    try {
      const updated = await api.revokeApiKey(apiKey.id);
      setApiKeys((current) =>
        current.map((item) => (item.id === updated.id ? updated : item)),
      );
      setCreatedKey((current) => (current && current.id === apiKey.id ? null : current));
      setKeyNotice(`Revoked ${updated.name}.`);
    } catch (err) {
      setApiKeysError(getErrorMessage(err));
    } finally {
      setRevokingKeyId(null);
    }
  }

  if (loading && !data) {
    return (
      <section className="panel p-6 text-sm text-slate-400" aria-label="Settings">
        Loading organization settings…
      </section>
    );
  }

  if (error && !data) {
    return (
      <section className="panel p-6" aria-label="Settings">
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-rose-500/30 bg-rose-950/30 px-4 py-3 text-sm text-rose-200">
          <span>Could not load settings: {error}</span>
          <button type="button" className="btn btn-ghost py-1 text-xs" onClick={() => void load()}>
            Retry
          </button>
        </div>
      </section>
    );
  }

  if (!data) {
    return null;
  }

  const organization = data.organization;
  const limit = organization.monthly_run_limit;
  const used = data.runs_used;
  const remaining = Math.max(0, limit - used);
  const usagePct = limit > 0 ? Math.min(100, Math.round((used / limit) * 100)) : 0;
  const barClass =
    usagePct >= 90 ? 'bg-rose-400' : usagePct >= 70 ? 'bg-amber-400' : 'bg-emerald-400';
  const zeroPrompt = organization.zero_prompt_logging;
  const canEdit = data.role === 'admin';

  return (
    <div className="space-y-5" aria-label="Settings">
      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Organization &amp; Plan</h2>
            <p className="mt-1 text-xs text-slate-500">
              Quota usage for billing period <span className="font-mono">{data.billing_period}</span>
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button type="button" className="btn btn-ghost py-1.5 text-xs" onClick={() => void load()}>
              Refresh
            </button>
          </div>
        </div>
        <div className="grid gap-5 p-5 lg:grid-cols-2">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <p className="text-lg font-semibold text-slate-100">{organization.name}</p>
              <span
                className={`rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider ${planBadgeClass(organization.plan)}`}
              >
                {organization.plan}
              </span>
              <span className="rounded-md border border-slate-600/60 bg-slate-800/60 px-2 py-0.5 text-[11px] font-medium text-slate-300">
                role: {data.role}
              </span>
            </div>
            <dl className="mt-4 grid grid-cols-2 gap-3 text-sm">
              <div className="rounded-lg border border-slate-800 bg-ink-950/50 p-3">
                <dt className="text-[11px] uppercase tracking-wider text-slate-500">Runs used</dt>
                <dd className="mt-1 text-xl font-semibold tabular-nums text-slate-100">{used}</dd>
              </div>
              <div className="rounded-lg border border-slate-800 bg-ink-950/50 p-3">
                <dt className="text-[11px] uppercase tracking-wider text-slate-500">Run limit</dt>
                <dd className="mt-1 text-xl font-semibold tabular-nums text-slate-100">{limit}</dd>
              </div>
            </dl>
          </div>

          <div className="rounded-lg border border-slate-800 bg-ink-950/50 p-4">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>Plan quota ({data.billing_period})</span>
              <span className="font-semibold tabular-nums text-slate-200">{usagePct}%</span>
            </div>
            <div
              className="mt-2 h-3 overflow-hidden rounded-full border border-slate-800 bg-slate-900"
              role="progressbar"
              aria-valuemin={0}
              aria-valuemax={limit}
              aria-valuenow={used}
              aria-label="Monthly run quota used"
            >
              <div className={`h-full ${barClass}`} style={{ width: `${usagePct}%` }} />
            </div>
            <p className="mt-2 text-xs text-slate-400">
              {used} of {limit} runs used · {remaining} remaining this period
            </p>
            <p className="mt-1 text-[11px] text-slate-500">
              Quota is derived from persisted org-scoped incidents for the current month.
            </p>
          </div>
        </div>
      </section>

      <div className="grid gap-5 xl:grid-cols-2">
        <section className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Runtime &amp; Routing</h2>
          </div>
          <div className="space-y-4 p-5 text-sm">
            <div className="rounded-lg border border-slate-800 bg-ink-950/50 p-3">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                Connected LLM model
              </p>
              <p className="mt-1 break-all font-mono text-sm text-sky-200">{data.llm_model}</p>
              <p className="mt-1 text-xs text-slate-500">
                Fallback chain:{' '}
                {data.llm_fallback_models.length > 0 ? (
                  <span className="font-mono">{data.llm_fallback_models.join(' → ')}</span>
                ) : (
                  'none configured'
                )}
              </p>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="rounded-lg border border-slate-800 bg-ink-950/50 p-3">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                  Sandbox provider
                </p>
                <p className="mt-1">
                  <span className="rounded-md border border-emerald-400/40 bg-emerald-500/15 px-2 py-0.5 font-mono text-xs font-semibold text-emerald-200">
                    {data.sandbox_provider}
                  </span>
                </p>
                <p className="mt-1.5 text-xs text-slate-400">{sandboxLabel(data.sandbox_provider)}</p>
              </div>
              <div className="rounded-lg border border-slate-800 bg-ink-950/50 p-3">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                  Sandbox concurrency cap
                </p>
                <p className="mt-1 text-xl font-semibold tabular-nums text-slate-100">
                  {organization.max_concurrent_sandboxes}
                </p>
                <p className="mt-1 text-xs text-slate-500">Per-organization burst concurrency</p>
              </div>
            </div>
          </div>
        </section>

        <section className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Zero-Prompt Logging</h2>
            <span
              className={
                zeroPrompt
                  ? 'rounded-md border border-emerald-400/40 bg-emerald-500/15 px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider text-emerald-200'
                  : 'rounded-md border border-amber-400/40 bg-amber-500/15 px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider text-amber-200'
              }
            >
              {zeroPrompt ? 'Enabled' : 'Disabled'}
            </span>
          </div>
          <div className="space-y-4 p-5 text-sm">
            <p className="text-slate-300">
              {zeroPrompt
                ? 'Metadata-only tracing is ON: model, tokens, latency, USD cost and schema pass/fail are logged; zero prompt text or source code is sent to tracing or LLM message logging.'
                : 'Zero-prompt logging is disabled: secrets and PII are scrubbed before every LiteLLM call and Langfuse trace, while scrubbed prompt context still flows to the configured model provider.'}
            </p>
            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                role="switch"
                aria-checked={zeroPrompt}
                aria-label="Toggle zero-prompt logging"
                disabled={!canEdit || saving}
                onClick={() => void toggleZeroPromptLogging()}
                className={`relative inline-flex h-7 w-12 items-center rounded-full border transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-400/70 disabled:cursor-not-allowed disabled:opacity-50 ${
                  zeroPrompt
                    ? 'border-emerald-400/50 bg-emerald-500/30'
                    : 'border-slate-600 bg-slate-800'
                }`}
              >
                <span
                  className={`inline-block h-5 w-5 transform rounded-full bg-slate-100 transition-transform ${
                    zeroPrompt ? 'translate-x-6' : 'translate-x-1'
                  }`}
                />
              </button>
              <span className="text-xs text-slate-400">
                {saving ? (
                  'Saving…'
                ) : canEdit ? (
                  'Admins can toggle this org-wide setting.'
                ) : (
                  'Admin role required to change this setting.'
                )}
              </span>
            </div>
            {saveError ? (
              <div
                className="rounded-lg border border-rose-500/30 bg-rose-950/30 px-4 py-3 text-xs text-rose-200"
                role="alert"
              >
                {saveError}
              </div>
            ) : null}
            {savedNotice ? (
              <div
                className="rounded-lg border border-emerald-500/30 bg-emerald-950/25 px-4 py-3 text-xs text-emerald-200"
                role="status"
              >
                {savedNotice}
              </div>
            ) : null}
          </div>
        </section>
      </div>

      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Integrations &amp; Webhooks</h2>
            <p className="mt-1 text-xs text-slate-500">
              Configuration presence only. Raw secrets never leave the backend and are never
              returned to this page.
            </p>
          </div>
        </div>
        <div className="grid gap-3 p-5 sm:grid-cols-2 lg:grid-cols-3">
          {Object.entries(data.integrations).map(([key, status]) => (
            <div
              key={key}
              className="flex items-center justify-between gap-3 rounded-lg border border-slate-800 bg-ink-950/50 px-3 py-3"
            >
              <span className="text-sm font-medium text-slate-200">{integrationLabel(key)}</span>
              <span
                className={`rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider ${integrationBadgeClass(status)}`}
              >
                {status}
              </span>
            </div>
          ))}
        </div>
      </section>

      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Connected Repositories</h2>
            <p className="mt-1 text-xs text-slate-500">
              {data.repositories.length} repositor{data.repositories.length === 1 ? 'y' : 'ies'} in
              this organization
            </p>
          </div>
          <span className="rounded-md border border-slate-600/60 bg-slate-800/60 px-2 py-0.5 text-[11px] font-medium text-slate-300">
            {canEdit ? 'admin controls' : 'read-only'}
          </span>
        </div>
        <div className="space-y-5 p-5">
          <form
            onSubmit={(event) => void connectRepository(event)}
            className="rounded-lg border border-slate-800 bg-ink-950/50 p-4"
          >
            <div>
              <p className="mono-label text-slate-300">Connect repository</p>
              <p className="mt-1 text-xs text-slate-500">
                Admin-only onboarding. The worker only clones a repository during an active run.
              </p>
            </div>
            <div className="mt-4 grid gap-3 md:grid-cols-2 xl:grid-cols-6">
              <div className="md:col-span-2 xl:col-span-2">
                <label htmlFor="repo-full-name" className="label">
                  Repository (owner/repo)
                </label>
                <input
                  id="repo-full-name"
                  className="field"
                  type="text"
                  placeholder="acme/widgets"
                  autoComplete="off"
                  spellCheck={false}
                  value={repoFullName}
                  onChange={(event) => setRepoFullName(event.target.value)}
                  disabled={!canEdit || repoSubmitting}
                />
              </div>
              <div className="xl:col-span-1">
                <label htmlFor="repo-default-branch" className="label">
                  Default branch
                </label>
                <input
                  id="repo-default-branch"
                  className="field"
                  type="text"
                  placeholder="main"
                  autoComplete="off"
                  spellCheck={false}
                  value={repoBranch}
                  onChange={(event) => setRepoBranch(event.target.value)}
                  disabled={!canEdit || repoSubmitting}
                />
              </div>
              <div className="xl:col-span-1">
                <label htmlFor="repo-language" className="label">
                  Language
                </label>
                <select
                  id="repo-language"
                  className="field"
                  value={repoLanguage}
                  onChange={(event) => setRepoLanguage(event.target.value as Language)}
                  disabled={!canEdit || repoSubmitting}
                >
                  <option value="python">python</option>
                  <option value="node">node</option>
                  <option value="go">go</option>
                </select>
              </div>
              <div className="md:col-span-2 xl:col-span-2">
                <label htmlFor="repo-test-command" className="label">
                  Test command (optional)
                </label>
                <input
                  id="repo-test-command"
                  className="field"
                  type="text"
                  placeholder="pytest -q"
                  autoComplete="off"
                  spellCheck={false}
                  value={repoTestCommand}
                  onChange={(event) => setRepoTestCommand(event.target.value)}
                  disabled={!canEdit || repoSubmitting}
                />
              </div>
            </div>
            <div className="mt-4 flex flex-wrap items-center gap-3">
              <button
                type="submit"
                className="btn btn-primary"
                disabled={!canEdit || repoSubmitting || repoFullName.trim().length === 0}
              >
                {repoSubmitting ? 'Connecting…' : 'Connect repository'}
              </button>
              <span className="text-xs text-slate-500">
                {canEdit
                  ? 'Duplicates return HTTP 409; full_name is immutable after onboarding.'
                  : 'Admin role required to connect, toggle, or remove repositories.'}
              </span>
            </div>
            {repoError ? (
              <div
                className="mt-3 rounded-lg border border-rose-500/30 bg-rose-950/30 px-4 py-3 text-xs text-rose-200"
                role="alert"
              >
                {repoError}
              </div>
            ) : null}
            {repoNotice ? (
              <div
                className="mt-3 rounded-lg border border-emerald-500/30 bg-emerald-950/25 px-4 py-3 text-xs text-emerald-200"
                role="status"
              >
                {repoNotice}
              </div>
            ) : null}
          </form>

          {data.repositories.length === 0 ? (
            <p className="rounded-lg border border-dashed border-slate-700 px-4 py-6 text-center text-sm text-slate-400">
              No repositories connected yet. Connect the repository SentinelOS should investigate.
            </p>
          ) : (
            <div className="overflow-x-auto rounded-lg border border-slate-800">
              <table className="min-w-full divide-y divide-slate-800 text-left text-sm">
                <thead className="bg-ink-950/70 text-[11px] uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="px-3 py-2.5 font-semibold">Repository</th>
                    <th className="px-3 py-2.5 font-semibold">Branch</th>
                    <th className="px-3 py-2.5 font-semibold">Language</th>
                    <th className="px-3 py-2.5 font-semibold">Test command</th>
                    <th className="px-3 py-2.5 font-semibold">Active</th>
                    <th className="px-3 py-2.5 font-semibold">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {data.repositories.map((repo) => {
                    const busy = repoBusyId === repo.id;
                    return (
                      <tr key={repo.id}>
                        <td className="px-3 py-2.5 font-mono text-xs text-slate-200">
                          {repo.full_name}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-xs text-slate-300">
                          {repo.default_branch}
                        </td>
                        <td className="px-3 py-2.5 text-xs text-slate-300">{repo.language}</td>
                        <td className="px-3 py-2.5 font-mono text-xs text-slate-400">
                          {repo.test_command || '—'}
                        </td>
                        <td className="px-3 py-2.5">
                          <div className="flex items-center gap-2">
                            <button
                              type="button"
                              role="switch"
                              aria-checked={repo.active}
                              aria-label={`Toggle ${repo.full_name} active state`}
                              disabled={!canEdit || repoBusyId !== null}
                              onClick={() => void toggleRepository(repo)}
                              className={`relative inline-flex h-6 w-11 items-center rounded-full border transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-400/70 disabled:cursor-not-allowed disabled:opacity-50 ${
                                repo.active
                                  ? 'border-emerald-400/50 bg-emerald-500/30'
                                  : 'border-slate-600 bg-slate-800'
                              }`}
                            >
                              <span
                                className={`inline-block h-4 w-4 transform rounded-full bg-slate-100 transition-transform ${
                                  repo.active ? 'translate-x-5' : 'translate-x-1'
                                }`}
                              />
                            </button>
                            <span
                              className={`text-xs ${repo.active ? 'text-emerald-300' : 'text-slate-500'}`}
                            >
                              {busy ? 'updating…' : repo.active ? 'active' : 'inactive'}
                            </span>
                          </div>
                        </td>
                        <td className="px-3 py-2.5">
                          <button
                            type="button"
                            className="btn btn-danger py-1 text-xs"
                            disabled={!canEdit || repoBusyId !== null}
                            onClick={() => void removeRepository(repo)}
                          >
                            {busy ? 'Removing…' : 'Remove'}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>

      <section className="panel" aria-label="API keys">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">API Keys</h2>
            <p className="mt-1 text-xs text-slate-500">
              Org-scoped credentials for CI and automation. Plaintext keys are shown once at
              creation; only SHA-256 hashes are stored.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded-md border border-slate-700/80 bg-slate-900/50 px-2 py-0.5 font-mono text-[10px] text-slate-300">
              {apiKeys.filter((apiKey) => !apiKey.revoked_at).length} active
            </span>
            <button
              type="button"
              className="btn btn-ghost py-1 text-xs"
              disabled={!canEdit || apiKeysLoading}
              onClick={() => void loadApiKeys()}
            >
              {apiKeysLoading ? 'Refreshing…' : 'Refresh keys'}
            </button>
          </div>
        </div>
        <div className="space-y-4 p-5">
          {!canEdit ? (
            <p className="rounded-lg border border-dashed border-slate-700 px-4 py-6 text-center text-sm text-slate-400">
              Only organization admins can view, create, or revoke API keys.
            </p>
          ) : (
            <>
              <form
                onSubmit={(event) => void createApiKey(event)}
                className="rounded-lg border border-slate-800 bg-ink-950/50 p-4"
              >
                <div>
                  <p className="mono-label text-slate-300">Create API key</p>
                  <p className="mt-1 text-xs text-slate-500">
                    Admin-only. The secret is returned once and never logged or stored in
                    plaintext.
                  </p>
                </div>
                <div className="mt-4 grid gap-3 md:grid-cols-[minmax(0,1fr)_180px_auto] md:items-end">
                  <div>
                    <label htmlFor="api-key-name" className="label">
                      Key name
                    </label>
                    <input
                      id="api-key-name"
                      className="field"
                      type="text"
                      maxLength={120}
                      placeholder="ci-runner"
                      autoComplete="off"
                      spellCheck={false}
                      value={newKeyName}
                      onChange={(event) => setNewKeyName(event.target.value)}
                      disabled={creatingKey}
                    />
                  </div>
                  <div>
                    <label htmlFor="api-key-role" className="label">
                      Role
                    </label>
                    <select
                      id="api-key-role"
                      className="field"
                      value={newKeyRole}
                      onChange={(event) => setNewKeyRole(event.target.value as Role)}
                      disabled={creatingKey}
                    >
                      <option value="viewer">viewer</option>
                      <option value="approver">approver</option>
                      <option value="admin">admin</option>
                    </select>
                  </div>
                  <button
                    type="submit"
                    className="btn btn-primary"
                    disabled={creatingKey || newKeyName.trim().length === 0}
                  >
                    {creatingKey ? 'Creating…' : 'Create API key'}
                  </button>
                </div>
              </form>

              {createdKey ? (
                <div
                  className="rounded-lg border border-amber-400/40 bg-amber-950/25 p-4"
                  role="alert"
                >
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 flex-1">
                      <p className="font-mono text-[11px] font-semibold uppercase tracking-wider text-amber-200">
                        Copy this key now — it won't be shown again.
                      </p>
                      <code className="mt-2 block break-all rounded-md border border-amber-400/30 bg-ink-950/60 px-3 py-2 font-mono text-xs text-amber-100">
                        {createdKey.apiKey}
                      </code>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        className="btn btn-primary py-1.5 text-xs"
                        onClick={() => void copyCreatedKey()}
                      >
                        Copy key
                      </button>
                      <button
                        type="button"
                        className="btn btn-ghost py-1.5 text-xs"
                        onClick={dismissCreatedKey}
                      >
                        Dismiss
                      </button>
                    </div>
                  </div>
                </div>
              ) : null}

              {apiKeysError ? (
                <div
                  className="rounded-lg border border-rose-500/30 bg-rose-950/30 px-4 py-3 text-xs text-rose-200"
                  role="alert"
                >
                  {apiKeysError}
                </div>
              ) : null}
              {keyNotice ? (
                <div
                  className="rounded-lg border border-emerald-500/30 bg-emerald-950/25 px-4 py-3 text-xs text-emerald-200"
                  role="status"
                >
                  {keyNotice}
                </div>
              ) : null}

              {apiKeysLoading && apiKeys.length === 0 ? (
                <p className="text-sm text-slate-400">Loading API keys…</p>
              ) : apiKeys.length === 0 ? (
                <p className="rounded-lg border border-dashed border-slate-700 px-4 py-6 text-center text-sm text-slate-400">
                  No API keys yet. Create one above for CI or automation access.
                </p>
              ) : (
                <div className="overflow-x-auto rounded-lg border border-slate-800">
                  <table className="min-w-full divide-y divide-slate-800 text-left text-sm">
                    <thead className="bg-ink-950/70 text-[11px] uppercase tracking-wider text-slate-400">
                      <tr>
                        <th className="px-3 py-2.5 font-semibold">Name</th>
                        <th className="px-3 py-2.5 font-semibold">Prefix</th>
                        <th className="px-3 py-2.5 font-semibold">Role</th>
                        <th className="px-3 py-2.5 font-semibold">Created</th>
                        <th className="px-3 py-2.5 font-semibold">Last used</th>
                        <th className="px-3 py-2.5 font-semibold">Status</th>
                        <th className="px-3 py-2.5 font-semibold">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {apiKeys.map((apiKey) => {
                        const revoked = Boolean(apiKey.revoked_at);
                        const busy = revokingKeyId === apiKey.id;
                        return (
                          <tr key={apiKey.id}>
                            <td className="px-3 py-2.5 text-xs font-medium text-slate-200">
                              {apiKey.name}
                            </td>
                            <td className="px-3 py-2.5 font-mono text-xs text-slate-300">
                              {apiKey.prefix}
                            </td>
                            <td className="px-3 py-2.5 text-xs text-slate-300">
                              {apiKey.role}
                            </td>
                            <td className="px-3 py-2.5 text-xs text-slate-400">
                              {formatDateTime(apiKey.created_at)}
                            </td>
                            <td className="px-3 py-2.5 text-xs text-slate-400">
                              {apiKey.last_used_at
                                ? formatDateTime(apiKey.last_used_at)
                                : 'Never'}
                            </td>
                            <td className="px-3 py-2.5 text-xs">
                              <span
                                className={`rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider ${
                                  revoked
                                    ? 'border-rose-400/40 bg-rose-500/15 text-rose-200'
                                    : 'border-emerald-400/40 bg-emerald-500/15 text-emerald-200'
                                }`}
                              >
                                {revoked ? 'Revoked' : 'Active'}
                              </span>
                            </td>
                            <td className="px-3 py-2.5">
                              <button
                                type="button"
                                className="btn btn-danger py-1 text-xs"
                                disabled={revoked || revokingKeyId !== null}
                                onClick={() => void revokeApiKey(apiKey)}
                              >
                                {busy ? 'Revoking…' : revoked ? 'Revoked' : 'Revoke'}
                              </button>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          )}
        </div>
      </section>
    </div>
  );
}
