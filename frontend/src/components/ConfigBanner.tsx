import { useState, type FormEvent } from 'react';
import { API_BASE_URL, API_URL_CONFIGURED } from '../api/client';
import { getLocalApiKey, setLocalApiKey, supabaseConfig } from '../lib/supabase';

export function ConfigBanner() {
  const [keyInput, setKeyInput] = useState('');
  const [hasStoredKey, setHasStoredKey] = useState(() => Boolean(getLocalApiKey()));
  const [savedNotice, setSavedNotice] = useState(false);

  const missing: string[] = [];
  if (!API_URL_CONFIGURED) {
    missing.push(`VITE_API_URL (using default ${API_BASE_URL})`);
  }
  if (!supabaseConfig.hasUrl) {
    missing.push('VITE_SUPABASE_URL');
  }
  if (!supabaseConfig.hasAnonKey) {
    missing.push('VITE_SUPABASE_ANON_KEY');
  }
  const unconfigured = missing.length > 0;

  function saveKey(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = keyInput.trim();
    if (!trimmed) {
      return;
    }
    setLocalApiKey(trimmed);
    setKeyInput('');
    setHasStoredKey(true);
    setSavedNotice(true);
  }

  function clearKey() {
    setLocalApiKey('');
    setHasStoredKey(false);
    setSavedNotice(false);
  }

  if (!unconfigured && !hasStoredKey) {
    return null;
  }

  return (
    <div
      className={
        unconfigured
          ? 'border-b border-amber-500/30 bg-amber-950/40'
          : 'border-b border-slate-700/70 bg-slate-900/60'
      }
      role="status"
    >
      <div className="mx-auto max-w-7xl px-4 py-3 sm:px-6 lg:px-8">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={
                  unconfigured
                    ? 'rounded-md border border-amber-400/40 bg-amber-500/15 px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider text-amber-200'
                    : 'rounded-md border border-sky-400/40 bg-sky-500/15 px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider text-sky-200'
                }
              >
                Local / config mode
              </span>
              {unconfigured ? (
                <p className="text-sm text-amber-100">
                  Running without full Supabase OAuth configuration — the dashboard still works and
                  never crashes. Copy <code className="font-mono text-amber-200">.env.example</code>{' '}
                  to <code className="font-mono text-amber-200">.env</code> to enable GitHub login.
                </p>
              ) : (
                <p className="text-sm text-slate-200">
                  A local dev API key is stored in this browser and is sent as{' '}
                  <code className="font-mono text-slate-100">X-API-Key</code> only when there is no
                  Supabase session.
                </p>
              )}
            </div>
            {unconfigured ? (
              <p className="mt-1.5 text-xs text-amber-200/80">
                Missing optional env vars: <span className="font-mono">{missing.join(', ')}</span>.
                API base: <span className="font-mono">{API_BASE_URL}</span>.
              </p>
            ) : null}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {hasStoredKey ? (
              <button type="button" className="btn btn-ghost text-xs" onClick={clearKey}>
                Clear local API key
              </button>
            ) : (
              <form className="flex items-center gap-2" onSubmit={saveKey}>
                <label htmlFor="local-api-key" className="sr-only">
                  Local dev API key
                </label>
                <input
                  id="local-api-key"
                  type="password"
                  autoComplete="off"
                  className="field w-52 py-1.5 text-xs"
                  placeholder="Local dev API key (optional)"
                  value={keyInput}
                  onChange={(event) => setKeyInput(event.target.value)}
                />
                <button
                  type="submit"
                  className="btn btn-ghost py-1.5 text-xs"
                  disabled={!keyInput.trim()}
                >
                  Save key
                </button>
              </form>
            )}
            {savedNotice && hasStoredKey ? (
              <span className="text-xs text-emerald-300">Saved locally</span>
            ) : null}
          </div>
        </div>
      </div>
    </div>
  );
}
