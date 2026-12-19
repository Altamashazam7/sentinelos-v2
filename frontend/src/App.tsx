import { useEffect, useState, type MouseEvent } from 'react';
import type { Session } from '@supabase/supabase-js';
import { ConfigBanner } from './components/ConfigBanner';
import { navigate } from './lib/router';
import {
  signInWithGitHub,
  signOut,
  subscribeToAuth,
  supabaseConfig,
} from './lib/supabase';
import { DashboardPage } from './pages/Dashboard';
import { IncidentDetailPage } from './pages/IncidentDetail';
import { SettingsPage } from './pages/Settings';

type Route =
  | { name: 'dashboard' }
  | { name: 'settings' }
  | { name: 'incident'; id: string }
  | { name: 'not_found'; path: string };

function parseRoute(pathname: string): Route {
  const normalized = pathname.replace(/\/+$/, '') || '/';
  if (normalized === '/') {
    return { name: 'dashboard' };
  }
  if (normalized === '/settings') {
    return { name: 'settings' };
  }
  const match = /^\/incidents\/([^/]+)$/.exec(normalized);
  if (match) {
    return { name: 'incident', id: decodeURIComponent(match[1]) };
  }
  return { name: 'not_found', path: normalized };
}

function isPlainLeftClick(event: MouseEvent<HTMLAnchorElement>): boolean {
  return !(event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0);
}

export function App() {
  const [route, setRoute] = useState<Route>(() => parseRoute(window.location.pathname));
  const [session, setSession] = useState<Session | null>(null);
  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  useEffect(() => {
    const onPopState = () => setRoute(parseRoute(window.location.pathname));
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    return subscribeToAuth((nextSession) => {
      setSession(nextSession);
    });
  }, []);

  useEffect(() => {
    switch (route.name) {
      case 'dashboard':
        document.title = 'Dashboard · SentinelOS';
        break;
      case 'settings':
        document.title = 'Settings · SentinelOS';
        break;
      case 'incident':
        document.title = 'Incident · SentinelOS';
        break;
      default:
        document.title = 'Not found · SentinelOS';
    }
  }, [route]);

  async function handleSignIn() {
    setAuthBusy(true);
    setAuthError(null);
    const result = await signInWithGitHub();
    if (!result.ok) {
      setAuthError(result.message ?? 'GitHub sign-in failed');
      setAuthBusy(false);
    }
  }

  async function handleSignOut() {
    setAuthBusy(true);
    setAuthError(null);
    await signOut();
    setAuthBusy(false);
  }

  function handleLink(event: MouseEvent<HTMLAnchorElement>, to: string) {
    if (!isPlainLeftClick(event)) {
      return;
    }
    event.preventDefault();
    navigate(to);
  }

  const userEmail = session?.user.email ?? (session ? 'GitHub user' : null);
  const isLocalMode = !supabaseConfig.configured;

  return (
    <div className="flex min-h-screen flex-col">
      <header className="sticky top-0 z-40 border-b border-slate-800/70 bg-ink-950/80 backdrop-blur-xl">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6 lg:px-8">
          <div className="flex items-center gap-5">
            <a
              href="/"
              className="flex items-center gap-2.5 text-slate-50"
              onClick={(event) => handleLink(event, '/')}
            >
              <span className="brand-mark">S</span>
              <span className="flex flex-col leading-none">
                <span className="text-sm font-semibold uppercase tracking-[0.22em]">SentinelOS</span>
                <span className="mt-1 font-mono text-[9px] uppercase tracking-[0.16em] text-slate-500">
                  Reliability Command Center
                </span>
              </span>
            </a>
            <nav className="flex items-center gap-1" aria-label="Primary">
              <a
                href="/"
                onClick={(event) => handleLink(event, '/')}
                aria-current={route.name === 'dashboard' ? 'page' : undefined}
                className={`rounded-lg border px-3 py-1.5 font-mono text-[11px] font-semibold uppercase tracking-[0.12em] transition-colors ${
                  route.name === 'dashboard'
                    ? 'border-sky-400/30 bg-sky-500/10 text-sky-100 shadow-glow-sky'
                    : 'border-transparent text-slate-400 hover:border-slate-700/70 hover:bg-slate-900/60 hover:text-slate-100'
                }`}
              >
                Dashboard
              </a>
              <a
                href="/settings"
                onClick={(event) => handleLink(event, '/settings')}
                aria-current={route.name === 'settings' ? 'page' : undefined}
                className={`rounded-lg border px-3 py-1.5 font-mono text-[11px] font-semibold uppercase tracking-[0.12em] transition-colors ${
                  route.name === 'settings'
                    ? 'border-sky-400/30 bg-sky-500/10 text-sky-100 shadow-glow-sky'
                    : 'border-transparent text-slate-400 hover:border-slate-700/70 hover:bg-slate-900/60 hover:text-slate-100'
                }`}
              >
                Settings
              </a>
            </nav>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {isLocalMode ? (
              <span className="rounded-md border border-amber-400/40 bg-amber-500/15 px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider text-amber-200">
                Local mode
              </span>
            ) : null}
            {session ? (
              <>
                <span className="max-w-[14rem] truncate text-xs text-slate-300" title={userEmail ?? ''}>
                  {userEmail}
                </span>
                <button
                  type="button"
                  className="btn btn-ghost py-1.5 text-xs"
                  onClick={() => void handleSignOut()}
                  disabled={authBusy}
                >
                  Sign out
                </button>
              </>
            ) : supabaseConfig.configured ? (
              <button
                type="button"
                className="btn btn-primary py-1.5 text-xs"
                onClick={() => void handleSignIn()}
                disabled={authBusy}
              >
                {authBusy ? 'Redirecting…' : 'Sign in with GitHub'}
              </button>
            ) : null}
          </div>
        </div>
        {authError ? (
          <div className="border-t border-rose-500/20 bg-rose-950/30 px-4 py-2 text-xs text-rose-200 sm:px-6 lg:px-8">
            {authError}
          </div>
        ) : null}
      </header>

      <ConfigBanner />

      <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6 lg:px-8">
        {route.name === 'dashboard' ? <DashboardPage /> : null}
        {route.name === 'settings' ? <SettingsPage /> : null}
        {route.name === 'incident' ? <IncidentDetailPage incidentId={route.id} /> : null}
        {route.name === 'not_found' ? (
          <div className="panel mx-auto max-w-xl p-8 text-center">
            <p className="text-xs font-semibold uppercase tracking-[0.2em] text-slate-500">
              404
            </p>
            <h1 className="mt-2 text-xl font-semibold text-slate-100">Page not found</h1>
            <p className="mt-2 break-words text-sm text-slate-400">
              No dashboard route matches <code className="font-mono">{route.path}</code>.
            </p>
            <a
              href="/"
              className="btn btn-primary mt-5"
              onClick={(event) => handleLink(event, '/')}
            >
              Return to dashboard
            </a>
          </div>
        ) : null}
      </main>

      <footer className="border-t border-slate-800/70 px-4 py-4 text-center font-mono text-[10px] uppercase tracking-[0.12em] text-slate-600 sm:px-6 lg:px-8">
        SentinelOS · investigation is read-only · patches are sandbox-verified and
        approval-gated · PRs are never auto-merged
      </footer>
    </div>
  );
}
