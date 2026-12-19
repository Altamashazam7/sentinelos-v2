import { createClient, type Session, type SupabaseClient } from '@supabase/supabase-js';

const rawSupabaseUrl = (import.meta.env.VITE_SUPABASE_URL ?? '').trim();
const rawSupabaseAnonKey = (import.meta.env.VITE_SUPABASE_ANON_KEY ?? '').trim();

const validSupabaseUrl =
  rawSupabaseUrl.length > 0 && /^https?:\/\//i.test(rawSupabaseUrl)
    ? rawSupabaseUrl.replace(/\/+$/, '')
    : '';

export interface SupabaseConfigStatus {
  configured: boolean;
  hasUrl: boolean;
  hasAnonKey: boolean;
  missingKeys: string[];
}

export const supabaseConfig: SupabaseConfigStatus = {
  configured: Boolean(validSupabaseUrl && rawSupabaseAnonKey),
  hasUrl: Boolean(validSupabaseUrl),
  hasAnonKey: Boolean(rawSupabaseAnonKey),
  missingKeys: [
    ...(validSupabaseUrl ? [] : ['VITE_SUPABASE_URL']),
    ...(rawSupabaseAnonKey ? [] : ['VITE_SUPABASE_ANON_KEY']),
  ],
};

/**
 * Browser Supabase client using only the public project URL and anon key.
 * Created lazily at module load only when both public env vars are valid.
 */
export const supabase: SupabaseClient | null = supabaseConfig.configured
  ? createClient(validSupabaseUrl, rawSupabaseAnonKey, {
      auth: {
        persistSession: true,
        autoRefreshToken: true,
        detectSessionInUrl: true,
        flowType: 'pkce',
      },
    })
  : null;

export interface AuthActionResult {
  ok: boolean;
  message?: string;
}

function errorMessage(error: unknown): string {
  if (error instanceof Error && error.message) {
    return error.message;
  }
  return 'Authentication request failed';
}

export async function signInWithGitHub(): Promise<AuthActionResult> {
  if (!supabase) {
    return {
      ok: false,
      message:
        'GitHub OAuth is not configured. Set VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY, or use local dev mode.',
    };
  }
  try {
    const { error } = await supabase.auth.signInWithOAuth({
      provider: 'github',
      options: {
        redirectTo: window.location.origin,
      },
    });
    if (error) {
      return { ok: false, message: error.message };
    }
    return { ok: true };
  } catch (error) {
    return { ok: false, message: errorMessage(error) };
  }
}

export async function signOut(): Promise<void> {
  if (!supabase) {
    return;
  }
  try {
    await supabase.auth.signOut();
  } catch {
    // A failed sign-out must never blank the dashboard.
  }
}

export async function getSession(): Promise<Session | null> {
  if (!supabase) {
    return null;
  }
  try {
    const { data, error } = await supabase.auth.getSession();
    if (error) {
      return null;
    }
    return data.session;
  } catch {
    return null;
  }
}

export async function getAccessToken(): Promise<string | null> {
  const session = await getSession();
  return session?.access_token ?? null;
}

export async function getCurrentUserEmail(): Promise<string | null> {
  const session = await getSession();
  if (!session) {
    return null;
  }
  const email = session.user.email;
  return typeof email === 'string' && email.trim() ? email.trim() : null;
}

export function subscribeToAuth(onChange: (session: Session | null) => void): () => void {
  if (!supabase) {
    onChange(null);
    return () => undefined;
  }
  let active = true;
  void supabase.auth
    .getSession()
    .then(({ data }) => {
      if (active) {
        onChange(data.session);
      }
    })
    .catch(() => {
      if (active) {
        onChange(null);
      }
    });
  const {
    data: { subscription },
  } = supabase.auth.onAuthStateChange((_event, session) => {
    if (active) {
      onChange(session);
    }
  });
  return () => {
    active = false;
    subscription.unsubscribe();
  };
}

// ---------------------------------------------------------------------------
// Local dev API key (stored only in this browser, never committed or bundled)
// ---------------------------------------------------------------------------
const LOCAL_API_KEY_STORAGE = 'sentinelos.local_api_key';

export function getLocalApiKey(): string {
  try {
    return window.localStorage.getItem(LOCAL_API_KEY_STORAGE)?.trim() ?? '';
  } catch {
    return '';
  }
}

export function setLocalApiKey(value: string): void {
  try {
    const trimmed = value.trim();
    if (trimmed) {
      window.localStorage.setItem(LOCAL_API_KEY_STORAGE, trimmed);
    } else {
      window.localStorage.removeItem(LOCAL_API_KEY_STORAGE);
    }
  } catch {
    // Storage can be unavailable in hardened browsers; local mode simply stays off.
  }
}
