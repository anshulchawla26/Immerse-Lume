import { createClient, AuthChangeEvent, Session, SupabaseClient } from '@supabase/supabase-js';

export interface PublicSupabaseConfig {
  configured: boolean;
  supabaseUrl: string | null;
  supabaseAnonKey: string | null;
  useServerRecovery: boolean;
  source?: 'vite_env' | 'public_config_api';
  urlWasNormalized?: boolean;
  configIssue?: string | null;
}

export class SupabaseConfigError extends Error {
  code: string;
  status?: number;
  contentType?: string | null;

  constructor(
    message: string,
    options: { code: string; status?: number; contentType?: string | null }
  ) {
    super(message);
    this.name = 'SupabaseConfigError';
    this.code = options.code;
    this.status = options.status;
    this.contentType = options.contentType;
  }
}

function sanitizeMimeType(raw?: string | null): string | null {
  if (!raw || typeof raw !== 'string') return null;
  return raw.split(';')[0].trim().toLowerCase().slice(0, 64) || null;
}

/**
 * Memory-only storage adapter so Supabase Auth NEVER writes recovery or access
 * tokens into localStorage or sessionStorage.
 */
function createMemoryStorage() {
  const store = new Map<string, string>();
  return {
    getItem: (key: string) => store.get(key) ?? null,
    setItem: (key: string, value: string) => {
      store.set(key, value);
    },
    removeItem: (key: string) => {
      store.delete(key);
    }
  };
}

/**
 * Rejects Supabase secret / service_role keys so only publishable/anon keys
 * are ever initialized in the browser.
 */
export function isSafeBrowserAnonKey(key?: string | null): boolean {
  if (!key || typeof key !== 'string') return false;
  const trimmed = key.trim();
  if (!trimmed) return false;
  if (trimmed.startsWith('sb_secret_')) return false;
  if (trimmed.startsWith('sb_publishable_')) return true;

  const parts = trimmed.split('.');
  if (parts.length === 3) {
    try {
      const base64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
      const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
      const payload = JSON.parse(atob(padded));
      if (payload?.role === 'service_role') return false;
      return payload?.role === 'anon' || !payload?.role;
    } catch {
      return false;
    }
  }

  return false;
}

function normalizeBrowserSupabaseUrl(raw?: string | null): { url: string | null; strippedSubpath: boolean } {
  if (!raw || typeof raw !== 'string') return { url: null, strippedSubpath: false };
  const cleaned = raw.trim().replace(/^['"]+|['"]+$/g, '');
  if (!cleaned) return { url: null, strippedSubpath: false };
  try {
    const parsed = new URL(cleaned);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return { url: null, strippedSubpath: false };
    }
    const rawPath = parsed.pathname.replace(/\/+$/, '');
    const strippedPath = rawPath.replace(/\/(rest|auth|storage|realtime|graphql|functions)\/v1$/i, '');
    return {
      url: parsed.origin + strippedPath,
      strippedSubpath: strippedPath !== rawPath
    };
  } catch {
    return { url: null, strippedSubpath: false };
  }
}

/**
 * Synchronously reads safe public Supabase config from Vite build-time env vars.
 */
export function getSyncViteSupabaseConfig(): PublicSupabaseConfig | null {
  const env = (import.meta as any).env || {};
  const normalized =
    typeof env.VITE_SUPABASE_URL === 'string'
      ? normalizeBrowserSupabaseUrl(env.VITE_SUPABASE_URL)
      : { url: null, strippedSubpath: false };
  const viteAnon =
    typeof env.VITE_SUPABASE_ANON_KEY === 'string' ? env.VITE_SUPABASE_ANON_KEY.trim() : '';

  if (normalized.url && isSafeBrowserAnonKey(viteAnon)) {
    return {
      configured: true,
      supabaseUrl: normalized.url,
      supabaseAnonKey: viteAnon,
      useServerRecovery: false,
      source: 'vite_env',
      urlWasNormalized: normalized.strippedSubpath,
      configIssue: null
    };
  }
  return null;
}

let cachedConfigPromise: Promise<PublicSupabaseConfig> | null = null;

/**
 * Resolves safe public Supabase configuration from Vite env vars or the
 * backend `/api/auth/public-config` endpoint (never exposes service_role keys).
 */
export async function resolvePublicSupabaseConfig(): Promise<PublicSupabaseConfig> {
  const syncCfg = getSyncViteSupabaseConfig();
  if (syncCfg) return syncCfg;

  if (!cachedConfigPromise) {
    cachedConfigPromise = (async () => {
      const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
      const timer = controller ? setTimeout(() => controller.abort(), 8000) : null;

      let res: Response;
      try {
        res = await fetch('/api/auth/public-config', {
          cache: 'no-store',
          headers: { Accept: 'application/json' },
          ...(controller ? { signal: controller.signal } : {})
        });
      } catch (err: any) {
        const name = String(err?.name || '');
        const msg = String(err?.message || '').toLowerCase();
        if (name === 'AbortError' || msg.includes('abort') || msg.includes('timeout')) {
          throw new SupabaseConfigError(
            'Timed out while loading authentication service configuration.',
            { code: 'timeout' }
          );
        }
        throw new SupabaseConfigError(
          'Unable to reach the authentication configuration endpoint.',
          { code: 'network' }
        );
      } finally {
        if (timer) clearTimeout(timer);
      }

      const contentType = sanitizeMimeType(res.headers?.get?.('content-type'));

      if (!res.ok) {
        throw new SupabaseConfigError(
          `Authentication configuration endpoint returned HTTP ${res.status}.`,
          { code: `http_${res.status}`, status: res.status, contentType }
        );
      }

      let rawBody: string;
      try {
        rawBody = await res.text();
      } catch {
        throw new SupabaseConfigError(
          'Failed to read authentication configuration response.',
          { code: 'read_failed', status: res.status, contentType }
        );
      }

      const trimmedBody = rawBody.trim();
      const looksLikeHtml =
        contentType === 'text/html' || /^<!doctype|^<html/i.test(trimmedBody);

      if (looksLikeHtml) {
        throw new SupabaseConfigError(
          'The authentication configuration endpoint returned an HTML page instead of JSON.',
          { code: 'non_json_html', status: res.status, contentType }
        );
      }

      let data: any;
      try {
        data = trimmedBody ? JSON.parse(trimmedBody) : null;
      } catch {
        throw new SupabaseConfigError(
          'The authentication configuration endpoint returned invalid JSON.',
          { code: 'non_json_response', status: res.status, contentType }
        );
      }

      if (!data || typeof data !== 'object' || Array.isArray(data)) {
        throw new SupabaseConfigError(
          'The authentication configuration endpoint returned an unexpected payload.',
          { code: 'invalid_payload', status: res.status, contentType }
        );
      }

      const safeAnon = isSafeBrowserAnonKey(data?.supabaseAnonKey) ? data.supabaseAnonKey : null;
      const normalized = normalizeBrowserSupabaseUrl(data?.supabaseUrl);
      const resolved: PublicSupabaseConfig = {
        configured: Boolean(data?.configured),
        supabaseUrl: normalized.url,
        supabaseAnonKey: safeAnon,
        useServerRecovery: Boolean(data?.useServerRecovery) || !safeAnon,
        source: 'public_config_api' as const,
        urlWasNormalized: Boolean(data?.urlWasNormalized) || normalized.strippedSubpath,
        configIssue: typeof data?.configIssue === 'string' ? data.configIssue : null
      };
      if (!resolved.configured || !resolved.supabaseUrl) {
        cachedConfigPromise = null;
      }
      return resolved;
    })().catch((err) => {
      cachedConfigPromise = null;
      throw err;
    });
  }

  return cachedConfigPromise;
}

/**
 * Creates a strictly in-memory Supabase Auth client (no localStorage/sessionStorage persistence).
 */
export function createInMemorySupabaseClient(
  url: string,
  anonKey: string,
  options?: { detectSessionInUrl?: boolean }
): SupabaseClient {
  return createClient(url, anonKey, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
      detectSessionInUrl: Boolean(options?.detectSessionInUrl),
      storage: createMemoryStorage()
    }
  });
}

let sharedListenerClient: SupabaseClient | null = null;

/**
 * Returns the shared in-memory browser Supabase Auth client when safe public
 * credentials are available. Never creates a client with secret keys.
 */
export async function getSharedBrowserSupabaseClient(): Promise<SupabaseClient | null> {
  if (sharedListenerClient) return sharedListenerClient;

  try {
    const config = await resolvePublicSupabaseConfig();
    if (!config.configured || !config.supabaseUrl || !config.supabaseAnonKey || config.useServerRecovery) {
      return null;
    }
    sharedListenerClient = createInMemorySupabaseClient(config.supabaseUrl, config.supabaseAnonKey, {
      detectSessionInUrl: false
    });
    return sharedListenerClient;
  } catch {
    return null;
  }
}

export interface PasswordRecoveryEventPayload {
  client: SupabaseClient;
  session: Session;
}

/**
 * Subscribes to Supabase Auth `onAuthStateChange` events and invokes `onRecovery`
 * whenever a `PASSWORD_RECOVERY` event is emitted.
 *
 * Uses the shared in-memory client (never stores tokens in localStorage/sessionStorage).
 */
export function subscribeToPasswordRecovery(
  onRecovery: (payload: PasswordRecoveryEventPayload) => void
): () => void {
  let active = true;
  let unsubscribe: (() => void) | null = null;

  getSharedBrowserSupabaseClient().then((client) => {
    if (!active || !client) return;

    const { data } = client.auth.onAuthStateChange(
      (event: AuthChangeEvent, session: Session | null) => {
        if (!active) return;
        if (event === 'PASSWORD_RECOVERY' && session?.access_token) {
          onRecovery({ client, session });
        }
      }
    );

    unsubscribe = () => {
      try {
        data.subscription.unsubscribe();
      } catch {
        // Ignore unsubscribe errors on teardown
      }
    };
  });

  return () => {
    active = false;
    if (unsubscribe) unsubscribe();
  };
}
