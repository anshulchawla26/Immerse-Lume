import { AuthChangeEvent, Session, SupabaseClient } from '@supabase/supabase-js';
import {
  PublicSupabaseConfig,
  createInMemorySupabaseClient,
  resolvePublicSupabaseConfig
} from './supabaseClient';

export const PASSWORD_RESET_PATHS = ['/reset-password', '/admin/reset-password', '/update-password'];

export function isPasswordResetPath(pathname: string): boolean {
  const normalized = (pathname || '/').replace(/\/+$/, '') || '/';
  return PASSWORD_RESET_PATHS.includes(normalized);
}

export interface RecoveryCallbackParams {
  kind: 'tokens' | 'token_hash' | 'code' | 'error' | 'empty';
  accessToken?: string;
  refreshToken?: string;
  tokenHash?: string;
  code?: string;
  errorCode?: string;
  errorDescription?: string;
}

export interface PasswordValidationResult {
  valid: boolean;
  checks: {
    minLength: boolean;
    maxLength: boolean;
    hasUpper: boolean;
    hasLower: boolean;
    hasNumber: boolean;
    matches: boolean;
  };
  error?: string;
}

export interface RecoverySessionHandle {
  mode: 'client' | 'server';
  maskedEmail?: string;
  eventReceived?: 'PASSWORD_RECOVERY' | 'SESSION_VERIFIED';
  clear: () => void;
  updatePassword: (newPassword: string) => Promise<{ ok: true } | { ok: false; message: string }>;
}

const KNOWN_AUTH_ERROR_CODES = new Set([
  'otp_expired',
  'otp_disabled',
  'expired_token',
  'invalid_token',
  'bad_jwt',
  'flow_state_expired',
  'flow_state_not_found',
  'access_denied',
  'validation_failed',
  'unauthorized_client'
]);

/**
 * In-memory cache for the initial page-load recovery callback so React StrictMode
 * double-invocations or repeated checks never lose parameters after scrubbing the URL.
 * Never persisted to localStorage / sessionStorage.
 */
let cachedRecoveryParams: RecoveryCallbackParams | null = null;
let hasEvaluatedInitialUrl = false;

export function clearCachedRecoveryParams(): void {
  cachedRecoveryParams = null;
}

/**
 * Parses hash fragments safely, including standard `#key=value`, `#?key=value`,
 * and double-hash formats like `/#/reset-password#access_token=...`.
 */
function parseHashParams(rawHashValue: string): URLSearchParams {
  const cleaned = (rawHashValue || '').replace(/^#/, '');
  if (!cleaned) return new URLSearchParams();

  // If multiple '#' segments exist, prefer the segment containing auth key-value pairs
  const segments = cleaned.split('#');
  const candidate =
    [...segments].reverse().find((seg) => seg.includes('=')) || cleaned;

  const normalized = candidate.startsWith('?')
    ? candidate.slice(1)
    : candidate.includes('?') && candidate.indexOf('?') < candidate.indexOf('=')
    ? candidate.slice(candidate.indexOf('?') + 1)
    : candidate;

  return normalized.includes('=') ? new URLSearchParams(normalized) : new URLSearchParams();
}

/**
 * Parses Supabase password recovery callback parameters from the current URL
 * (hash fragment or query string) and immediately scrubs sensitive tokens
 * from browser history / address bar via history.replaceState.
 *
 * Tokens are NEVER logged or persisted to localStorage / sessionStorage.
 */
export function extractAndScrubRecoveryParams(forceRefresh = false): RecoveryCallbackParams | null {
  if (!forceRefresh && hasEvaluatedInitialUrl && cachedRecoveryParams !== null) {
    return cachedRecoveryParams;
  }

  try {
    const pathname = window.location.pathname || '/';
    const onResetPath = isPasswordResetPath(pathname);

    const hashParams = parseHashParams(window.location.hash || '');
    const searchParams = new URLSearchParams(window.location.search || '');

    const type = (hashParams.get('type') || searchParams.get('type') || '').toLowerCase();
    const accessToken = hashParams.get('access_token') || searchParams.get('access_token') || '';
    const refreshToken = hashParams.get('refresh_token') || searchParams.get('refresh_token') || '';
    const tokenHash =
      searchParams.get('token_hash') ||
      hashParams.get('token_hash') ||
      (type === 'recovery' ? searchParams.get('token') || hashParams.get('token') || '' : '');
    const code = searchParams.get('code') || hashParams.get('code') || '';

    const error = (hashParams.get('error') || searchParams.get('error') || '').toLowerCase();
    const errorCode = (hashParams.get('error_code') || searchParams.get('error_code') || '').toLowerCase();
    const errorDescription = hashParams.get('error_description') || searchParams.get('error_description') || '';

    const isRecoveryError =
      Boolean(error || errorCode) &&
      (type === 'recovery' ||
        onResetPath ||
        KNOWN_AUTH_ERROR_CODES.has(errorCode) ||
        (error === 'access_denied' && /link|otp|token|expired|invalid|recovery/i.test(errorDescription)));

    const scrubUrl = () => {
      try {
        window.history.replaceState({}, '', '/reset-password');
      } catch {
        // Ignore history API restrictions
      }
    };

    hasEvaluatedInitialUrl = true;

    if (isRecoveryError) {
      const parsed: RecoveryCallbackParams = {
        kind: 'error',
        errorCode: errorCode || error,
        errorDescription
      };
      cachedRecoveryParams = parsed;
      scrubUrl();
      return parsed;
    }

    const isTokenRecovery =
      Boolean(accessToken) &&
      (type === 'recovery' || (onResetPath && !type) || (!type && Boolean(refreshToken)));

    if (isTokenRecovery) {
      const parsed: RecoveryCallbackParams = {
        kind: 'tokens',
        accessToken,
        refreshToken: refreshToken || undefined
      };
      cachedRecoveryParams = parsed;
      scrubUrl();
      return parsed;
    }

    if (tokenHash && (type === 'recovery' || onResetPath)) {
      const parsed: RecoveryCallbackParams = {
        kind: 'token_hash',
        tokenHash
      };
      cachedRecoveryParams = parsed;
      scrubUrl();
      return parsed;
    }

    if (code && (type === 'recovery' || onResetPath)) {
      const parsed: RecoveryCallbackParams = {
        kind: 'code',
        code
      };
      cachedRecoveryParams = parsed;
      scrubUrl();
      return parsed;
    }

    if (onResetPath) {
      const parsed: RecoveryCallbackParams = { kind: 'empty' };
      cachedRecoveryParams = parsed;
      return parsed;
    }

    if (!forceRefresh) {
      cachedRecoveryParams = null;
    }
    return null;
  } catch {
    return null;
  }
}

export function validateNewPassword(password: string, confirmPassword: string): PasswordValidationResult {
  const checks = {
    minLength: password.length >= 8,
    maxLength: password.length <= 128,
    hasUpper: /[A-Z]/.test(password),
    hasLower: /[a-z]/.test(password),
    hasNumber: /[0-9]/.test(password),
    matches: password.length > 0 && password === confirmPassword
  };

  if (!checks.minLength) {
    return { valid: false, checks, error: 'Password must be at least 8 characters long.' };
  }
  if (!checks.maxLength) {
    return { valid: false, checks, error: 'Password must be 128 characters or fewer.' };
  }
  if (!checks.hasUpper) {
    return { valid: false, checks, error: 'Password must include at least one uppercase letter.' };
  }
  if (!checks.hasLower) {
    return { valid: false, checks, error: 'Password must include at least one lowercase letter.' };
  }
  if (!checks.hasNumber) {
    return { valid: false, checks, error: 'Password must include at least one number.' };
  }
  if (!checks.matches) {
    return { valid: false, checks, error: 'New password and confirmation password do not match.' };
  }

  return { valid: true, checks };
}

export function maskEmail(email?: string | null): string | undefined {
  if (!email || !email.includes('@')) return undefined;
  const [local, domain] = email.split('@');
  if (!local || !domain) return undefined;
  const visible = local.length <= 2 ? local[0] : local.slice(0, 2);
  return `${visible}***@${domain}`;
}

export function mapRecoveryError(rawCodeOrMessage?: string): string {
  const lower = String(rawCodeOrMessage || '').toLowerCase();

  if (
    lower.includes('fetch failed') ||
    lower.includes('networkerror') ||
    lower.includes('failed to fetch') ||
    lower.includes('timeout') ||
    lower.includes('unreachable')
  ) {
    return 'Unable to reach the authentication service right now. Please check your connection and try again.';
  }

  if (lower.includes('deactivated')) {
    return 'This administrator account has been deactivated. Contact your super administrator.';
  }

  if (lower.includes('same_password') || lower.includes('different from the old password')) {
    return 'Your new password must be different from your current password.';
  }

  if (lower.includes('weak_password') || lower.includes('password should be')) {
    return 'Please choose a stronger password that meets all requirements below.';
  }

  if (lower.includes('flow_state_not_found') || lower.includes('code verifier') || lower.includes('pkce')) {
    return 'This recovery link could not be verified in this browser session. Please request a new password recovery email and open it in the same browser.';
  }

  if (
    lower.includes('otp_expired') ||
    lower.includes('expired_token') ||
    lower.includes('jwt expired') ||
    lower.includes('token has expired') ||
    lower.includes('flow_state_expired') ||
    lower.includes('has expired')
  ) {
    return 'This password recovery link has expired or has already been used. Please request a new password recovery email.';
  }

  if (
    lower.includes('already been used') ||
    lower.includes('already used') ||
    lower.includes('session_not_found') ||
    lower.includes('session from session_id') ||
    lower.includes('refresh_token_not_found') ||
    lower.includes('revoked') ||
    lower.includes('already updated')
  ) {
    return 'This password recovery link has already been used or is no longer valid. Please request a new password recovery email.';
  }

  if (
    lower.includes('invalid_grant') ||
    lower.includes('invalid jwt') ||
    lower.includes('bad_jwt') ||
    lower.includes('invalid token') ||
    lower.includes('token is invalid') ||
    lower.includes('access_denied') ||
    lower.includes('otp_disabled') ||
    lower.includes('unauthorized')
  ) {
    return 'This password recovery link is invalid or has expired. Please make sure you opened the complete link or request a new one.';
  }

  return 'Unable to verify this password recovery link. It may be invalid, expired, or already used.';
}

function isJwtExpiredLocally(token: string): boolean {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return false;
    const base64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
    const payload = JSON.parse(atob(padded));
    if (typeof payload?.exp === 'number') {
      return payload.exp <= Math.floor(Date.now() / 1000);
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * Wraps an already-established Supabase Auth recovery session (for example from an
 * `onAuthStateChange('PASSWORD_RECOVERY', session)` event) in a verified,
 * strictly in-memory RecoverySessionHandle.
 */
export async function createRecoveryHandleFromClient(
  client: SupabaseClient,
  session: Session,
  eventReceived: 'PASSWORD_RECOVERY' | 'SESSION_VERIFIED' = 'PASSWORD_RECOVERY'
): Promise<
  | { ok: true; handle: RecoverySessionHandle; maskedEmail?: string }
  | { ok: false; message: string }
> {
  if (!session?.access_token) {
    return { ok: false, message: mapRecoveryError('invalid token') };
  }

  let activeClient: SupabaseClient | null = client;

  try {
    // Confirm live with Supabase Auth so already-used / revoked sessions are rejected immediately
    const { data: userData, error: userErr } = await activeClient.auth.getUser(
      session.access_token
    );
    if (userErr || !userData?.user) {
      await activeClient.auth.signOut({ scope: 'local' }).catch(() => {});
      activeClient = null;
      return { ok: false, message: mapRecoveryError(userErr?.message) };
    }

    const verifiedEmail = maskEmail(userData.user.email);

    const handle: RecoverySessionHandle = {
      mode: 'client',
      maskedEmail: verifiedEmail,
      eventReceived,
      clear: () => {
        const current = activeClient;
        activeClient = null;
        if (current) {
          current.auth.signOut({ scope: 'local' }).catch(() => {});
        }
      },
      updatePassword: async (newPassword: string) => {
        if (!activeClient) {
          return {
            ok: false,
            message: 'Your recovery session has expired or already been used. Please request a new link.'
          };
        }
        try {
          const { error: updateErr } = await activeClient.auth.updateUser({
            password: newPassword
          });
          if (updateErr) {
            return { ok: false, message: mapRecoveryError(updateErr.message) };
          }

          // Revoke recovery session and any prior sessions globally
          await activeClient.auth.signOut({ scope: 'global' }).catch(() => {});
          activeClient = null;
          return { ok: true };
        } catch (err: any) {
          return { ok: false, message: mapRecoveryError(err?.message) };
        }
      }
    };

    return { ok: true, handle, maskedEmail: verifiedEmail };
  } catch (err: any) {
    activeClient = null;
    return { ok: false, message: mapRecoveryError(err?.message) };
  }
}

/**
 * Establishes and verifies an in-memory Supabase password recovery session.
 * Subscribes to `onAuthStateChange` to observe `PASSWORD_RECOVERY` events.
 * Never persists recovery tokens to browser storage or writes them to logs.
 */
export async function establishRecoverySession(
  params: RecoveryCallbackParams
): Promise<
  | { ok: true; handle: RecoverySessionHandle; maskedEmail?: string }
  | { ok: false; message: string }
> {
  if (params.kind === 'error') {
    return {
      ok: false,
      message: mapRecoveryError(`${params.errorCode || ''} ${params.errorDescription || ''}`)
    };
  }

  if (params.kind === 'empty') {
    return {
      ok: false,
      message:
        'No active password recovery link was found. Recovery links are single-use and expire shortly after they are issued.'
    };
  }

  if (params.kind === 'tokens' && params.accessToken && isJwtExpiredLocally(params.accessToken)) {
    return {
      ok: false,
      message:
        'This password recovery link has expired or has already been used. Please request a new password recovery email.'
    };
  }

  let config: PublicSupabaseConfig;
  try {
    config = await resolvePublicSupabaseConfig();
  } catch (err: any) {
    return { ok: false, message: mapRecoveryError(err?.message) };
  }

  if (!config.configured || !config.supabaseUrl) {
    return {
      ok: false,
      message: 'Supabase authentication is not configured for this environment.'
    };
  }

  const requiresServerFallback =
    !config.supabaseAnonKey ||
    config.useServerRecovery ||
    (params.kind === 'tokens' && !params.refreshToken);

  // Path 1: Direct browser Supabase Auth client (strictly in-memory, persistSession: false)
  if (!requiresServerFallback && config.supabaseAnonKey) {
    const client = createInMemorySupabaseClient(config.supabaseUrl, config.supabaseAnonKey, {
      detectSessionInUrl: false
    });

    let sawPasswordRecoveryEvent = false;
    const { data: authListener } = client.auth.onAuthStateChange((event: AuthChangeEvent) => {
      if (event === 'PASSWORD_RECOVERY') {
        sawPasswordRecoveryEvent = true;
      }
    });

    const cleanupListener = () => {
      try {
        authListener.subscription.unsubscribe();
      } catch {
        // Ignore teardown errors
      }
    };

    try {
      let establishedSession: Session | null = null;

      if (params.kind === 'tokens' && params.accessToken && params.refreshToken) {
        const { data: sessionData, error: sessionErr } = await client.auth.setSession({
          access_token: params.accessToken,
          refresh_token: params.refreshToken
        });

        if (sessionErr || !sessionData?.session?.access_token) {
          cleanupListener();
          return { ok: false, message: mapRecoveryError(sessionErr?.message) };
        }
        establishedSession = sessionData.session;
      } else if (params.kind === 'token_hash' && params.tokenHash) {
        const { data: otpData, error: otpErr } = await client.auth.verifyOtp({
          token_hash: params.tokenHash,
          type: 'recovery'
        });

        if (otpErr || !otpData?.session || !otpData?.user) {
          cleanupListener();
          return { ok: false, message: mapRecoveryError(otpErr?.message) };
        }
        establishedSession = otpData.session;
      } else if (params.kind === 'code' && params.code) {
        const { data: codeData, error: codeErr } = await client.auth.exchangeCodeForSession(
          params.code
        );

        if (codeErr || !codeData?.session || !codeData?.user) {
          cleanupListener();
          return { ok: false, message: mapRecoveryError(codeErr?.message) };
        }
        establishedSession = codeData.session;
      } else {
        cleanupListener();
        return { ok: false, message: mapRecoveryError('invalid token') };
      }

      cleanupListener();

      return await createRecoveryHandleFromClient(
        client,
        establishedSession,
        sawPasswordRecoveryEvent ? 'PASSWORD_RECOVERY' : 'SESSION_VERIFIED'
      );
    } catch (err: any) {
      cleanupListener();
      return { ok: false, message: mapRecoveryError(err?.message) };
    }
  }

  // Path 2: Server-assisted recovery via ephemeral Supabase client on backend
  // (Used when Vercel only has SUPABASE_SERVICE_ROLE_KEY or callback omitted refresh_token)
  if (params.kind === 'code') {
    return {
      ok: false,
      message: mapRecoveryError('pkce')
    };
  }

  try {
    const verifyRes = await fetch('/api/auth/recovery/verify', {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        accessToken: params.accessToken,
        refreshToken: params.refreshToken,
        tokenHash: params.tokenHash
      })
    });

    const verifyBody = await verifyRes.json().catch(() => ({}));
    if (!verifyRes.ok || !verifyBody?.valid) {
      return {
        ok: false,
        message: verifyBody?.error || mapRecoveryError('invalid token')
      };
    }

    let memAccessToken: string | null =
      verifyBody.sessionAccessToken || params.accessToken || null;
    let memRefreshToken: string | null =
      verifyBody.sessionRefreshToken || params.refreshToken || null;
    const masked = verifyBody.maskedEmail as string | undefined;

    const handle: RecoverySessionHandle = {
      mode: 'server',
      maskedEmail: masked,
      eventReceived: 'SESSION_VERIFIED',
      clear: () => {
        memAccessToken = null;
        memRefreshToken = null;
      },
      updatePassword: async (newPassword: string) => {
        if (!memAccessToken) {
          return {
            ok: false,
            message: 'Your recovery session has expired or already been used. Please request a new link.'
          };
        }
        try {
          const updRes = await fetch('/api/auth/recovery/update-password', {
            method: 'POST',
            cache: 'no-store',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              accessToken: memAccessToken,
              refreshToken: memRefreshToken || undefined,
              newPassword
            })
          });
          const updBody = await updRes.json().catch(() => ({}));
          if (!updRes.ok) {
            return {
              ok: false,
              message: updBody?.error || mapRecoveryError('invalid token')
            };
          }
          memAccessToken = null;
          memRefreshToken = null;
          return { ok: true };
        } catch (err: any) {
          return { ok: false, message: mapRecoveryError(err?.message) };
        }
      }
    };

    return { ok: true, handle, maskedEmail: masked };
  } catch (err: any) {
    return { ok: false, message: mapRecoveryError(err?.message) };
  }
}
