import { createClient, SupabaseClient } from '@supabase/supabase-js';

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
 * Parses Supabase password recovery callback parameters from the current URL
 * (hash fragment or query string) and immediately scrubs sensitive tokens
 * from browser history / address bar via history.replaceState.
 *
 * Tokens are NEVER logged or persisted to localStorage / sessionStorage.
 */
export function extractAndScrubRecoveryParams(): RecoveryCallbackParams | null {
  try {
    const pathname = window.location.pathname || '/';
    const onResetPath = isPasswordResetPath(pathname);

    const rawHash = (window.location.hash || '').replace(/^#/, '');
    const hashParams = rawHash.includes('=') ? new URLSearchParams(rawHash) : new URLSearchParams();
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

    if (isRecoveryError) {
      scrubUrl();
      return {
        kind: 'error',
        errorCode: errorCode || error,
        errorDescription
      };
    }

    const isTokenRecovery =
      Boolean(accessToken) &&
      (type === 'recovery' || (onResetPath && !type) || (!type && Boolean(refreshToken)));

    if (isTokenRecovery) {
      scrubUrl();
      return {
        kind: 'tokens',
        accessToken,
        refreshToken: refreshToken || undefined
      };
    }

    if (tokenHash && (type === 'recovery' || onResetPath)) {
      scrubUrl();
      return {
        kind: 'token_hash',
        tokenHash
      };
    }

    if (code && (type === 'recovery' || onResetPath)) {
      scrubUrl();
      return {
        kind: 'code',
        code
      };
    }

    if (onResetPath) {
      return { kind: 'empty' };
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

interface PublicSupabaseConfig {
  configured: boolean;
  supabaseUrl: string | null;
  supabaseAnonKey: string | null;
  useServerRecovery: boolean;
}

async function resolvePublicSupabaseConfig(): Promise<PublicSupabaseConfig> {
  const env = (import.meta as any).env || {};
  const viteUrl = typeof env.VITE_SUPABASE_URL === 'string' ? env.VITE_SUPABASE_URL.trim() : '';
  const viteAnon = typeof env.VITE_SUPABASE_ANON_KEY === 'string' ? env.VITE_SUPABASE_ANON_KEY.trim() : '';

  if (viteUrl && viteAnon) {
    return {
      configured: true,
      supabaseUrl: viteUrl.replace(/\/+$/, ''),
      supabaseAnonKey: viteAnon,
      useServerRecovery: false
    };
  }

  const res = await fetch('/api/auth/public-config', { cache: 'no-store' });
  if (!res.ok) {
    throw new Error('Unable to reach authentication service configuration.');
  }
  const data = await res.json();
  return {
    configured: Boolean(data?.configured),
    supabaseUrl: data?.supabaseUrl || null,
    supabaseAnonKey: data?.supabaseAnonKey || null,
    useServerRecovery: Boolean(data?.useServerRecovery)
  };
}

function createEphemeralBrowserSupabaseClient(url: string, anonKey: string): SupabaseClient {
  return createClient(url, anonKey, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
      detectSessionInUrl: false
    }
  });
}

/**
 * Establishes and verifies an in-memory Supabase password recovery session.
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
    let client: SupabaseClient | null = createEphemeralBrowserSupabaseClient(
      config.supabaseUrl,
      config.supabaseAnonKey
    );

    try {
      let verifiedEmail: string | undefined;

      if (params.kind === 'tokens' && params.accessToken && params.refreshToken) {
        const { data: sessionData, error: sessionErr } = await client.auth.setSession({
          access_token: params.accessToken,
          refresh_token: params.refreshToken
        });

        if (sessionErr || !sessionData?.session?.access_token) {
          client = null;
          return { ok: false, message: mapRecoveryError(sessionErr?.message) };
        }

        // Confirm live with Supabase Auth so already-used / revoked sessions are rejected immediately
        const { data: userData, error: userErr } = await client.auth.getUser(
          sessionData.session.access_token
        );
        if (userErr || !userData?.user) {
          await client.auth.signOut({ scope: 'local' }).catch(() => {});
          client = null;
          return { ok: false, message: mapRecoveryError(userErr?.message) };
        }

        verifiedEmail = maskEmail(userData.user.email);
      } else if (params.kind === 'token_hash' && params.tokenHash) {
        const { data: otpData, error: otpErr } = await client.auth.verifyOtp({
          token_hash: params.tokenHash,
          type: 'recovery'
        });

        if (otpErr || !otpData?.session || !otpData?.user) {
          client = null;
          return { ok: false, message: mapRecoveryError(otpErr?.message) };
        }

        verifiedEmail = maskEmail(otpData.user.email);
      } else if (params.kind === 'code' && params.code) {
        const { data: codeData, error: codeErr } = await client.auth.exchangeCodeForSession(
          params.code
        );

        if (codeErr || !codeData?.session || !codeData?.user) {
          client = null;
          return { ok: false, message: mapRecoveryError(codeErr?.message) };
        }

        verifiedEmail = maskEmail(codeData.user.email);
      } else {
        client = null;
        return { ok: false, message: mapRecoveryError('invalid token') };
      }

      const handle: RecoverySessionHandle = {
        mode: 'client',
        maskedEmail: verifiedEmail,
        clear: () => {
          const active = client;
          client = null;
          if (active) {
            active.auth.signOut({ scope: 'local' }).catch(() => {});
          }
        },
        updatePassword: async (newPassword: string) => {
          if (!client) {
            return {
              ok: false,
              message: 'Your recovery session has expired or already been used. Please request a new link.'
            };
          }
          try {
            const { error: updateErr } = await client.auth.updateUser({
              password: newPassword
            });
            if (updateErr) {
              return { ok: false, message: mapRecoveryError(updateErr.message) };
            }

            // Revoke recovery session and any prior sessions globally
            await client.auth.signOut({ scope: 'global' }).catch(() => {});
            client = null;
            return { ok: true };
          } catch (err: any) {
            return { ok: false, message: mapRecoveryError(err?.message) };
          }
        }
      };

      return { ok: true, handle, maskedEmail: verifiedEmail };
    } catch (err: any) {
      client = null;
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
