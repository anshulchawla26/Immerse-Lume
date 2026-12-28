import { AuthChangeEvent, Session, SupabaseClient, User } from '@supabase/supabase-js';
import {
  PublicSupabaseConfig,
  SupabaseConfigError,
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
  rawTokenSource?: 'token_hash' | 'token' | 'short_otp';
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
  updatePassword: (
    newPassword: string
  ) => Promise<{ ok: true } | { ok: false; message: string; diagnosticCode?: string }>;
}

export type RecoveryResult =
  | { ok: true; handle: RecoverySessionHandle; maskedEmail?: string }
  | { ok: false; message: string; diagnosticCode?: string };

/**
 * Non-sensitive diagnostic logger for password recovery flow troubleshooting.
 * NEVER pass access tokens, refresh tokens, token hashes, codes, emails, or passwords.
 */
function logRecoveryDiagnostic(
  level: 'info' | 'warn',
  stage: string,
  details: Record<string, string | number | boolean | null | undefined>
): void {
  const payload = { stage, ...details };
  if (level === 'warn') {
    console.warn('[ImmerseLume:PasswordRecovery]', payload);
  } else {
    console.info('[ImmerseLume:PasswordRecovery]', payload);
  }
}

function getOriginOnly(url?: string | null): string | null {
  if (!url) return null;
  try {
    return new URL(url).origin;
  } catch {
    return null;
  }
}

function sanitizeDiagnosticToken(value?: string | number | null): string {
  return String(value ?? '')
    .toLowerCase()
    .replace(/[^a-z0-9_:-]/g, '')
    .slice(0, 48);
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
    const rawTokenHash = searchParams.get('token_hash') || hashParams.get('token_hash') || '';
    const rawTokenParam =
      type === 'recovery' ? searchParams.get('token') || hashParams.get('token') || '' : '';
    const tokenHash = rawTokenHash || rawTokenParam;
    const rawTokenSource: RecoveryCallbackParams['rawTokenSource'] = rawTokenHash
      ? 'token_hash'
      : rawTokenParam
      ? /^\d{6,8}$/.test(rawTokenParam.trim())
        ? 'short_otp'
        : 'token'
      : undefined;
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
      logRecoveryDiagnostic('warn', 'url_parsed', {
        kind: 'error',
        onResetPath,
        errorCode: sanitizeDiagnosticToken(parsed.errorCode) || 'error',
        hasHash: Boolean(window.location.hash),
        hasSearch: Boolean(window.location.search)
      });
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
      logRecoveryDiagnostic('info', 'url_parsed', {
        kind: 'tokens',
        onResetPath,
        hasTypeRecovery: type === 'recovery',
        hasAccessToken: true,
        hasRefreshToken: Boolean(refreshToken),
        inHash: Boolean(hashParams.get('access_token')),
        inSearch: Boolean(searchParams.get('access_token'))
      });
      scrubUrl();
      return parsed;
    }

    if (tokenHash && (type === 'recovery' || onResetPath)) {
      const parsed: RecoveryCallbackParams = {
        kind: 'token_hash',
        tokenHash,
        rawTokenSource
      };
      cachedRecoveryParams = parsed;
      logRecoveryDiagnostic('info', 'url_parsed', {
        kind: 'token_hash',
        onResetPath,
        rawTokenSource,
        inHash: Boolean(hashParams.get('token_hash') || hashParams.get('token')),
        inSearch: Boolean(searchParams.get('token_hash') || searchParams.get('token'))
      });
      scrubUrl();
      return parsed;
    }

    if (code && (type === 'recovery' || onResetPath)) {
      const parsed: RecoveryCallbackParams = {
        kind: 'code',
        code
      };
      cachedRecoveryParams = parsed;
      logRecoveryDiagnostic('info', 'url_parsed', {
        kind: 'code',
        onResetPath,
        hasTypeRecovery: type === 'recovery',
        inHash: Boolean(hashParams.get('code')),
        inSearch: Boolean(searchParams.get('code'))
      });
      scrubUrl();
      return parsed;
    }

    if (onResetPath) {
      const parsed: RecoveryCallbackParams = { kind: 'empty' };
      cachedRecoveryParams = parsed;
      logRecoveryDiagnostic('info', 'url_parsed', {
        kind: 'empty',
        onResetPath: true,
        hasHash: Boolean(window.location.hash),
        hasSearch: Boolean(window.location.search)
      });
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

export interface RecoveryErrorMeta {
  errorCode?: string | null;
  status?: number | null;
  stage?: string;
}

export function buildRecoveryDiagnosticCode(meta?: RecoveryErrorMeta, fallbackReason = 'unknown'): string {
  const stage = sanitizeDiagnosticToken(meta?.stage) || 'verify';
  const code = sanitizeDiagnosticToken(meta?.errorCode) || sanitizeDiagnosticToken(fallbackReason) || 'unknown';
  const statusPart = typeof meta?.status === 'number' && meta.status > 0 ? `:${meta.status}` : '';
  return `${stage}:${code}${statusPart}`;
}

export function mapRecoveryError(rawCodeOrMessage?: string, meta?: RecoveryErrorMeta): string {
  const code = String(meta?.errorCode || '').toLowerCase();
  const lower = `${code} ${String(rawCodeOrMessage || '')}`.toLowerCase();

  if (code === 'non_json_html') {
    return 'The authentication configuration endpoint (/api/auth/public-config) returned an HTML page instead of JSON. Check Vercel API rewrites and deployment protection settings.';
  }

  if (code === 'non_json_response' || code === 'invalid_payload' || code === 'read_failed') {
    return 'The authentication configuration endpoint (/api/auth/public-config) returned an invalid response. Please check your Vercel deployment logs.';
  }

  if (code === 'http_404') {
    return 'The authentication configuration endpoint (/api/auth/public-config) was not found (HTTP 404). Verify that the API serverless function is deployed on Vercel.';
  }

  if (code === 'http_401' || code === 'http_403') {
    return `Access to the authentication configuration endpoint was blocked (HTTP ${meta?.status || code.slice(5)}). Check Vercel Deployment Protection or proxy rules.`;
  }

  if (/^http_5\d\d$/.test(code)) {
    return `The authentication configuration endpoint encountered a server error (HTTP ${meta?.status || code.slice(5)}). Please check your Vercel Function logs.`;
  }

  if (code === 'timeout' || lower.includes('timed out')) {
    return 'Timed out while loading authentication configuration. Please check your connection and try again.';
  }

  if (
    lower.includes('no suitable key or wrong key type') ||
    lower.includes('invalid path specified') ||
    lower.includes('pgrst301') ||
    lower.includes('pgrst205') ||
    lower.includes('requested path is invalid')
  ) {
    return 'The authentication endpoint URL appears misconfigured (for example, containing /rest/v1). Check SUPABASE_URL / VITE_SUPABASE_URL in your deployment settings and redeploy.';
  }

  if (
    lower.includes('invalid api key') ||
    lower.includes('no api key found')
  ) {
    return 'The Supabase public API key configured for this site was rejected. Verify SUPABASE_ANON_KEY / VITE_SUPABASE_ANON_KEY matches your Supabase project.';
  }

  if (
    code === 'network' ||
    lower.includes('fetch failed') ||
    lower.includes('networkerror') ||
    lower.includes('failed to fetch') ||
    lower.includes('load failed') ||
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

  if (
    lower.includes('flow_state_not_found') ||
    lower.includes('invalid flow state') ||
    lower.includes('code verifier') ||
    lower.includes('pkce')
  ) {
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
    lower.includes('refresh token is not valid') ||
    lower.includes('invalid refresh token') ||
    lower.includes('revoked') ||
    lower.includes('already updated')
  ) {
    return 'This password recovery link has already been used or is no longer valid. Please request a new password recovery email.';
  }

  if (lower.includes('user_not_found') || lower.includes('user from sub claim')) {
    return 'The account associated with this recovery link could not be found.';
  }

  if (lower.includes('auth session missing')) {
    return 'Your password recovery session is missing or has expired. Please request a new password recovery email.';
  }

  if (
    lower.includes('invalid_grant') ||
    lower.includes('invalid jwt') ||
    lower.includes('bad_jwt') ||
    lower.includes('signature is invalid') ||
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

function classifyFailureReason(rawMessage?: string, errorCode?: string | null): string {
  const combined = `${errorCode || ''} ${rawMessage || ''}`.toLowerCase();
  if (errorCode) return sanitizeDiagnosticToken(errorCode);
  const httpMatch = combined.match(/\bhttp[\s_:]+(\d{3})\b/);
  if (httpMatch) return `http_${httpMatch[1]}`;
  if (combined.includes('unexpected token') || combined.includes('invalid json') || combined.includes('not valid json')) {
    return 'non_json_response';
  }
  if (combined.includes('html page instead of json')) return 'non_json_html';
  if (combined.includes('no suitable key') || combined.includes('pgrst301')) return 'wrong_url_path';
  if (combined.includes('invalid path specified') || combined.includes('pgrst205')) return 'invalid_url_path';
  if (combined.includes('invalid api key') || combined.includes('no api key')) return 'invalid_api_key';
  if (combined.includes('invalid flow state') || combined.includes('code verifier')) return 'flow_state_missing';
  if (combined.includes('refresh token is not valid') || combined.includes('refresh_token_not_found')) return 'invalid_refresh_token';
  if (combined.includes('signature is invalid') || combined.includes('bad_jwt')) return 'bad_jwt';
  if (combined.includes('expired')) return 'expired';
  if (combined.includes('aborterror') || combined.includes('timed out') || combined.includes('timeout')) return 'timeout';
  if (
    combined.includes('load failed') ||
    combined.includes('failed to fetch') ||
    combined.includes('fetch failed') ||
    combined.includes('networkerror')
  ) {
    return 'network';
  }
  if (combined.includes('auth session missing')) return 'session_missing';
  return 'unclassified';
}

/**
 * Wraps an already-established Supabase Auth recovery session in a verified,
 * strictly in-memory RecoverySessionHandle.
 *
 * When `preVerifiedUser` is provided (from `setSession`, `verifyOtp`, or
 * `exchangeCodeForSession`), avoids a redundant `getUser()` network round-trip.
 */
export async function createRecoveryHandleFromClient(
  client: SupabaseClient,
  session: Session,
  eventReceived: 'PASSWORD_RECOVERY' | 'SESSION_VERIFIED' = 'PASSWORD_RECOVERY',
  preVerifiedUser?: User | null
): Promise<RecoveryResult> {
  if (!session?.access_token) {
    const diagnosticCode = buildRecoveryDiagnosticCode({ stage: 'get_user', errorCode: 'missing_access_token' });
    logRecoveryDiagnostic('warn', 'get_user', { diagnosticCode });
    return { ok: false, message: mapRecoveryError('invalid token', { stage: 'get_user' }), diagnosticCode };
  }

  let activeClient: SupabaseClient | null = client;

  try {
    let verifiedUser: User | null = preVerifiedUser || null;

    if (!verifiedUser) {
      // Confirm live with Supabase Auth so already-used / revoked sessions are rejected immediately
      const { data: userData, error: userErr } = await activeClient.auth.getUser(
        session.access_token
      );
      if (userErr || !userData?.user) {
        const meta: RecoveryErrorMeta = {
          stage: 'get_user',
          errorCode: (userErr as any)?.code || null,
          status: (userErr as any)?.status || null
        };
        const reason = classifyFailureReason(userErr?.message, meta.errorCode);
        const diagnosticCode = buildRecoveryDiagnosticCode(meta, reason);
        logRecoveryDiagnostic('warn', 'get_user', {
          diagnosticCode,
          errorName: userErr?.name || null,
          httpStatus: meta.status
        });
        await activeClient.auth.signOut({ scope: 'local' }).catch(() => {});
        activeClient = null;
        return { ok: false, message: mapRecoveryError(userErr?.message, meta), diagnosticCode };
      }
      verifiedUser = userData.user;
    }

    const verifiedEmail = maskEmail(verifiedUser.email);
    logRecoveryDiagnostic('info', 'session_ready', {
      mode: 'client',
      eventReceived,
      hasEmail: Boolean(verifiedEmail)
    });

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
            message: 'Your recovery session has expired or already been used. Please request a new link.',
            diagnosticCode: 'update_password:session_cleared'
          };
        }
        try {
          const { error: updateErr } = await activeClient.auth.updateUser({
            password: newPassword
          });
          if (updateErr) {
            const meta: RecoveryErrorMeta = {
              stage: 'update_password',
              errorCode: (updateErr as any)?.code || null,
              status: (updateErr as any)?.status || null
            };
            const reason = classifyFailureReason(updateErr.message, meta.errorCode);
            const diagnosticCode = buildRecoveryDiagnosticCode(meta, reason);
            logRecoveryDiagnostic('warn', 'update_password', {
              diagnosticCode,
              httpStatus: meta.status
            });
            return { ok: false, message: mapRecoveryError(updateErr.message, meta), diagnosticCode };
          }

          logRecoveryDiagnostic('info', 'complete', { mode: 'client' });
          // Revoke recovery session and any prior sessions globally
          await activeClient.auth.signOut({ scope: 'global' }).catch(() => {});
          activeClient = null;
          return { ok: true };
        } catch (err: any) {
          const meta: RecoveryErrorMeta = {
            stage: 'update_password',
            errorCode: err?.code || null,
            status: err?.status || null
          };
          const diagnosticCode = buildRecoveryDiagnosticCode(meta, classifyFailureReason(err?.message, meta.errorCode));
          logRecoveryDiagnostic('warn', 'update_password', { diagnosticCode, errorName: err?.name || null });
          return { ok: false, message: mapRecoveryError(err?.message, meta), diagnosticCode };
        }
      }
    };

    return { ok: true, handle, maskedEmail: verifiedEmail };
  } catch (err: any) {
    activeClient = null;
    const meta: RecoveryErrorMeta = {
      stage: 'get_user',
      errorCode: err?.code || null,
      status: err?.status || null
    };
    const diagnosticCode = buildRecoveryDiagnosticCode(meta, classifyFailureReason(err?.message, meta.errorCode));
    logRecoveryDiagnostic('warn', 'get_user', { diagnosticCode, errorName: err?.name || null });
    return { ok: false, message: mapRecoveryError(err?.message, meta), diagnosticCode };
  }
}

/**
 * Establishes and verifies an in-memory Supabase password recovery session.
 * Subscribes to `onAuthStateChange` to observe `PASSWORD_RECOVERY` events.
 * Never persists recovery tokens to browser storage or writes them to logs.
 */
export async function establishRecoverySession(
  params: RecoveryCallbackParams
): Promise<RecoveryResult> {
  if (params.kind === 'error') {
    const meta: RecoveryErrorMeta = {
      stage: 'callback_error',
      errorCode: params.errorCode || 'error'
    };
    const diagnosticCode = buildRecoveryDiagnosticCode(meta, params.errorCode || 'callback_error');
    logRecoveryDiagnostic('warn', 'callback_error', { diagnosticCode });
    return {
      ok: false,
      message: mapRecoveryError(`${params.errorCode || ''} ${params.errorDescription || ''}`, meta),
      diagnosticCode
    };
  }

  if (params.kind === 'empty') {
    logRecoveryDiagnostic('info', 'empty_callback', {});
    return {
      ok: false,
      message:
        'No active password recovery link was found. Recovery links are single-use and expire shortly after they are issued.',
      diagnosticCode: 'url_parsed:empty'
    };
  }

  if (params.kind === 'token_hash' && params.rawTokenSource === 'short_otp') {
    const diagnosticCode = 'url_parsed:short_otp_missing_email';
    logRecoveryDiagnostic('warn', 'token_format', { diagnosticCode });
    return {
      ok: false,
      message:
        'This recovery link contains a numeric OTP code instead of a token hash. Configure the Supabase recovery email template to use {{ .TokenHash }} or the default confirmation URL.',
      diagnosticCode
    };
  }

  if (params.kind === 'tokens' && params.accessToken && isJwtExpiredLocally(params.accessToken)) {
    const diagnosticCode = 'url_parsed:jwt_expired_local';
    logRecoveryDiagnostic('warn', 'jwt_expiry_check', { diagnosticCode });
    return {
      ok: false,
      message:
        'This password recovery link has expired or has already been used. Please request a new password recovery email.',
      diagnosticCode
    };
  }

  let config: PublicSupabaseConfig;
  try {
    config = await resolvePublicSupabaseConfig();
    logRecoveryDiagnostic('info', 'config_resolved', {
      configured: config.configured,
      source: config.source || null,
      targetOrigin: getOriginOnly(config.supabaseUrl),
      hasSafeAnonKey: Boolean(config.supabaseAnonKey),
      useServerRecovery: config.useServerRecovery,
      urlWasNormalized: Boolean(config.urlWasNormalized),
      configIssue: config.configIssue || null
    });
  } catch (err: any) {
    const cfgErr = err instanceof SupabaseConfigError ? err : null;
    const errorCode = cfgErr?.code || err?.code || null;
    const status = cfgErr?.status ?? (typeof err?.status === 'number' ? err.status : null);
    const meta: RecoveryErrorMeta = {
      stage: 'config',
      errorCode,
      status
    };
    const reason = classifyFailureReason(err?.message, errorCode);
    const diagnosticCode = buildRecoveryDiagnosticCode(meta, reason);
    logRecoveryDiagnostic('warn', 'config_resolved', {
      diagnosticCode,
      errorName: err?.name || null,
      errorCode: errorCode ? sanitizeDiagnosticToken(errorCode) : null,
      httpStatus: status,
      contentType: cfgErr?.contentType || null
    });
    return {
      ok: false,
      message: mapRecoveryError(err?.message, { ...meta, errorCode: reason }),
      diagnosticCode
    };
  }

  if (!config.configured || !config.supabaseUrl) {
    const issueCode = sanitizeDiagnosticToken(config.configIssue) || 'missing_supabase_url';
    const diagnosticCode = `config:${issueCode}`;
    logRecoveryDiagnostic('warn', 'config_incomplete', {
      diagnosticCode,
      configured: config.configured,
      hasUrl: Boolean(config.supabaseUrl),
      hasSafeAnonKey: Boolean(config.supabaseAnonKey)
    });
    const issueMessage =
      issueCode === 'invalid_supabase_url'
        ? 'The configured SUPABASE_URL is not a valid URL. Check your deployment environment variables.'
        : issueCode === 'missing_api_key'
        ? 'Supabase API keys are missing on the server. Check SUPABASE_ANON_KEY or SUPABASE_SERVICE_ROLE_KEY.'
        : issueCode === 'server_config_exception'
        ? 'The server failed to read Supabase configuration. Check your Vercel Function logs.'
        : 'Supabase authentication is not configured for this environment.';
    return {
      ok: false,
      message: issueMessage,
      diagnosticCode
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
      let verifiedUser: User | null = null;

      if (params.kind === 'tokens' && params.accessToken && params.refreshToken) {
        const { data: sessionData, error: sessionErr } = await client.auth.setSession({
          access_token: params.accessToken,
          refresh_token: params.refreshToken
        });

        if (sessionErr || !sessionData?.session?.access_token) {
          const meta: RecoveryErrorMeta = {
            stage: 'set_session',
            errorCode: (sessionErr as any)?.code || null,
            status: (sessionErr as any)?.status || null
          };
          const reason = classifyFailureReason(sessionErr?.message, meta.errorCode);
          const diagnosticCode = buildRecoveryDiagnosticCode(meta, reason);
          logRecoveryDiagnostic('warn', 'set_session', {
            diagnosticCode,
            errorName: sessionErr?.name || null,
            httpStatus: meta.status,
            hasSession: Boolean(sessionData?.session)
          });
          cleanupListener();
          return { ok: false, message: mapRecoveryError(sessionErr?.message, meta), diagnosticCode };
        }
        establishedSession = sessionData.session;
        verifiedUser = sessionData.user || sessionData.session.user || null;
      } else if (params.kind === 'token_hash' && params.tokenHash) {
        const { data: otpData, error: otpErr } = await client.auth.verifyOtp({
          token_hash: params.tokenHash,
          type: 'recovery'
        });

        if (otpErr || !otpData?.session || !otpData?.user) {
          const meta: RecoveryErrorMeta = {
            stage: 'verify_otp',
            errorCode: (otpErr as any)?.code || null,
            status: (otpErr as any)?.status || null
          };
          const reason = classifyFailureReason(otpErr?.message, meta.errorCode);
          const diagnosticCode = buildRecoveryDiagnosticCode(meta, reason);
          logRecoveryDiagnostic('warn', 'verify_otp', {
            diagnosticCode,
            errorName: otpErr?.name || null,
            httpStatus: meta.status,
            rawTokenSource: params.rawTokenSource || null
          });
          cleanupListener();
          return { ok: false, message: mapRecoveryError(otpErr?.message, meta), diagnosticCode };
        }
        establishedSession = otpData.session;
        verifiedUser = otpData.user;
      } else if (params.kind === 'code' && params.code) {
        const { data: codeData, error: codeErr } = await client.auth.exchangeCodeForSession(
          params.code
        );

        if (codeErr || !codeData?.session || !codeData?.user) {
          const meta: RecoveryErrorMeta = {
            stage: 'exchange_code',
            errorCode: (codeErr as any)?.code || null,
            status: (codeErr as any)?.status || null
          };
          const reason = classifyFailureReason(codeErr?.message, meta.errorCode);
          const diagnosticCode = buildRecoveryDiagnosticCode(meta, reason);
          logRecoveryDiagnostic('warn', 'exchange_code', {
            diagnosticCode,
            errorName: codeErr?.name || null,
            httpStatus: meta.status
          });
          cleanupListener();
          return { ok: false, message: mapRecoveryError(codeErr?.message, meta), diagnosticCode };
        }
        establishedSession = codeData.session;
        verifiedUser = codeData.user;
      } else {
        cleanupListener();
        return {
          ok: false,
          message: mapRecoveryError('invalid token', { stage: 'client_verify' }),
          diagnosticCode: 'client_verify:unsupported_params'
        };
      }

      cleanupListener();

      return await createRecoveryHandleFromClient(
        client,
        establishedSession,
        sawPasswordRecoveryEvent ? 'PASSWORD_RECOVERY' : 'SESSION_VERIFIED',
        verifiedUser
      );
    } catch (err: any) {
      cleanupListener();
      const meta: RecoveryErrorMeta = {
        stage: 'client_verify_exception',
        errorCode: err?.code || null,
        status: err?.status || null
      };
      const diagnosticCode = buildRecoveryDiagnosticCode(meta, classifyFailureReason(err?.message, meta.errorCode));
      logRecoveryDiagnostic('warn', 'client_verify_exception', { diagnosticCode, errorName: err?.name || null });
      return { ok: false, message: mapRecoveryError(err?.message, meta), diagnosticCode };
    }
  }

  // Path 2: Server-assisted recovery via ephemeral Supabase client on backend
  // (Used when Vercel only has SUPABASE_SERVICE_ROLE_KEY or callback omitted refresh_token)
  if (params.kind === 'code') {
    const diagnosticCode = 'server_verify:pkce_unsupported';
    logRecoveryDiagnostic('warn', 'server_verify', { diagnosticCode });
    return {
      ok: false,
      message: mapRecoveryError('pkce', { stage: 'server_verify' }),
      diagnosticCode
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
      const diagnosticCode =
        typeof verifyBody?.diagnosticCode === 'string'
          ? verifyBody.diagnosticCode
          : `server_verify:http_${verifyRes.status}`;
      logRecoveryDiagnostic('warn', 'server_verify', {
        diagnosticCode,
        httpStatus: verifyRes.status
      });
      return {
        ok: false,
        message: verifyBody?.error || mapRecoveryError('invalid token', { stage: 'server_verify' }),
        diagnosticCode
      };
    }

    let memAccessToken: string | null =
      verifyBody.sessionAccessToken || params.accessToken || null;
    let memRefreshToken: string | null =
      verifyBody.sessionRefreshToken || params.refreshToken || null;
    const masked = verifyBody.maskedEmail as string | undefined;

    logRecoveryDiagnostic('info', 'session_ready', {
      mode: 'server',
      hasEmail: Boolean(masked)
    });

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
            message: 'Your recovery session has expired or already been used. Please request a new link.',
            diagnosticCode: 'server_update_password:session_cleared'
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
            const diagnosticCode =
              typeof updBody?.diagnosticCode === 'string'
                ? updBody.diagnosticCode
                : `server_update_password:http_${updRes.status}`;
            logRecoveryDiagnostic('warn', 'server_update_password', {
              diagnosticCode,
              httpStatus: updRes.status
            });
            return {
              ok: false,
              message: updBody?.error || mapRecoveryError('invalid token', { stage: 'server_update_password' }),
              diagnosticCode
            };
          }
          logRecoveryDiagnostic('info', 'complete', { mode: 'server' });
          memAccessToken = null;
          memRefreshToken = null;
          return { ok: true };
        } catch (err: any) {
          const diagnosticCode = buildRecoveryDiagnosticCode(
            { stage: 'server_update_password' },
            classifyFailureReason(err?.message)
          );
          logRecoveryDiagnostic('warn', 'server_update_password', { diagnosticCode, errorName: err?.name || null });
          return {
            ok: false,
            message: mapRecoveryError(err?.message, { stage: 'server_update_password' }),
            diagnosticCode
          };
        }
      }
    };

    return { ok: true, handle, maskedEmail: masked };
  } catch (err: any) {
    const diagnosticCode = buildRecoveryDiagnosticCode(
      { stage: 'server_verify' },
      classifyFailureReason(err?.message)
    );
    logRecoveryDiagnostic('warn', 'server_verify', { diagnosticCode, errorName: err?.name || null });
    return { ok: false, message: mapRecoveryError(err?.message, { stage: 'server_verify' }), diagnosticCode };
  }
}
