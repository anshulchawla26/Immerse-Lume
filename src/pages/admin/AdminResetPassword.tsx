import React, { useEffect, useRef, useState } from 'react';
import {
  RecoveryCallbackParams,
  RecoverySessionHandle,
  createRecoveryHandleFromClient,
  establishRecoverySession,
  validateNewPassword
} from '../../services/supabaseRecovery';
import { PasswordRecoveryEventPayload } from '../../services/supabaseClient';
import {
  ArrowLeft,
  AlertCircle,
  Check,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  Lock,
  ShieldCheck
} from 'lucide-react';

interface AdminResetPasswordProps {
  recoveryParams: RecoveryCallbackParams;
  recoveryEventPayload?: PasswordRecoveryEventPayload | null;
  onSuccessRedirectToAdmin: () => void;
  onGoToAdmin: () => void;
  onBackToWebsite: () => void;
}

type ScreenState = 'verifying' | 'ready' | 'submitting' | 'success' | 'error';

export const AdminResetPassword: React.FC<AdminResetPasswordProps> = ({
  recoveryParams,
  recoveryEventPayload,
  onSuccessRedirectToAdmin,
  onGoToAdmin,
  onBackToWebsite
}) => {
  const [state, setState] = useState<ScreenState>('verifying');
  const [maskedEmail, setMaskedEmail] = useState<string | undefined>(undefined);
  const [fatalError, setFatalError] = useState<string | null>(null);
  const [diagnosticCode, setDiagnosticCode] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);

  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showNewPass, setShowNewPass] = useState(false);
  const [showConfirmPass, setShowConfirmPass] = useState(false);

  const sessionHandleRef = useRef<RecoverySessionHandle | null>(null);
  const redirectTimerRef = useRef<number | null>(null);

  useEffect(() => {
    let active = true;

    sessionHandleRef.current?.clear();
    sessionHandleRef.current = null;
    setState('verifying');
    setFatalError(null);
    setDiagnosticCode(null);
    setFormError(null);

    const verifyPromise = recoveryEventPayload
      ? createRecoveryHandleFromClient(
          recoveryEventPayload.client,
          recoveryEventPayload.session,
          'PASSWORD_RECOVERY'
        )
      : establishRecoverySession(recoveryParams);

    verifyPromise.then((result) => {
      if (!active) {
        if (result.ok) result.handle.clear();
        return;
      }

      if (result.ok) {
        sessionHandleRef.current = result.handle;
        setMaskedEmail(result.maskedEmail);
        setDiagnosticCode(null);
        setState('ready');
      } else {
        setFatalError(result.message);
        setDiagnosticCode(result.diagnosticCode || null);
        setState('error');
      }
    });

    return () => {
      active = false;
      sessionHandleRef.current?.clear();
      sessionHandleRef.current = null;
      if (redirectTimerRef.current !== null) {
        window.clearTimeout(redirectTimerRef.current);
        redirectTimerRef.current = null;
      }
    };
  }, [recoveryParams, recoveryEventPayload]);

  const validation = validateNewPassword(newPassword, confirmPassword);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);

    const check = validateNewPassword(newPassword, confirmPassword);
    if (!check.valid) {
      setFormError(check.error || 'Please check your new password and confirmation.');
      return;
    }

    const handle = sessionHandleRef.current;
    if (!handle) {
      setFatalError('Your password recovery session has expired. Please request a new recovery link.');
      setState('error');
      return;
    }

    setState('submitting');
    const res = await handle.updatePassword(newPassword);

    if (res.ok) {
      sessionHandleRef.current = null;
      setNewPassword('');
      setConfirmPassword('');
      setState('success');
      redirectTimerRef.current = window.setTimeout(() => {
        onSuccessRedirectToAdmin();
      }, 2200);
      return;
    }

    // Determine whether the error is a recoverable password-choice issue or a dead recovery link
    const isPasswordChoiceError =
      /different from your current|stronger password|at least 8|uppercase|lowercase|number|128 characters/i.test(
        res.message
      );

    if (isPasswordChoiceError) {
      setFormError(res.message);
      setState('ready');
    } else {
      sessionHandleRef.current?.clear();
      sessionHandleRef.current = null;
      setFatalError(res.message);
      setDiagnosticCode(res.diagnosticCode || null);
      setState('error');
    }
  };

  const requirements = [
    { label: 'At least 8 characters', met: validation.checks.minLength },
    { label: 'One uppercase letter (A–Z)', met: validation.checks.hasUpper },
    { label: 'One lowercase letter (a–z)', met: validation.checks.hasLower },
    { label: 'One number (0–9)', met: validation.checks.hasNumber }
  ];

  return (
    <div className="min-h-screen bg-[#1C1B1A] flex flex-col justify-center items-center px-4 py-12 relative text-left">
      <button
        type="button"
        onClick={onBackToWebsite}
        className="absolute top-6 left-6 text-xs uppercase tracking-[0.2em] text-[#8A7E72] hover:text-[#DFC27D] transition-colors flex items-center gap-2 cursor-pointer"
      >
        <ArrowLeft className="w-4 h-4" />
        <span>Return to Public Website</span>
      </button>

      <div className="w-full max-w-md bg-[#242220] border border-[#33302C] p-8 md:p-10 shadow-2xl relative space-y-7">
        <div className="text-center space-y-2">
          <span className="text-[10px] uppercase tracking-[0.28em] text-[#DFC27D] font-medium block">
            Immerse Lume · Executive Portal
          </span>
          <h1 className="font-serif text-3xl font-normal text-white tracking-wide">
            Reset Your Password
          </h1>
          <p className="text-xs text-[#8A7E72] font-light">
            {state === 'success'
              ? 'Administrator Password Updated'
              : state === 'error'
              ? 'Recovery Link Unavailable'
              : 'Choose a strong new password for your administrator account'}
          </p>
        </div>

        {state === 'verifying' && (
          <div className="py-10 flex flex-col items-center justify-center text-center space-y-4">
            <Loader2 className="w-7 h-7 text-[#DFC27D] animate-spin" />
            <div className="space-y-1">
              <p className="text-xs uppercase tracking-[0.18em] text-[#EAE3D2]">
                Verifying Recovery Link
              </p>
              <p className="text-[11px] text-[#8A7E72] font-light">
                Establishing a secure password recovery session...
              </p>
            </div>
          </div>
        )}

        {state === 'error' && (
          <div className="space-y-6">
            <div className="p-4 bg-red-950/80 border border-red-800 text-red-200 text-xs flex items-start gap-3 leading-relaxed">
              <AlertCircle className="w-4 h-4 shrink-0 text-red-400 mt-0.5" />
              <div className="space-y-1">
                <p className="font-medium text-red-100">Unable to Reset Password</p>
                <p className="text-[11px] text-red-200/90">
                  {fatalError ||
                    'This password recovery link is invalid, expired, or has already been used.'}
                </p>
                {diagnosticCode && (
                  <p className="text-[10px] font-mono text-red-300/75 pt-1">
                    Ref: {diagnosticCode}
                  </p>
                )}
              </div>
            </div>

            <p className="text-[11px] text-[#8A7E72] font-light leading-relaxed">
              For security, password recovery links are single-use and expire shortly after they are sent. Request a fresh recovery link from your Supabase Authentication dashboard and open the newest email.
            </p>

            <div className="space-y-3 pt-1">
              <button
                type="button"
                onClick={onGoToAdmin}
                className="w-full py-3.5 bg-[#DFC27D] hover:bg-[#C29B38] text-[#1C1B1A] text-xs uppercase tracking-[0.2em] font-semibold transition-colors flex items-center justify-center gap-2 cursor-pointer"
              >
                <KeyRound className="w-3.5 h-3.5" />
                <span>Go to Admin Sign In</span>
              </button>

              <button
                type="button"
                onClick={onBackToWebsite}
                className="w-full py-3 bg-[#1C1B1A] hover:bg-[#2C2A28] border border-[#33302C] text-[#EAE3D2] text-xs uppercase tracking-[0.18em] transition-colors cursor-pointer"
              >
                Return to Website
              </button>
            </div>
          </div>
        )}

        {state === 'success' && (
          <div className="space-y-6">
            <div className="p-4 bg-emerald-950/80 border border-emerald-800 text-emerald-200 text-xs flex items-start gap-3 leading-relaxed">
              <CheckCircle2 className="w-5 h-5 shrink-0 text-emerald-400 mt-0.5" />
              <div className="space-y-1">
                <p className="font-medium text-emerald-100">Password Updated Successfully</p>
                <p className="text-[11px] text-emerald-200/90">
                  Your new administrator password is now active and all previous sessions have been closed. Redirecting you to the sign-in page...
                </p>
              </div>
            </div>

            <button
              type="button"
              onClick={() => {
                if (redirectTimerRef.current !== null) {
                  window.clearTimeout(redirectTimerRef.current);
                  redirectTimerRef.current = null;
                }
                onSuccessRedirectToAdmin();
              }}
              className="w-full py-3.5 bg-[#DFC27D] hover:bg-[#C29B38] text-[#1C1B1A] text-xs uppercase tracking-[0.2em] font-semibold transition-colors flex items-center justify-center gap-2 cursor-pointer"
            >
              <KeyRound className="w-3.5 h-3.5" />
              <span>Continue to Admin Sign In</span>
            </button>
          </div>
        )}

        {(state === 'ready' || state === 'submitting') && (
          <form onSubmit={handleSubmit} className="space-y-5">
            <div className="p-3 bg-[#1C1B1A] border border-[#DFC27D]/30 text-xs text-[#EAE3D2] flex items-start gap-2.5">
              <ShieldCheck className="w-4 h-4 text-[#DFC27D] shrink-0 mt-0.5" />
              <div>
                <p className="font-medium text-[#DFC27D] uppercase tracking-wider text-[10px]">
                  Recovery Session Verified
                </p>
                <p className="text-[11px] text-[#8A7E72] mt-0.5">
                  {maskedEmail
                    ? `Updating password for ${maskedEmail}`
                    : 'Choose a strong new password for your administrator account.'}
                </p>
              </div>
            </div>

            {formError && (
              <div className="p-3 bg-red-950/80 border border-red-800 text-red-200 text-xs flex items-center gap-2">
                <AlertCircle className="w-4 h-4 shrink-0 text-red-400" />
                <span>{formError}</span>
              </div>
            )}

            <div>
              <label
                htmlFor="recovery-new-password"
                className="block text-[11px] uppercase tracking-[0.16em] font-medium text-[#EAE3D2] mb-1.5"
              >
                New Password
              </label>
              <div className="relative">
                <input
                  id="recovery-new-password"
                  type={showNewPass ? 'text' : 'password'}
                  required
                  minLength={8}
                  maxLength={128}
                  autoComplete="new-password"
                  disabled={state === 'submitting'}
                  value={newPassword}
                  onChange={(e) => {
                    setNewPassword(e.target.value);
                    if (formError) setFormError(null);
                  }}
                  placeholder="Enter new password"
                  className="w-full pl-10 pr-10 py-3 bg-[#1C1B1A] border border-[#33302C] text-xs text-white placeholder-[#5C5854] focus:outline-hidden focus:border-[#DFC27D] transition-colors disabled:opacity-50"
                />
                <Lock className="w-4 h-4 text-[#8A7E72] absolute left-3.5 top-3.5" />
                <button
                  type="button"
                  onClick={() => setShowNewPass((prev) => !prev)}
                  className="absolute right-3 top-3 text-[#8A7E72] hover:text-white cursor-pointer"
                  aria-label={showNewPass ? 'Hide new password' : 'Show new password'}
                >
                  {showNewPass ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <div>
              <div className="flex items-center justify-between mb-1.5">
                <label
                  htmlFor="recovery-confirm-password"
                  className="block text-[11px] uppercase tracking-[0.16em] font-medium text-[#EAE3D2]"
                >
                  Confirm New Password
                </label>
                {confirmPassword.length > 0 && (
                  <span
                    className={`text-[10px] font-mono ${
                      validation.checks.matches ? 'text-emerald-400' : 'text-red-400'
                    }`}
                  >
                    {validation.checks.matches ? 'Matches' : 'Does not match'}
                  </span>
                )}
              </div>
              <div className="relative">
                <input
                  id="recovery-confirm-password"
                  type={showConfirmPass ? 'text' : 'password'}
                  required
                  minLength={8}
                  maxLength={128}
                  autoComplete="new-password"
                  disabled={state === 'submitting'}
                  value={confirmPassword}
                  onChange={(e) => {
                    setConfirmPassword(e.target.value);
                    if (formError) setFormError(null);
                  }}
                  placeholder="Confirm new password"
                  className="w-full pl-10 pr-10 py-3 bg-[#1C1B1A] border border-[#33302C] text-xs text-white placeholder-[#5C5854] focus:outline-hidden focus:border-[#DFC27D] transition-colors disabled:opacity-50"
                />
                <Lock className="w-4 h-4 text-[#8A7E72] absolute left-3.5 top-3.5" />
                <button
                  type="button"
                  onClick={() => setShowConfirmPass((prev) => !prev)}
                  className="absolute right-3 top-3 text-[#8A7E72] hover:text-white cursor-pointer"
                  aria-label={showConfirmPass ? 'Hide confirm password' : 'Show confirm password'}
                >
                  {showConfirmPass ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <ul className="p-3 bg-[#1C1B1A] border border-[#33302C] grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-[11px]">
              {requirements.map((req) => (
                <li
                  key={req.label}
                  className={`flex items-center gap-1.5 ${
                    req.met ? 'text-emerald-400' : 'text-[#8A7E72]'
                  }`}
                >
                  <Check
                    className={`w-3 h-3 shrink-0 ${
                      req.met ? 'opacity-100 text-emerald-400' : 'opacity-30'
                    }`}
                  />
                  <span>{req.label}</span>
                </li>
              ))}
            </ul>

            <button
              type="submit"
              disabled={state === 'submitting' || !validation.valid}
              className="w-full py-3.5 bg-[#DFC27D] hover:bg-[#C29B38] text-[#1C1B1A] text-xs uppercase tracking-[0.2em] font-semibold transition-colors flex items-center justify-center gap-2 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
            >
              {state === 'submitting' ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  <span>Updating Password...</span>
                </>
              ) : (
                <>
                  <KeyRound className="w-3.5 h-3.5" />
                  <span>Update Password</span>
                </>
              )}
            </button>
          </form>
        )}
      </div>
    </div>
  );
};
