import React, { useState, useEffect } from 'react';
import { loginUser, fetchSetupStatus, setupInitialAdmin, SetupStatusResponse } from '../../services/api';
import { Lock, Mail, User, AlertCircle, ArrowLeft, KeyRound, ShieldCheck, CheckCircle2 } from 'lucide-react';

interface AdminLoginProps {
  onLoginSuccess: (user: any) => void;
  onBackToWebsite: () => void;
  initialNotice?: string | null;
}

export const AdminLogin: React.FC<AdminLoginProps> = ({
  onLoginSuccess,
  onBackToWebsite,
  initialNotice
}) => {
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');

  // First-run local setup state (only active in non-production local mode before first admin exists)
  const [setupStatus, setSetupStatus] = useState<SetupStatusResponse | null>(null);
  const [setupEmail, setSetupEmail] = useState('');
  const [setupUsername, setSetupUsername] = useState('');
  const [setupPassword, setSetupPassword] = useState('');
  const [setupConfirmPassword, setSetupConfirmPassword] = useState('');

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    fetchSetupStatus()
      .then((status) => {
        if (active) setSetupStatus(status);
      })
      .catch(() => {
        // Default cleanly to standard login view if check fails
      });
    return () => {
      active = false;
    };
  }, []);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);

    try {
      const res = await loginUser(identifier, password);
      onLoginSuccess(res.user);
    } catch (err: any) {
      setError(err.message || 'Invalid administrative credentials');
    } finally {
      setLoading(false);
    }
  };

  const handleInitialSetup = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (setupPassword.trim().length < 8) {
      setError('Administrator password must be at least 8 characters long.');
      return;
    }
    if (setupPassword.trim() !== setupConfirmPassword.trim()) {
      setError('Password and confirmation password do not match.');
      return;
    }

    setLoading(true);
    try {
      const res = await setupInitialAdmin({
        email: setupEmail,
        username: setupUsername || undefined,
        password: setupPassword.trim()
      });
      onLoginSuccess(res.user);
    } catch (err: any) {
      setError(err.message || 'Failed to initialize administrator account');
    } finally {
      setLoading(false);
    }
  };

  const isSupabaseMode = setupStatus?.supabaseConfigured ?? true;
  const needsSetup = Boolean(setupStatus && !setupStatus.supabaseConfigured && setupStatus.needsSetup);
  const productionBlocked = Boolean(setupStatus?.productionBlocked);

  return (
    <div className="min-h-screen bg-[#1C1B1A] flex flex-col justify-center items-center px-4 py-12 relative text-left">
      {/* Top back button */}
      <button
        onClick={onBackToWebsite}
        className="absolute top-6 left-6 text-xs uppercase tracking-[0.2em] text-[#8A7E72] hover:text-[#DFC27D] transition-colors flex items-center gap-2 cursor-pointer"
      >
        <ArrowLeft className="w-4 h-4" />
        <span>Return to Public Website</span>
      </button>

      <div className="w-full max-w-md bg-[#242220] border border-[#33302C] p-8 md:p-10 shadow-2xl relative space-y-8">
        <div className="text-center space-y-2">
          <span className="text-[10px] uppercase tracking-[0.28em] text-[#DFC27D] font-medium block">
            Executive Portal
          </span>
          <h1 className="font-serif text-3xl font-normal text-white tracking-wide">
            IMMERSE LUME
          </h1>
          <p className="text-xs text-[#8A7E72] font-light">
            Content Management & Catalogue Control System
          </p>
        </div>

        {productionBlocked && (
          <div className="p-3 bg-amber-950/70 border border-amber-800 text-amber-200 text-xs flex items-start gap-2">
            <AlertCircle className="w-4 h-4 shrink-0 text-amber-400 mt-0.5" />
            <span>
              Server authentication requires Supabase environment variables (`SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY`) to be configured in production.
            </span>
          </div>
        )}

        {initialNotice && !error && (
          <div className="p-3 bg-emerald-950/80 border border-emerald-800 text-emerald-200 text-xs flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
            <span>{initialNotice}</span>
          </div>
        )}

        {error && (
          <div className="p-3 bg-red-950/80 border border-red-800 text-red-200 text-xs flex items-center gap-2">
            <AlertCircle className="w-4 h-4 shrink-0 text-red-400" />
            <span>{error}</span>
          </div>
        )}

        {needsSetup ? (
          <form onSubmit={handleInitialSetup} className="space-y-4">
            <div className="p-3 bg-[#1C1B1A] border border-[#DFC27D]/30 text-xs text-[#EAE3D2] flex items-start gap-2.5">
              <ShieldCheck className="w-4 h-4 text-[#DFC27D] shrink-0 mt-0.5" />
              <div>
                <p className="font-medium text-[#DFC27D] uppercase tracking-wider text-[10px]">
                  First-Run Local Administrator Setup
                </p>
                <p className="text-[11px] text-[#8A7E72] mt-0.5">
                  Create your super administrator account for this local environment.
                </p>
              </div>
            </div>

            <div>
              <label className="block text-[11px] uppercase tracking-[0.16em] font-medium text-[#EAE3D2] mb-1.5">
                Administrator Email
              </label>
              <div className="relative">
                <input
                  type="email"
                  required
                  value={setupEmail}
                  onChange={(e) => setSetupEmail(e.target.value)}
                  placeholder="Enter administrator email"
                  className="w-full pl-10 pr-4 py-3 bg-[#1C1B1A] border border-[#33302C] text-xs text-white placeholder-[#5C5854] focus:outline-hidden focus:border-[#DFC27D] transition-colors"
                />
                <Mail className="w-4 h-4 text-[#8A7E72] absolute left-3.5 top-3.5" />
              </div>
            </div>

            <div>
              <label className="block text-[11px] uppercase tracking-[0.16em] font-medium text-[#EAE3D2] mb-1.5">
                Username
              </label>
              <div className="relative">
                <input
                  type="text"
                  required
                  minLength={3}
                  value={setupUsername}
                  onChange={(e) => setSetupUsername(e.target.value)}
                  placeholder="Choose a username (min 3 characters)"
                  className="w-full pl-10 pr-4 py-3 bg-[#1C1B1A] border border-[#33302C] text-xs text-white placeholder-[#5C5854] focus:outline-hidden focus:border-[#DFC27D] transition-colors"
                />
                <User className="w-4 h-4 text-[#8A7E72] absolute left-3.5 top-3.5" />
              </div>
            </div>

            <div>
              <label className="block text-[11px] uppercase tracking-[0.16em] font-medium text-[#EAE3D2] mb-1.5">
                Password
              </label>
              <div className="relative">
                <input
                  type="password"
                  required
                  minLength={8}
                  value={setupPassword}
                  onChange={(e) => setSetupPassword(e.target.value)}
                  placeholder="Minimum 8 characters"
                  className="w-full pl-10 pr-4 py-3 bg-[#1C1B1A] border border-[#33302C] text-xs text-white placeholder-[#5C5854] focus:outline-hidden focus:border-[#DFC27D] transition-colors"
                />
                <Lock className="w-4 h-4 text-[#8A7E72] absolute left-3.5 top-3.5" />
              </div>
            </div>

            <div>
              <label className="block text-[11px] uppercase tracking-[0.16em] font-medium text-[#EAE3D2] mb-1.5">
                Confirm Password
              </label>
              <div className="relative">
                <input
                  type="password"
                  required
                  minLength={8}
                  value={setupConfirmPassword}
                  onChange={(e) => setSetupConfirmPassword(e.target.value)}
                  placeholder="Re-enter password"
                  className="w-full pl-10 pr-4 py-3 bg-[#1C1B1A] border border-[#33302C] text-xs text-white placeholder-[#5C5854] focus:outline-hidden focus:border-[#DFC27D] transition-colors"
                />
                <Lock className="w-4 h-4 text-[#8A7E72] absolute left-3.5 top-3.5" />
              </div>
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full py-3.5 bg-[#DFC27D] hover:bg-[#C29B38] text-[#1C1B1A] text-xs uppercase tracking-[0.2em] font-semibold transition-colors flex items-center justify-center gap-2 cursor-pointer disabled:opacity-50"
            >
              {loading ? (
                <span>Creating Administrator...</span>
              ) : (
                <>
                  <KeyRound className="w-3.5 h-3.5" />
                  <span>Initialize Admin Account</span>
                </>
              )}
            </button>
          </form>
        ) : (
          <form onSubmit={handleLogin} className="space-y-5">
            <div>
              <label className="block text-[11px] uppercase tracking-[0.16em] font-medium text-[#EAE3D2] mb-1.5">
                {isSupabaseMode ? 'Administrator Email' : 'Email or Username'}
              </label>
              <div className="relative">
                <input
                  type={isSupabaseMode ? 'email' : 'text'}
                  required
                  autoComplete="username"
                  value={identifier}
                  onChange={(e) => setIdentifier(e.target.value)}
                  placeholder={isSupabaseMode ? 'Enter your administrator email' : 'Enter your email or username'}
                  className="w-full pl-10 pr-4 py-3 bg-[#1C1B1A] border border-[#33302C] text-xs text-white placeholder-[#5C5854] focus:outline-hidden focus:border-[#DFC27D] transition-colors"
                />
                {isSupabaseMode ? (
                  <Mail className="w-4 h-4 text-[#8A7E72] absolute left-3.5 top-3.5" />
                ) : (
                  <User className="w-4 h-4 text-[#8A7E72] absolute left-3.5 top-3.5" />
                )}
              </div>
            </div>

            <div>
              <label className="block text-[11px] uppercase tracking-[0.16em] font-medium text-[#EAE3D2] mb-1.5">
                Password
              </label>
              <div className="relative">
                <input
                  type="password"
                  required
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter your password"
                  className="w-full pl-10 pr-4 py-3 bg-[#1C1B1A] border border-[#33302C] text-xs text-white placeholder-[#5C5854] focus:outline-hidden focus:border-[#DFC27D] transition-colors"
                />
                <Lock className="w-4 h-4 text-[#8A7E72] absolute left-3.5 top-3.5" />
              </div>
            </div>

            <button
              type="submit"
              disabled={loading || productionBlocked}
              className="w-full py-3.5 bg-[#DFC27D] hover:bg-[#C29B38] text-[#1C1B1A] text-xs uppercase tracking-[0.2em] font-semibold transition-colors flex items-center justify-center gap-2 cursor-pointer disabled:opacity-50"
            >
              {loading ? (
                <span>Authenticating...</span>
              ) : (
                <>
                  <KeyRound className="w-3.5 h-3.5" />
                  <span>Sign In To Admin</span>
                </>
              )}
            </button>
          </form>
        )}
      </div>
    </div>
  );
};
