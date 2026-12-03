'use client';

import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { WuiCallOut } from '@/components/wui/WuiPrimitives';
import { WuiIcon } from '@/components/wui/WuiIcon';
import { WazuhLogo } from '@/components/wazuh/WazuhLogo';

export type AuthRole = 'admin' | 'analyst' | 'viewer';

export interface AuthUser {
  username: string;
  role: AuthRole;
  email?: string;
  name?: string;
  totp_enabled?: boolean;
}

interface AuthContextValue {
  user: AuthUser | null;
  pendingUser: AuthUser | null;
  role: AuthRole | null;
  authenticated: boolean;
  mfaRequired: boolean;
  loading: boolean;
  refreshAuth: () => Promise<void>;
  setAuthenticatedUser: (user: AuthUser | null) => void;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue>({
  user: null,
  pendingUser: null,
  role: null,
  authenticated: false,
  mfaRequired: false,
  loading: true,
  refreshAuth: async () => {},
  setAuthenticatedUser: () => {},
  logout: async () => {},
});

export function useAuth(): AuthContextValue {
  return useContext(AuthContext);
}

type SessionProbeResult =
  | { status: 'ok'; user: AuthUser | null; mfaRequired: boolean; pendingUser: AuthUser | null }
  | { status: 'redirect' };

async function probeSession(): Promise<SessionProbeResult> {
  const res = await fetch('/api/auth/me', { cache: 'no-store', redirect: 'manual' });
  if (res.type === 'opaqueredirect') {
    return { status: 'redirect' };
  }
  if (!res.ok) {
    return { status: 'ok', user: null, mfaRequired: false, pendingUser: null };
  }
  const data = (await res.json()) as {
    authenticated?: boolean;
    mfa_required?: boolean;
    user?: AuthUser | null;
  };
  if (data.mfa_required && data.user) {
    return { status: 'ok', user: null, mfaRequired: true, pendingUser: data.user };
  }
  return {
    status: 'ok',
    user: data.authenticated && data.user ? data.user : null,
    mfaRequired: false,
    pendingUser: null,
  };
}

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [pendingUser, setPendingUser] = useState<AuthUser | null>(null);
  const [mfaRequired, setMfaRequired] = useState(false);
  const [loading, setLoading] = useState(true);

  const applyProbe = useCallback((result: Exclude<SessionProbeResult, { status: 'redirect' }>) => {
    setUser(result.user);
    setPendingUser(result.pendingUser);
    setMfaRequired(result.mfaRequired);
    setLoading(false);
  }, []);

  const refreshAuth = useCallback(async () => {
    try {
      const result = await probeSession();
      if (result.status === 'redirect') {
        window.location.reload();
        return;
      }
      applyProbe(result);
    } catch {
      setUser(null);
      setPendingUser(null);
      setMfaRequired(false);
      setLoading(false);
    }
  }, [applyProbe]);

  const setAuthenticatedUser = useCallback((nextUser: AuthUser | null) => {
    setUser(nextUser);
    if (nextUser) {
      setPendingUser(null);
      setMfaRequired(false);
    }
  }, []);

  const logout = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch('/api/auth/logout', {
        method: 'POST',
        credentials: 'same-origin',
        redirect: 'manual',
      });
      if (res.type === 'opaqueredirect') {
        window.location.reload();
        return;
      }
      const data = await res.json().catch(() => null);
      if (data && typeof data.logoutUrl === 'string' && data.logoutUrl) {
        window.location.assign(data.logoutUrl);
        return;
      }
      setUser(null);
      setPendingUser(null);
      setMfaRequired(false);
      setLoading(false);
    } catch {
      setUser(null);
      setPendingUser(null);
      setMfaRequired(false);
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    probeSession()
      .then((result) => {
        if (cancelled) return;
        if (result.status === 'redirect') {
          window.location.reload();
          return;
        }
        applyProbe(result);
      })
      .catch(() => {
        if (!cancelled) {
          setUser(null);
          setPendingUser(null);
          setMfaRequired(false);
          setLoading(false);
        }
      });

    const handlePageShow = (event: PageTransitionEvent) => {
      if (event.persisted) {
        setLoading(true);
        void refreshAuth();
      }
    };
    window.addEventListener('pageshow', handlePageShow);

    return () => {
      cancelled = true;
      window.removeEventListener('pageshow', handlePageShow);
    };
  }, [applyProbe, refreshAuth]);

  return (
    <AuthContext.Provider
      value={{
        user,
        pendingUser,
        role: user?.role ?? null,
        authenticated: Boolean(user),
        mfaRequired,
        loading,
        refreshAuth,
        setAuthenticatedUser,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

function AuthGateShell({
  title,
  description,
  children,
}: {
  title?: string;
  description?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <div className="min-h-screen bg-[#3585F8] text-[#1A1C21] flex flex-col items-center justify-center px-4 py-8">
      <div className="w-full max-w-[390px] flex flex-col items-center">
        <div className="mb-7 flex flex-col items-center text-center space-y-2.5">
          <WazuhLogo className="h-[46px] w-auto text-white" width={193} height={46} dotColor="#000000" />
          <p className="text-[15px] font-medium text-white tracking-[-0.01em] select-none">
            The Open Source Security Platform
          </p>
        </div>

        <section className="w-full bg-white border border-white/80 rounded-[4px] shadow-[0_12px_32px_rgba(11,45,107,0.18)] p-6 space-y-4">
          {(title || description) && (
            <div className="space-y-1">
              {title && <h1 className="text-[15px] font-semibold text-[#1A1C21] leading-snug">{title}</h1>}
              {description && <div className="text-[12px] text-[#535966] leading-relaxed">{description}</div>}
            </div>
          )}
          {children}
        </section>
      </div>
    </div>
  );
}

function MfaVerifyForm({
  mfaToken,
  secondaryActionLabel,
  onSecondaryAction,
  onSuccess,
}: {
  mfaToken?: string;
  secondaryActionLabel: string;
  onSecondaryAction: () => void | Promise<void>;
  onSuccess: (user?: AuthUser) => void | Promise<void>;
}) {
  const [useRecovery, setUseRecovery] = useState(false);
  const [code, setCode] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = code.trim();
    if (!trimmed) return;
    setSubmitting(true);
    setError(null);
    try {
      const payload: Record<string, string> = { code: trimmed };
      if (mfaToken) payload.mfa_token = mfaToken;
      const res = await fetch('/api/auth/mfa/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = (await res.json().catch(() => ({}))) as {
        success?: boolean;
        user?: AuthUser;
        error?: string;
      };
      if (!res.ok || !data.success) {
        setError(data.error || `Verifikasi gagal (HTTP ${res.status})`);
        return;
      }
      await onSuccess(data.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gagal menghubungi server');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <form onSubmit={handleSubmit} className="space-y-4">
      {error && <WuiCallOut tone="danger">{error}</WuiCallOut>}

      <div>
        <label className="block text-[12px] font-medium text-[#1A1C21] mb-1.5">
          {useRecovery ? 'Recovery code' : 'Kode autentikator (6 digit)'}
        </label>
        <div className="flex items-center h-10 bg-white border border-[#D3DAE6] rounded-[4px] focus-within:border-[#3595F9] transition-colors">
          <span className="pl-3 pr-2 text-[#69707D] flex items-center">
            <WuiIcon type="lock" size="s" />
          </span>
          <input
            type="text"
            autoFocus
            required
            autoComplete="one-time-code"
            inputMode={useRecovery ? 'text' : 'numeric'}
            maxLength={useRecovery ? 16 : 6}
            placeholder={useRecovery ? 'ABCD-EFGH' : '000000'}
            value={code}
            onChange={(e) => {
              const val = e.target.value;
              setCode(useRecovery ? val.toUpperCase() : val.replace(/\D/g, '').slice(0, 6));
            }}
            className="w-full h-full pr-3 text-[14px] font-mono tabular-nums tracking-[0.2em] bg-transparent focus:outline-none"
          />
        </div>
      </div>

      <button
        type="submit"
        disabled={submitting || (useRecovery ? code.trim().length < 8 : code.trim().length !== 6)}
        className="w-full h-9 px-4 text-[13px] font-medium text-white bg-[#3595F9] hover:bg-[#2282EA] disabled:bg-[#82B9FA] disabled:cursor-not-allowed rounded-[4px] transition-colors cursor-pointer"
      >
        {submitting ? 'Memverifikasi...' : 'Verifikasi'}
      </button>

      <div className="flex items-center justify-between text-[12px]">
        <button
          type="button"
          onClick={() => {
            setUseRecovery((prev) => !prev);
            setCode('');
            setError(null);
          }}
          className="text-[#2580E8] hover:underline cursor-pointer"
        >
          {useRecovery ? 'Pakai kode autentikator' : 'Pakai recovery code'}
        </button>
        <button
          type="button"
          onClick={onSecondaryAction}
          className="text-[#535966] hover:text-[#1A1C21] hover:underline cursor-pointer"
        >
          {secondaryActionLabel}
        </button>
      </div>
    </form>
  );
}

export function MfaChallengeGate() {
  const { pendingUser, refreshAuth, setAuthenticatedUser, logout } = useAuth();
  const identityLabel = pendingUser?.email || pendingUser?.username || '';

  return (
    <AuthGateShell
      title="Verifikasi dua langkah"
      description={
        <>
          Masukkan kode 6-digit dari aplikasi Authenticator untuk{' '}
          <span className="font-medium text-[#1A1C21]">{identityLabel}</span>.
        </>
      }
    >
      <MfaVerifyForm
        secondaryActionLabel="Keluar"
        onSecondaryAction={logout}
        onSuccess={async (verifiedUser) => {
          if (verifiedUser) setAuthenticatedUser(verifiedUser);
          await refreshAuth();
        }}
      />
    </AuthGateShell>
  );
}

export function LoginGate() {
  const { setAuthenticatedUser, refreshAuth } = useAuth();
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [mfaChallenge, setMfaChallenge] = useState<{ token: string; user: AuthUser } | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: username.trim(), password }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        success?: boolean;
        mfa_required?: boolean;
        mfa_token?: string;
        user?: AuthUser;
        error?: string;
      };
      if (!res.ok || !data.success || !data.user) {
        setError(data.error || `Login gagal (HTTP ${res.status})`);
        return;
      }
      if (data.mfa_required && data.mfa_token) {
        setMfaChallenge({ token: data.mfa_token, user: data.user });
        return;
      }
      setAuthenticatedUser(data.user);
      await refreshAuth();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gagal menghubungi server autentikasi');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthGateShell
      title={mfaChallenge ? 'Verifikasi dua langkah' : undefined}
      description={
        mfaChallenge ? (
          <>
            Masukkan kode 6-digit dari aplikasi Authenticator untuk{' '}
            <span className="font-medium text-[#1A1C21]">
              {mfaChallenge.user.email || mfaChallenge.user.username}
            </span>
            .
          </>
        ) : undefined
      }
    >
      {mfaChallenge ? (
        <MfaVerifyForm
          mfaToken={mfaChallenge.token}
          secondaryActionLabel="Kembali"
          onSecondaryAction={() => {
            setMfaChallenge(null);
            setPassword('');
            setError(null);
          }}
          onSuccess={async (verifiedUser) => {
            if (verifiedUser) setAuthenticatedUser(verifiedUser);
            await refreshAuth();
          }}
        />
      ) : (
        <form onSubmit={handleSubmit} className="space-y-4">
          {error && <WuiCallOut tone="danger">{error}</WuiCallOut>}
          <div className="flex items-center h-10 bg-white border border-[#D3DAE6] rounded-[4px] focus-within:border-[#3595F9] transition-colors">
            <span className="pl-3 pr-2 text-[#69707D] flex items-center">
              <WuiIcon type="user" size="s" />
            </span>
            <input
              type="text"
              required
              aria-label="Username"
              placeholder="Username"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="w-full h-full pr-3 text-[13px] bg-transparent focus:outline-none"
            />
          </div>
          <div className="flex items-center h-10 bg-white border border-[#D3DAE6] rounded-[4px] focus-within:border-[#3595F9] overflow-hidden transition-colors">
            <span className="pl-3 pr-2 text-[#69707D] flex items-center">
              <WuiIcon type="lock" size="s" />
            </span>
            <input
              type={showPassword ? 'text' : 'password'}
              required
              aria-label="Password"
              placeholder="Password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full h-full pr-2 text-[13px] bg-transparent focus:outline-none"
            />
            <button
              type="button"
              onClick={() => setShowPassword((prev) => !prev)}
              aria-label={showPassword ? 'Sembunyikan password' : 'Tampilkan password'}
              className="h-full px-3 bg-[#F3F6FA] hover:bg-[#E7ECF4] border-l border-[#D3DAE6] text-[#2580E8] flex items-center justify-center transition-colors cursor-pointer"
            >
              <WuiIcon type={showPassword ? 'eyeClosed' : 'eye'} size="s" />
            </button>
          </div>
          <button
            type="submit"
            disabled={submitting}
            className="w-full h-9 px-4 text-[13px] font-medium text-white bg-[#3595F9] hover:bg-[#2282EA] disabled:bg-[#82B9FA] disabled:cursor-not-allowed rounded-[4px] transition-colors cursor-pointer"
          >
            {submitting ? 'Memverifikasi...' : 'Log in'}
          </button>
        </form>
      )}
    </AuthGateShell>
  );
}
