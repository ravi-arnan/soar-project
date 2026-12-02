'use client';

import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { WuiCallOut } from '@/components/wui/WuiPrimitives';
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
  title: string;
  description?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <div className="min-h-screen bg-[#FAFBFD] text-[#1A1C21] flex flex-col items-center justify-center p-4">
      <div className="w-full max-w-[380px] space-y-5">
        <div className="flex justify-center">
          <WazuhLogo className="h-[24px] text-[#1A1C21]" width={112} height={27} />
        </div>

        <section className="bg-white border border-[#D3DAE6] rounded-[4px] p-6 space-y-4">
          <div className="space-y-1">
            <h1 className="text-[16px] font-semibold text-[#1A1C21] leading-snug">{title}</h1>
            {description && <div className="text-[12px] text-[#535966] leading-relaxed">{description}</div>}
          </div>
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
          className="w-full h-9 px-3 text-[14px] font-mono tabular-nums tracking-[0.2em] bg-white border border-[#D3DAE6] rounded-[4px] focus:outline-none focus:border-[#006BB4]"
        />
      </div>

      <button
        type="submit"
        disabled={submitting || (useRecovery ? code.trim().length < 8 : code.trim().length !== 6)}
        className="w-full h-9 px-4 text-[13px] font-medium text-white bg-[#006BB4] hover:bg-[#00538C] disabled:opacity-50 rounded-[4px] transition-colors cursor-pointer"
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
          className="text-[#006BB4] hover:underline cursor-pointer"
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
      title={mfaChallenge ? 'Verifikasi dua langkah' : 'Masuk ke Wazuh'}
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
          <div>
            <label className="block text-[12px] font-medium text-[#1A1C21] mb-1.5">Username</label>
            <input
              type="text"
              required
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="w-full h-9 px-3 text-[13px] bg-white border border-[#D3DAE6] rounded-[4px] focus:outline-none focus:border-[#006BB4]"
            />
          </div>
          <div>
            <label className="block text-[12px] font-medium text-[#1A1C21] mb-1.5">Password</label>
            <input
              type="password"
              required
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full h-9 px-3 text-[13px] bg-white border border-[#D3DAE6] rounded-[4px] focus:outline-none focus:border-[#006BB4]"
            />
          </div>
          <button
            type="submit"
            disabled={submitting}
            className="w-full h-9 px-4 text-[13px] font-medium text-white bg-[#006BB4] hover:bg-[#00538C] disabled:opacity-50 rounded-[4px] transition-colors cursor-pointer"
          >
            {submitting ? 'Memverifikasi...' : 'Log in'}
          </button>
        </form>
      )}
    </AuthGateShell>
  );
}
