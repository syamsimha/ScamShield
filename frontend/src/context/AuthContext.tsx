import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import type { Session } from '@supabase/supabase-js';
import { isSupabaseConfigured, supabase } from '../lib/supabase';
import { clearAccessToken, setAccessToken, setAuthSessionProfile } from '../api/authSession';
import { fetchAuthMe } from '../api/scanService';
import { AuthMeResponse, ScanServiceError } from '../types/scan';

interface AuthContextValue {
  user: AuthMeResponse | null;
  isLoading: boolean;
  isAuthenticated: boolean;
  isPasswordRecovery: boolean;
  authError: string | null;
  clearPasswordRecovery: () => void;
  clearAuthError: () => void;
  refreshProfile: () => Promise<void>;
  signOut: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<AuthMeResponse | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [isPasswordRecovery, setIsPasswordRecovery] = useState<boolean>(() => {
    if (typeof window === 'undefined') return false;
    return (
      window.location.hash.includes('type=recovery') ||
      window.location.search.includes('type=recovery')
    );
  });
  const [authError, setAuthError] = useState<string | null>(null);

  const lastSyncedTokenRef = useRef<string | null>(null);

  const syncSessionWithBackend = useCallback(async (session: Session | null, force = false) => {
    if (!session?.access_token) {
      lastSyncedTokenRef.current = null;
      clearAccessToken();
      setUser(null);
      return;
    }

    if (!force && lastSyncedTokenRef.current === session.access_token) {
      return;
    }
    lastSyncedTokenRef.current = session.access_token;

    setAccessToken(session.access_token);
    try {
      const me = await fetchAuthMe();
      if (!me.is_authenticated) {
        clearAccessToken();
        setUser(null);
        return;
      }
      if (me.account_status === 'SUSPENDED') {
        if (supabase) {
          await supabase.auth.signOut();
        }
        clearAccessToken();
        setUser(null);
        setAuthError('Your account has been suspended. Please contact an administrator.');
        return;
      }
      setUser(me);
      setAuthSessionProfile({
        userId: me.user_id ?? null,
        email: me.email ?? null,
        fullName: me.full_name ?? null,
        role: me.role,
      });
      setAuthError(null);
    } catch (err: unknown) {
      if (err instanceof ScanServiceError && (err.status === 401 || err.status === 403)) {
        if (supabase) {
          await supabase.auth.signOut();
        }
        clearAccessToken();
        setUser(null);
        setAuthError(err.message || 'Authentication session could not be verified.');
      } else {
        // Fallback to verified Supabase session metadata if backend is temporarily unreachable
        const appMeta = session.user?.app_metadata || {};
        const userMeta = session.user?.user_metadata || {};
        const fallbackRole = String(appMeta.role || 'USER').toUpperCase();
        const safeEmail = session.user?.email?.trim() || null;
        const fallbackName =
          (userMeta.full_name as string) ||
          (userMeta.name as string) ||
          safeEmail?.split('@')[0] ||
          'Authenticated User';
        const fallbackUser: AuthMeResponse = {
          is_authenticated: true,
          user_id: session.user?.id ?? null,
          email: safeEmail,
          full_name: fallbackName,
          role: fallbackRole,
          account_status: String(appMeta.account_status || 'ACTIVE').toUpperCase(),
          auth_provider: String(appMeta.provider || 'email').toUpperCase(),
          permissions: [],
        };
        setUser(fallbackUser);
        setAuthSessionProfile({
          userId: fallbackUser.user_id ?? null,
          email: fallbackUser.email ?? null,
          fullName: fallbackUser.full_name ?? null,
          role: fallbackUser.role,
        });
      }
    }
  }, []);

  useEffect(() => {
    if (!isSupabaseConfigured || !supabase) {
      setIsLoading(false);
      return;
    }

    let isMounted = true;

    // Surface OAuth cancellation / error parameters from redirect URL
    if (typeof window !== 'undefined') {
      const params = new URLSearchParams(window.location.search);
      const hashParams = new URLSearchParams(window.location.hash.replace(/^#/, ''));
      const oauthError =
        params.get('error_description') ||
        params.get('error') ||
        hashParams.get('error_description') ||
        hashParams.get('error');
      if (oauthError) {
        const decoded = decodeURIComponent(oauthError.replace(/\+/g, ' '));
        const errorReason = params.get('error_reason') || hashParams.get('error_reason');
        setAuthError(
          decoded === 'access_denied' || errorReason === 'user_denied'
            ? 'Sign-in was cancelled or access was denied.'
            : decoded,
        );
        window.history.replaceState(null, '', window.location.pathname);
      }
    }

    supabase.auth
      .getSession()
      .then(async ({ data, error }) => {
        if (!isMounted) return;
        if (error) {
          setAuthError(error.message);
          clearAccessToken();
          setUser(null);
        } else {
          await syncSessionWithBackend(data.session);
        }
      })
      .finally(() => {
        if (isMounted) setIsLoading(false);
      });

    const { data: subscriptionData } = supabase.auth.onAuthStateChange(
      async (event, session) => {
        if (!isMounted) return;
        if (event === 'PASSWORD_RECOVERY') {
          setIsPasswordRecovery(true);
        }
        if (event === 'SIGNED_OUT') {
          lastSyncedTokenRef.current = null;
          clearAccessToken();
          setUser(null);
          setIsPasswordRecovery(false);
          return;
        }
        if (
          event === 'SIGNED_IN' ||
          event === 'TOKEN_REFRESHED' ||
          event === 'USER_UPDATED' ||
          event === 'INITIAL_SESSION'
        ) {
          await syncSessionWithBackend(session);
          if (
            event === 'SIGNED_IN' &&
            typeof window !== 'undefined' &&
            (window.location.search.includes('code=') ||
              window.location.hash.includes('access_token='))
          ) {
            window.history.replaceState(null, '', window.location.pathname);
          }
        }
      },
    );

    return () => {
      isMounted = false;
      subscriptionData.subscription.unsubscribe();
    };
  }, [syncSessionWithBackend]);

  const refreshProfile = useCallback(async () => {
    if (!supabase) return;
    const { data } = await supabase.auth.getSession();
    await syncSessionWithBackend(data.session, true);
  }, [syncSessionWithBackend]);

  const signOut = useCallback(async () => {
    setAuthError(null);
    try {
      if (supabase) {
        const { error } = await supabase.auth.signOut();
        if (error) {
          setAuthError(error.message);
        }
      }
    } finally {
      clearAccessToken();
      setUser(null);
      setIsPasswordRecovery(false);
      if (typeof window !== 'undefined') {
        window.history.replaceState(null, '', '/');
      }
    }
  }, []);

  return (
    <AuthContext.Provider
      value={{
        user,
        isLoading,
        isAuthenticated: Boolean(user?.is_authenticated),
        isPasswordRecovery,
        authError,
        clearPasswordRecovery: () => setIsPasswordRecovery(false),
        clearAuthError: () => setAuthError(null),
        refreshProfile,
        signOut,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = (): AuthContextValue => {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return ctx;
};
