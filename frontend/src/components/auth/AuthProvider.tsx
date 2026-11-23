/**
 * Session state for the whole app (2026-11-23: refresh-cookie sessions).
 *
 * - On load the session is restored from the httpOnly refresh cookie
 *   (POST /auth/refresh, then GET /auth/me); nothing is read from storage.
 * - While signed in, the access token is renewed shortly before it expires
 *   (`refreshDelayMs`); a 401 anywhere also renews once and repeats the
 *   request (services/api.ts). Only when renewal fails does the session end,
 *   with a banner on the sign-in page.
 * - Sign-out calls POST /auth/logout (revokes the token and the refresh
 *   session) and then forgets everything locally.
 */
import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { AuthContext, type AuthStatus } from "../../hooks/useAuth";
import { ApiError, refreshAccessToken, refreshDelayMs, tokenStore } from "../../services/api";
import { login as apiLogin, logout as apiLogout, restoreSession, type CurrentUser } from "../../services/auth";

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus>("loading");
  const [user, setUser] = useState<CurrentUser | null>(null);
  const [sessionMessage, setSessionMessage] = useState<string | null>(null);

  // Restore the session from the refresh cookie (single-flight in api.ts, so
  // StrictMode's double effect does not present the cookie twice).
  useEffect(() => {
    let cancelled = false;
    restoreSession()
      .then((me) => {
        if (cancelled) return;
        setUser(me);
        setStatus(me ? "signed-in" : "signed-out");
      })
      .catch((error: unknown) => {
        if (cancelled) return;
        tokenStore.clear();
        setUser(null);
        setStatus("signed-out");
        if (error instanceof ApiError && error.status !== 401) setSessionMessage(error.message);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  // Renew the access token before it expires; rescheduled on every new token.
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const schedule = () => {
      if (timer !== undefined) clearTimeout(timer);
      timer = undefined;
      const expiresAt = tokenStore.expiresAt();
      if (!tokenStore.get() || expiresAt === null) return;
      // A failed renewal is not fatal here: the next API call's 401 retries
      // once more and ends the session only if that fails too.
      timer = setTimeout(() => void refreshAccessToken(), refreshDelayMs((expiresAt - Date.now()) / 1000));
    };
    schedule();
    const unsubscribe = tokenStore.onChange(schedule);
    return () => {
      unsubscribe();
      if (timer !== undefined) clearTimeout(timer);
    };
  }, []);

  // The session ended on the server (401 and renewal failed).
  useEffect(
    () =>
      tokenStore.onUnauthorized(() => {
        setUser(null);
        setStatus("signed-out");
        setSessionMessage("Your session has expired. Please sign in again.");
      }),
    [],
  );

  const login = useCallback(async (email: string, password: string) => {
    const me = await apiLogin(email, password);
    setUser(me);
    setSessionMessage(null);
    setStatus("signed-in");
  }, []);

  const logout = useCallback(async () => {
    await apiLogout();
    setUser(null);
    setSessionMessage(null);
    setStatus("signed-out");
  }, []);

  const value = useMemo(() => ({ status, user, sessionMessage, login, logout }), [status, user, sessionMessage, login, logout]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
