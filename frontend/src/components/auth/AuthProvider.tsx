import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { AuthContext, type AuthStatus } from "../../hooks/useAuth";
import { ApiError, tokenStore } from "../../services/api";
import { fetchCurrentUser, login as apiLogin, logout as apiLogout, type CurrentUser } from "../../services/auth";

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus>(tokenStore.get() ? "loading" : "signed-out");
  const [user, setUser] = useState<CurrentUser | null>(null);
  const [sessionMessage, setSessionMessage] = useState<string | null>(null);

  // A remembered token is only trusted once /auth/me accepts it.
  useEffect(() => {
    if (!tokenStore.get()) return;
    let cancelled = false;
    fetchCurrentUser()
      .then((me) => {
        if (cancelled) return;
        setUser(me);
        setStatus("signed-in");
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

  // Any 401 anywhere in the app ends the session with a clear message.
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

  const logout = useCallback(() => {
    apiLogout();
    setUser(null);
    setSessionMessage(null);
    setStatus("signed-out");
  }, []);

  const value = useMemo(() => ({ status, user, sessionMessage, login, logout }), [status, user, sessionMessage, login, logout]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
