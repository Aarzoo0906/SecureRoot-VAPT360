import { createContext, useContext } from "react";
import type { CurrentUser } from "../services/auth";

export type AuthStatus = "loading" | "signed-out" | "signed-in";

export interface AuthContextValue {
  status: AuthStatus;
  user: CurrentUser | null;
  /** Set when the session was ended by the backend (expired or revoked token). */
  sessionMessage: string | null;
  login: (email: string, password: string) => Promise<void>;
  /** POST /auth/logout, then clear local state (never rejects). */
  logout: () => Promise<void>;
}

export const AuthContext = createContext<AuthContextValue | null>(null);

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext);
  if (!context) throw new Error("useAuth must be used inside AuthProvider");
  return context;
}
