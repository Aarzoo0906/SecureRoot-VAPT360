import { request, tokenStore } from "./api";

export type UserRole = "admin" | "analyst" | "viewer";

export interface CurrentUser {
  id: string;
  email: string;
  full_name: string;
  role: UserRole;
  is_active: boolean;
}

interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
}

/** POST /auth/login, then keep the token for later requests. */
export async function login(email: string, password: string): Promise<CurrentUser> {
  const token = await request<TokenResponse>("/api/v1/auth/login", {
    method: "POST",
    body: { email, password },
    auth: false,
  });
  tokenStore.set(token.access_token);
  return fetchCurrentUser();
}

export const fetchCurrentUser = (): Promise<CurrentUser> => request<CurrentUser>("/api/v1/auth/me");

/** Stateless JWT: logging out means forgetting the token. */
export function logout(): void {
  tokenStore.clear();
}

export const canChangeFindings = (user: CurrentUser | null): boolean =>
  user?.role === "admin" || user?.role === "analyst";

/** Clients: analysts and admins may read; only admins may create, edit or delete (routes/clients.py). */
export const canViewClients = (user: CurrentUser | null): boolean =>
  user?.role === "admin" || user?.role === "analyst";
export const canManageClients = (user: CurrentUser | null): boolean => user?.role === "admin";
