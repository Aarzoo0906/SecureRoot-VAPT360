import { refreshAccessToken, request, tokenStore, type TokenResponse } from "./api.ts";
import type { AccountRole } from "../utils/roles.ts";
import { can } from "../utils/permissions.ts";

/** Roles inside an organisation (assignable by an Organisation Admin). */
export type UserRole = "admin" | "analyst" | "viewer";
export type { AccountRole };

export interface CurrentUser {
  id: string;
  email: string;
  full_name: string;
  /** "super_admin" is the platform operator (no organisation, no tenant data). */
  role: AccountRole;
  is_active: boolean;
  organization_id?: string | null;
  created_at?: string;
}

/**
 * POST /auth/login (the server also sets the httpOnly refresh cookie, so
 * the call carries credentials), then keep the access token in memory.
 */
export async function login(email: string, password: string): Promise<CurrentUser> {
  const token = await request<TokenResponse>("/api/v1/auth/login", {
    method: "POST",
    body: { email, password },
    auth: false,
  });
  tokenStore.set(token.access_token, token.expires_in);
  return fetchCurrentUser();
}

export const fetchCurrentUser = (): Promise<CurrentUser> => request<CurrentUser>("/api/v1/auth/me");

/**
 * Restore a session after a page load from the refresh cookie. Resolves to
 * the user, or null when there is no live session.
 */
export async function restoreSession(): Promise<CurrentUser | null> {
  const token = await refreshAccessToken();
  if (!token) return null;
  return fetchCurrentUser();
}

/**
 * POST /auth/logout revokes the access token and the refresh session (and
 * clears the cookie). The local token is forgotten whatever the outcome.
 */
export async function logout(): Promise<void> {
  try {
    if (tokenStore.get()) await request<void>("/api/v1/auth/logout", { method: "POST", timeoutMs: 5000 });
  } catch {
    /* already expired or unreachable: forgetting the token locally is enough */
  } finally {
    tokenStore.clear();
  }
}

/** Finding status changes and bulk triage: analysts and admins (utils/permissions.ts). */
export const canChangeFindings = (user: CurrentUser | null): boolean => can(user?.role, "triageFindings");

/**
 * Clients: every tenant role may read (viewers only the clients of their
 * projects); only admins may create, edit or delete (routes/clients.py).
 */
export const canViewClients = (user: CurrentUser | null): boolean =>
  user?.role === "admin" || user?.role === "analyst" || user?.role === "viewer";
export const canManageClients = (user: CurrentUser | null): boolean => can(user?.role, "manageClients");

/** GET /auth/registration: whether self-registration is open (public). */
export const getRegistrationStatus = (signal?: AbortSignal) =>
  request<{ enabled: boolean }>("/api/v1/auth/registration", { signal, auth: false });

/** POST /auth/register: creates an account; it sees no project until an administrator adds it. */
export const registerAccount = (email: string, fullName: string, password: string) =>
  request<CurrentUser>("/api/v1/auth/register", {
    method: "POST",
    body: { email, full_name: fullName, password },
    auth: false,
  });

/**
 * POST /auth/change-password. The current password is required. Every
 * existing session ends (other tabs, other devices); the server returns a
 * fresh token for this one, which replaces the old token here.
 */
export async function changePassword(currentPassword: string, newPassword: string): Promise<void> {
  const token = await request<TokenResponse>("/api/v1/auth/change-password", {
    method: "POST",
    body: { current_password: currentPassword, new_password: newPassword },
  });
  tokenStore.set(token.access_token, token.expires_in);
}

// ---------------------------------------------------------------- public account flows (2026-11-23)

export interface PasswordResetRequested {
  detail: string;
  /** Development only (no SMTP configured): the link to open manually. */
  dev_reset_url: string | null;
}

/** POST /auth/password-reset/request: always the same answer, whether or not the account exists. */
export const requestPasswordReset = (email: string) =>
  request<PasswordResetRequested>("/api/v1/auth/password-reset/request", { method: "POST", body: { email }, auth: false });

/** POST /auth/password-reset/confirm: 204 on success, 400 for an invalid or used link. */
export const confirmPasswordReset = (token: string, newPassword: string) =>
  request<void>("/api/v1/auth/password-reset/confirm", { method: "POST", body: { token, new_password: newPassword }, auth: false });

export interface InvitationPreview {
  organization_name: string;
  email: string;
  role: UserRole;
  expires_at: string;
}

/** POST /auth/invitations/preview: the token goes in the body, never in a request URL. */
export const previewInvitation = (token: string, signal?: AbortSignal) =>
  request<InvitationPreview>("/api/v1/auth/invitations/preview", { method: "POST", body: { token }, auth: false, signal });

/** POST /auth/invitations/accept: creates the account (201); 400 invalid/expired, 409 conflict. */
export const acceptInvitation = (token: string, fullName: string, password: string) =>
  request<CurrentUser>("/api/v1/auth/invitations/accept", {
    method: "POST", body: { token, full_name: fullName, password }, auth: false,
  });
