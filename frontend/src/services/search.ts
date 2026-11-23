/**
 * Global search and notifications (final sprint Day 1). Server-side scoped
 * to the caller's projects and role (backend/app/api/routes/search.py).
 */
import { request } from "./api.ts";

export type SearchKind = "client" | "project" | "asset" | "finding";

export interface SearchHit {
  kind: SearchKind;
  id: string;
  title: string;
  subtitle: string | null;
  project_id: string | null;
}

export type NotificationKind = "job_completed" | "job_failed" | "job_cancelled" | "finding_new" | "job_cancel_requested";

export interface AppNotification {
  id: string;
  kind: NotificationKind;
  title: string;
  detail: string;
  severity: "info" | "success" | "warning" | "critical";
  occurred_at: string;
  project_id: string;
  link_page: string;
  link_id: string;
}

export const searchPlatform = (q: string, signal?: AbortSignal) =>
  request<{ query: string; results: SearchHit[] }>("/api/v1/search", { query: { q }, signal });

export const listNotifications = (signal?: AbortSignal) =>
  request<{ items: AppNotification[]; window_days: number; generated_at: string }>("/api/v1/notifications", { signal });

export const notificationCount = (since: string | null, signal?: AbortSignal) =>
  request<{ unread: number }>("/api/v1/notifications/count", { query: since ? { since } : undefined, signal });
