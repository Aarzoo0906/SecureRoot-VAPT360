/**
 * Outbound notification channels API. Mounted by the backend only while the "notifications" module is enabled.
 * Organisation Admins only (server-enforced); another organisation's channel is "not found".
 *
 *   GET    /api/v1/notification-channels/meta
 *   GET    /api/v1/notification-channels
 *   POST   /api/v1/notification-channels
 *   PATCH  /api/v1/notification-channels/{id}
 *   DELETE /api/v1/notification-channels/{id}
 *   POST   /api/v1/notification-channels/{id}/test
 *   GET    /api/v1/notification-channels/{id}/deliveries
 *
 * No webhook URL or token passes through this API: a channel names only an operator secret (secret_ref).
 */
import { request } from "./api.ts";
import { isUuid } from "../utils/sbomInventory.ts";
import type { ChannelBody, ChannelKind, ChannelSeverity } from "../utils/notifications.ts";

const BASE = "/api/v1/notification-channels";

export interface NotificationChannel extends ChannelBody {
  id: string;
  project_id: string | null;
  active_since: string;
  created_at: string;
  updated_at: string;
  /** The secret file is mounted (webhooks, Jira) or SMTP is configured (email). */
  secret_available: boolean;
}

export interface NotificationDelivery {
  id: string;
  event_key: string;
  status: "sent" | "failed" | "skipped";
  error_code: string | null;
  attempted_at: string;
}

export interface NotificationMeta {
  kinds: ChannelKind[];
  events: { key: string; label: string }[];
  severities: ChannelSeverity[];
  email_configured: boolean;
  secrets_configured: boolean;
  egress_allowlist_empty: boolean;
}

export interface TestResult {
  ok: boolean;
  error_code: string | null;
}

const path = (channelId: string, suffix = ""): string => {
  if (!isUuid(channelId)) throw new Error("invalid channel id");
  return `${BASE}/${encodeURIComponent(channelId)}${suffix}`;
};

export const getNotificationMeta = (signal?: AbortSignal) => request<NotificationMeta>(`${BASE}/meta`, { signal });
export const listChannels = (signal?: AbortSignal) => request<NotificationChannel[]>(BASE, { signal });
export const createChannel = (body: ChannelBody) => request<NotificationChannel>(BASE, { method: "POST", body });

/** `kind` is fixed after creation, so it is not sent. */
export const updateChannel = async (channelId: string, body: ChannelBody) => {
  const changes: Partial<ChannelBody> = { ...body };
  delete changes.kind;
  return request<NotificationChannel>(path(channelId), { method: "PATCH", body: changes });
};
export const deleteChannel = async (channelId: string) => request<void>(path(channelId), { method: "DELETE" });
export const testChannel = async (channelId: string) =>
  request<TestResult>(path(channelId, "/test"), { method: "POST", timeoutMs: 30000 });
export const listDeliveries = async (channelId: string, signal?: AbortSignal) =>
  request<NotificationDelivery[]>(path(channelId, "/deliveries"), { signal });
