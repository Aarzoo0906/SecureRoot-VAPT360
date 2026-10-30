/**
 * Central API client for the SecureRoot VAPT360 backend.
 *
 * The base URL comes from VITE_API_BASE_URL (see .env.example). No secrets
 * live here: authentication headers will be injected by `request` once the
 * login workflow exists (Day 4), so callers never touch fetch directly.
 */

const DEFAULT_API_BASE_URL = "http://127.0.0.1:8000";

export const API_BASE_URL: string = (
  import.meta.env.VITE_API_BASE_URL ?? DEFAULT_API_BASE_URL
).replace(/\/+$/, "");

export class ApiError extends Error {
  readonly status: number | null;

  constructor(message: string, status: number | null = null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

interface RequestOptions {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  body?: unknown;
  signal?: AbortSignal;
  timeoutMs?: number;
}

/** Thin wrapper around fetch with JSON handling, timeouts and typed errors. */
export async function request<T>(
  path: string,
  { method = "GET", body, signal, timeoutMs = 8000 }: RequestOptions = {},
): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  signal?.addEventListener("abort", () => controller.abort());

  try {
    const response = await fetch(`${API_BASE_URL}${path}`, {
      method,
      headers: body ? { "Content-Type": "application/json" } : undefined,
      body: body ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    });

    if (!response.ok) {
      throw new ApiError(
        `Request failed with status ${response.status}`,
        response.status,
      );
    }

    return (await response.json()) as T;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (error instanceof DOMException && error.name === "AbortError") {
      throw new ApiError("Request timed out or was cancelled");
    }
    throw new ApiError("Unable to reach the backend API");
  } finally {
    clearTimeout(timer);
  }
}

export interface HealthResponse {
  status: string;
  application: string;
}

export const checkBackendHealth = (signal?: AbortSignal): Promise<HealthResponse> =>
  request<HealthResponse>("/health", { signal });
