/**
 * Central API client for the SecureRoot VAPT360 backend.
 *
 * The base URL comes from VITE_API_BASE_URL (see .env.example). No secrets
 * live here. The access token is held by `tokenStore` and attached as a
 * Bearer header by `request`, so callers never touch fetch or headers.
 *
 * Token storage (2026-11-23): the short-lived (15 minute) access token lives
 * in memory only. The session itself is an httpOnly refresh cookie set by
 * /auth/login (path /api/v1/auth, unreadable by scripts). The app renews the
 * access token through POST /auth/refresh shortly before it expires, once
 * on any 401 (then repeats the failed request once), and on page load to
 * restore the session. Nothing is written to localStorage or sessionStorage.
 */

const DEFAULT_API_BASE_URL = "http://127.0.0.1:8000";
const LEGACY_TOKEN_KEY = "vapt360.access_token";

// `import.meta.env` exists under Vite; the optional chain lets the pure
// helpers in this module be imported by the Node test runner.
export const API_BASE_URL: string = (
  import.meta.env?.VITE_API_BASE_URL ?? DEFAULT_API_BASE_URL
).replace(/\/+$/, "");

/** The backend's paginated list shape (`{items,total,limit,offset}`). */
export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

/** Field name → message, from a 422 whose `detail` lists validation errors. */
export type FieldErrors = Record<string, string>;

export class ApiError extends Error {
  readonly status: number | null;
  readonly detail: string | null;
  /** Per-field validation messages (empty when the error is not field-level). */
  readonly fieldErrors: FieldErrors;
  /** The response's parsed `detail` value as sent (structured error bodies, e.g. SBOM imports); null when absent. */
  readonly raw: unknown;

  constructor(message: string, status: number | null = null, detail: string | null = null, fieldErrors: FieldErrors = {},
              raw: unknown = null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
    this.fieldErrors = fieldErrors;
    this.raw = raw;
  }

  /** True when the server rejected the request body (422) rather than failing. */
  get isValidation(): boolean {
    return this.status === 422;
  }
}

/**
 * FastAPI validation errors arrive as `detail: [{loc: ["body","name"], msg, type}]`.
 * Returns the human sentence for a banner and the per-field map for forms.
 * Pure, so it is unit-tested in api.test.ts.
 */
export function parseErrorDetail(detail: unknown): { message: string | null; fieldErrors: FieldErrors } {
  if (typeof detail === "string") return { message: detail, fieldErrors: {} };
  // Structured service errors: `{detail: "...", errors: [{path, message}]}` (e.g. OpenAPI validation).
  if (detail && typeof detail === "object" && !Array.isArray(detail) && Array.isArray((detail as { errors?: unknown }).errors)) {
    const d = detail as { detail?: unknown; errors: Array<{ path?: unknown; message?: unknown }> };
    const fieldErrors: FieldErrors = {};
    for (const e of d.errors) {
      const path = typeof e.path === "string" && e.path ? e.path : "document";
      if (!(path in fieldErrors)) fieldErrors[path] = String(e.message ?? "");
    }
    return { message: typeof d.detail === "string" ? d.detail : null, fieldErrors };
  }
  if (!Array.isArray(detail)) return { message: null, fieldErrors: {} };
  const fieldErrors: FieldErrors = {};
  const messages: string[] = [];
  for (const item of detail) {
    if (typeof item !== "object" || item === null || !("msg" in item)) continue;
    const msg = String((item as { msg: unknown }).msg).replace(/^Value error, /, "");
    const loc = Array.isArray((item as { loc?: unknown }).loc) ? ((item as { loc: unknown[] }).loc) : [];
    // Drop the "body"/"query" prefix; nested fields join with dots.
    const field = loc.filter((part) => part !== "body" && part !== "query" && part !== "path").map(String).join(".");
    if (field && !(field in fieldErrors)) fieldErrors[field] = msg;
    messages.push(field ? `${field}: ${msg}` : msg);
  }
  return { message: messages.length ? messages.join("; ") : null, fieldErrors };
}

// ---------------------------------------------------------------- token store
type Listener = () => void;
let accessToken: string | null = null;
let accessExpiresAt: number | null = null;
const unauthorizedListeners = new Set<Listener>();
const tokenListeners = new Set<Listener>();

// Earlier builds mirrored the token to sessionStorage; remove any leftover.
try {
  window.sessionStorage.removeItem(LEGACY_TOKEN_KEY);
} catch {
  /* no window (tests) or storage blocked */
}

export const tokenStore = {
  get(): string | null {
    return accessToken;
  },
  /** Keep a new access token in memory; `expiresInSeconds` comes from the token response. */
  set(token: string, expiresInSeconds?: number): void {
    accessToken = token;
    accessExpiresAt = expiresInSeconds && expiresInSeconds > 0 ? Date.now() + expiresInSeconds * 1000 : null;
    tokenListeners.forEach((listener) => listener());
  },
  /** Epoch milliseconds when the current token expires (null when unknown). */
  expiresAt(): number | null {
    return accessExpiresAt;
  },
  clear(): void {
    accessToken = null;
    accessExpiresAt = null;
    tokenListeners.forEach((listener) => listener());
  },
  /** Called when the session has ended (401 and the refresh failed). */
  onUnauthorized(listener: Listener): () => void {
    unauthorizedListeners.add(listener);
    return () => unauthorizedListeners.delete(listener);
  },
  /** Called whenever the token is set or cleared (renewal scheduling). */
  onChange(listener: Listener): () => void {
    tokenListeners.add(listener);
    return () => tokenListeners.delete(listener);
  },
};

// ---------------------------------------------------------------- session renewal
export const CSRF_HEADER = "X-VAPT360-Request";
export const AUTH_PATH_PREFIX = "/api/v1/auth/";
export const REFRESH_PATH = "/api/v1/auth/refresh";
const SESSION_EXPIRED = "Your session has expired. Please sign in again.";

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
}

/**
 * When to renew a token that lives `expiresInSeconds`: a minute before it
 * expires (a quarter of the lifetime for short tokens), never sooner than 5 s.
 */
export function refreshDelayMs(expiresInSeconds: number): number {
  const lifetime = Math.max(0, expiresInSeconds) * 1000;
  return Math.max(5_000, lifetime - Math.min(60_000, lifetime / 4));
}

/** The refresh call itself and login (which sends no token) never trigger a refresh. */
const mayRefreshFor = (path: string): boolean => path !== REFRESH_PATH && path !== "/api/v1/auth/login";

let refreshInFlight: Promise<string | null> | null = null;

/**
 * POST /auth/refresh with the httpOnly cookie. Single-flight: concurrent
 * callers (the renewal timer and several 401s) share one request, because
 * the server rotates the cookie and treats a reused one as theft. Resolves
 * to the new access token, or null when the session is gone or unreachable.
 */
export function refreshAccessToken(): Promise<string | null> {
  if (!refreshInFlight) {
    refreshInFlight = performRefresh().finally(() => {
      refreshInFlight = null;
    });
  }
  return refreshInFlight;
}

async function performRefresh(): Promise<string | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const response = await fetch(`${API_BASE_URL}${REFRESH_PATH}`, {
      method: "POST",
      headers: { [CSRF_HEADER]: "1" },
      credentials: "include",
      signal: controller.signal,
    });
    if (!response.ok) return null;
    const data = (await response.json()) as Partial<TokenResponse>;
    if (typeof data.access_token !== "string" || !data.access_token) return null;
    tokenStore.set(data.access_token, typeof data.expires_in === "number" ? data.expires_in : undefined);
    return data.access_token;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/** Forget the token and tell the app the session is over. */
function endSession(): never {
  tokenStore.clear();
  unauthorizedListeners.forEach((listener) => listener());
  throw new ApiError(SESSION_EXPIRED, 401);
}

interface SendInit {
  method: string;
  body?: BodyInit;
  contentType?: string;
  auth: boolean;
  signal: AbortSignal;
}

/**
 * One fetch with the current Bearer token. On a 401 for an authenticated
 * call: renew through /auth/refresh once and repeat the request once with
 * the new token; if renewal fails or the repeat is still 401, end the
 * session. Cookies are sent only to /auth/* (where the refresh cookie lives).
 */
async function send(path: string, url: string, init: SendInit): Promise<Response> {
  const attempt = () => {
    const headers: Record<string, string> = {};
    if (init.contentType) headers["Content-Type"] = init.contentType;
    const token = init.auth ? tokenStore.get() : null;
    if (token) headers.Authorization = `Bearer ${token}`;
    return fetch(url, {
      method: init.method,
      headers,
      body: init.body,
      signal: init.signal,
      credentials: path.startsWith(AUTH_PATH_PREFIX) ? "include" : "same-origin",
    });
  };
  let response = await attempt();
  if (response.status === 401 && init.auth) {
    if (mayRefreshFor(path) && (await refreshAccessToken())) response = await attempt();
    if (response.status === 401) endSession();
  }
  return response;
}

// ---------------------------------------------------------------- requests
interface RequestOptions {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  body?: unknown;
  signal?: AbortSignal;
  timeoutMs?: number;
  /** Public endpoints (health, login, password reset, invitations) send no token. */
  auth?: boolean;
  query?: Record<string, string | number | string[] | undefined | null>;
  /** Day 26: read response headers (e.g. X-Total-Count) of a successful call. */
  onHeaders?: (headers: Headers) => void;
}

const buildQuery = (query: RequestOptions["query"]): string => {
  if (!query) return "";
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null || value === "") continue;
    if (Array.isArray(value)) value.forEach((v) => params.append(key, v));
    else params.set(key, String(value));
  }
  const text = params.toString();
  return text ? `?${text}` : "";
};

const extractDetail = async (response: Response): Promise<{ message: string | null; fieldErrors: FieldErrors; raw: unknown }> => {
  try {
    const data = (await response.json()) as { detail?: unknown };
    return { ...parseErrorDetail(data.detail), raw: data.detail ?? null };
  } catch {
    return { message: null, fieldErrors: {}, raw: null }; /* non-JSON body */
  }
};

const failure = async (response: Response): Promise<ApiError> => {
  const { message, fieldErrors, raw } = await extractDetail(response);
  return new ApiError(message ?? `Request failed with status ${response.status}`, response.status, message, fieldErrors, raw);
};

const linkSignal = (signal: AbortSignal | undefined, controller: AbortController) =>
  signal?.addEventListener("abort", () => controller.abort());

/** Thin wrapper around fetch with JSON handling, timeouts, auth, renewal and typed errors. */
export async function request<T>(
  path: string,
  { method = "GET", body, signal, timeoutMs = 8000, auth = true, query, onHeaders }: RequestOptions = {},
): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  linkSignal(signal, controller);
  try {
    const response = await send(path, `${API_BASE_URL}${path}${buildQuery(query)}`, {
      method,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      contentType: body !== undefined ? "application/json" : undefined,
      auth,
      signal: controller.signal,
    });
    if (!response.ok) throw await failure(response);
    onHeaders?.(response.headers);
    if (response.status === 204) return undefined as T;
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

export interface BinaryResponse {
  blob: Blob;
  contentType: string;
  /** Raw Content-Disposition header (null when absent or not exposed by CORS). */
  disposition: string | null;
  headers: Headers;
}

/**
 * Like `request()`, but for a binary body (Day 25 PDF reports, stored report
 * downloads). Same auth, renewal, 401 handling and typed errors; the body is
 * returned as a Blob and never interpreted. JSON error bodies are still
 * parsed into ApiError.
 */
export async function requestBinary(
  path: string,
  { method = "POST", body, signal, timeoutMs = 120_000 }: Pick<RequestOptions, "method" | "body" | "signal" | "timeoutMs"> = {},
): Promise<BinaryResponse> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  linkSignal(signal, controller);
  try {
    const response = await send(path, `${API_BASE_URL}${path}`, {
      method,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      contentType: body !== undefined ? "application/json" : undefined,
      auth: true,
      signal: controller.signal,
    });
    if (!response.ok) throw await failure(response);
    return {
      blob: await response.blob(),
      contentType: response.headers.get("Content-Type") ?? "",
      disposition: response.headers.get("Content-Disposition"),
      headers: response.headers,
    };
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (error instanceof DOMException && error.name === "AbortError") {
      throw new ApiError("The request timed out or was cancelled");
    }
    throw new ApiError("Unable to reach the backend API");
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Upload a raw binary body (Day 2 mobile: APK files) and read a JSON reply.
 * Same auth, renewal, 401 handling and typed errors as `request()`. The file
 * is sent as-is with an explicit Content-Type, never JSON-encoded or multipart.
 */
export async function requestUpload<T>(
  path: string,
  { body, contentType, query, signal, timeoutMs = 600_000 }:
    { body: Blob; contentType: string; query?: RequestOptions["query"]; signal?: AbortSignal; timeoutMs?: number },
): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  linkSignal(signal, controller);
  try {
    const response = await send(path, `${API_BASE_URL}${path}${buildQuery(query)}`, {
      method: "POST", body, contentType, auth: true, signal: controller.signal,
    });
    if (!response.ok) throw await failure(response);
    return (await response.json()) as T;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (error instanceof DOMException && error.name === "AbortError") throw new ApiError("The upload timed out or was cancelled");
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
  request<HealthResponse>("/health", { signal, auth: false });
