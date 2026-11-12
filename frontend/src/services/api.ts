/**
 * Central API client for the SecureRoot VAPT360 backend.
 *
 * The base URL comes from VITE_API_BASE_URL (see .env.example). No secrets
 * live here. The access token is held by `tokenStore` and attached as a
 * Bearer header by `request`, so callers never touch fetch or headers.
 *
 * Token storage: the backend issues short-lived (15 minute) access tokens and
 * has no refresh token. The token is kept in memory and mirrored to
 * `sessionStorage` only so a page reload does not log the analyst out. This
 * is readable by any script running on the page, so it is NOT a defence
 * against XSS; the short lifetime and React's output escaping are the
 * mitigations. Nothing is written to localStorage or cookies.
 */

const DEFAULT_API_BASE_URL = "http://127.0.0.1:8000";
const TOKEN_KEY = "vapt360.access_token";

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

  constructor(message: string, status: number | null = null, detail: string | null = null, fieldErrors: FieldErrors = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
    this.fieldErrors = fieldErrors;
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
const unauthorizedListeners = new Set<Listener>();

const readMirror = (): string | null => {
  try {
    return window.sessionStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
};

export const tokenStore = {
  get(): string | null {
    if (accessToken === null) accessToken = readMirror();
    return accessToken;
  },
  set(token: string): void {
    accessToken = token;
    try {
      window.sessionStorage.setItem(TOKEN_KEY, token);
    } catch {
      /* storage unavailable: memory only */
    }
  },
  clear(): void {
    accessToken = null;
    try {
      window.sessionStorage.removeItem(TOKEN_KEY);
    } catch {
      /* ignore */
    }
  },
  /** Called when the backend rejects the token (401). */
  onUnauthorized(listener: Listener): () => void {
    unauthorizedListeners.add(listener);
    return () => unauthorizedListeners.delete(listener);
  },
};

// ---------------------------------------------------------------- requests
interface RequestOptions {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  body?: unknown;
  signal?: AbortSignal;
  timeoutMs?: number;
  /** Public endpoints (health, login) send no token. */
  auth?: boolean;
  query?: Record<string, string | number | string[] | undefined | null>;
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

const extractDetail = async (response: Response): Promise<{ message: string | null; fieldErrors: FieldErrors }> => {
  try {
    const data = (await response.json()) as { detail?: unknown };
    return parseErrorDetail(data.detail);
  } catch {
    return { message: null, fieldErrors: {} }; /* non-JSON body */
  }
};

/** Thin wrapper around fetch with JSON handling, timeouts, auth and typed errors. */
export async function request<T>(
  path: string,
  { method = "GET", body, signal, timeoutMs = 8000, auth = true, query }: RequestOptions = {},
): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  signal?.addEventListener("abort", () => controller.abort());

  const headers: Record<string, string> = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const token = auth ? tokenStore.get() : null;
  if (token) headers.Authorization = `Bearer ${token}`;

  try {
    const response = await fetch(`${API_BASE_URL}${path}${buildQuery(query)}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    });

    if (response.status === 401 && auth) {
      tokenStore.clear();
      unauthorizedListeners.forEach((listener) => listener());
      throw new ApiError("Your session has expired. Please sign in again.", 401);
    }
    if (!response.ok) {
      const { message, fieldErrors } = await extractDetail(response);
      throw new ApiError(message ?? `Request failed with status ${response.status}`, response.status, message, fieldErrors);
    }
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

export interface HealthResponse {
  status: string;
  application: string;
}

export const checkBackendHealth = (signal?: AbortSignal): Promise<HealthResponse> =>
  request<HealthResponse>("/health", { signal, auth: false });
