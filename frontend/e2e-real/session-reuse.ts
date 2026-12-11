/**
 * Session reuse for the REAL browser suites (D-23, 2026-12-07). The API allows 30 sign-in attempts per IP in 5 minutes
 * (LOGIN_PER_IP); signing in afresh for every context exhausted it. This module reuses sessions instead. It never
 * touches the limit, and backend authentication is unchanged.
 *
 * Browser sessions. The API rotates the refresh cookie on every use, and replaying an already-rotated cookie revokes
 * the whole token family (theft detection). So:
 *   * a role's state is the LATEST one, captured from its context when that context closes;
 *   * one context per role at a time: a second concurrent context of the same role gets a plain fresh login and its
 *     state is not kept;
 *   * a context that is not closed (a failed test) makes that role's state stale; `releaseSessions()` (afterEach)
 *     drops it, so the next context signs in again instead of replaying a rotated cookie;
 *   * a restored context that does not reach the app (for example, a revoked family) falls back to a real sign-in.
 *
 * API sessions. Access tokens are bearer tokens: one is cached per role and reused until 80 % of its lifetime.
 *
 * Everything is held in this process's memory only: no file is written and no token is printed. Keys are
 * "<seed>:<role>", so roles, tenants and seeds never share a session. `sessionStats` holds counts only.
 */
import { expect, request as pwRequest, type APIRequestContext, type Browser, type BrowserContext } from "@playwright/test";

type StorageState = Awaited<ReturnType<BrowserContext["storageState"]>>;

const states = new Map<string, StorageState>();
const inUse = new Set<string>();
const tokens = new Map<string, { token: string; renewAt: number }>();

export const sessionStats = { browserSignIns: 0, restored: 0, restoreFallbacks: 0, apiSignIns: 0, apiReuses: 0 };

/** A new context for a role, restored from the role's latest session when one is available and not in use. */
export async function roleContext(browser: Browser, key: string, options: Parameters<Browser["newContext"]>[0] = {}):
  Promise<{ context: BrowserContext; restored: boolean }> {
  const owns = !inUse.has(key);
  const saved = owns ? states.get(key) : undefined;
  const context = await browser.newContext({ ...options, ...(saved ? { storageState: saved } : {}) });
  if (owns) inUse.add(key);
  const close = context.close.bind(context);
  context.close = async (...args: Parameters<BrowserContext["close"]>) => {
    if (owns && inUse.has(key)) {
      try {
        states.set(key, await context.storageState());       // the rotated cookie, for the next context of this role
      } catch {
        states.delete(key);                                  // never keep a state that may be stale
      }
      inUse.delete(key);
    }
    return close(...args);
  };
  return { context, restored: saved !== undefined };
}

/** afterEach: roles whose context was not closed (a failed test) lose their saved state; nothing is replayed. */
export function releaseSessions() {
  for (const key of inUse) states.delete(key);
  inUse.clear();
}

/** Record how a browser session started; tests call this after the sign-in or restore has completed. */
export function countBrowserSession(kind: "signIn" | "restored" | "fallback") {
  if (kind === "signIn") sessionStats.browserSignIns++;
  else if (kind === "restored") sessionStats.restored++;
  else { sessionStats.restoreFallbacks++; sessionStats.browserSignIns++; }
}

/** An API context for a role with a cached bearer token (one sign-in per role and token lifetime). */
export async function apiSession(api: string, key: string, email: string, password: string): Promise<APIRequestContext> {
  const cached = tokens.get(key);
  let token = cached && cached.renewAt > Date.now() ? cached.token : undefined;
  if (token) {
    sessionStats.apiReuses++;
  } else {
    const anon = await pwRequest.newContext({ baseURL: api });
    const res = await anon.post("/api/v1/auth/login", { data: { email, password } });
    expect(res.status(), `login ${key}`).toBe(200);
    const body = await res.json();
    await anon.dispose();
    token = body.access_token as string;
    const lifetimeMs = (typeof body.expires_in === "number" ? body.expires_in : 300) * 1000;
    tokens.set(key, { token, renewAt: Date.now() + lifetimeMs * 0.8 });
    sessionStats.apiSignIns++;
  }
  return pwRequest.newContext({ baseURL: api, extraHTTPHeaders: { Authorization: `Bearer ${token}` } });
}
