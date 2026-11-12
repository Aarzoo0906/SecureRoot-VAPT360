/**
 * Keyed async loading, extracted from the Findings page (Day 14) so every
 * list/detail screen loads data the same way.
 *
 * How it stays correct
 * --------------------
 * - The result is stored together with the *key* that produced it. The hook
 *   reports `loading` whenever the stored key differs from the current key,
 *   so a change of filters/offset/id is never shown with stale rows and a
 *   late response for an old key can never overwrite a newer one.
 * - Each load gets an AbortController; the cleanup aborts it, and aborted
 *   requests do not set state.
 * - `reload()` bumps a token that is part of the key, so a retry refetches
 *   even when nothing else changed.
 * - `setData()` lets a mutation (e.g. a status change returning the updated
 *   record) replace the data in place without a round trip.
 *
 * Usage
 * -----
 *   const findings = useResource(
 *     JSON.stringify({ filters, offset }),          // key: anything serialisable
 *     (signal) => listFindings(params, signal),     // loader
 *   );
 *   if (findings.state.kind === "loading") ...
 *
 * The loader is captured per key: pass the values it closes over through
 * the key, exactly as the caller computes them.
 */
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { errorMessage, resolveState, type LoadState } from "../utils/loadState";

export { errorMessage, resolveState, type LoadState };

export interface Resource<T> {
  state: LoadState<T>;
  /** Convenience: the data when ready, otherwise null. */
  data: T | null;
  /** Fetch again for the same key (retry / refresh). */
  reload: () => void;
  /** Replace the data in place (after a mutation returned the new record). */
  setData: (updater: T | ((current: T) => T)) => void;
  /** True while a reload of an already-loaded key is in flight. */
  refreshing: boolean;
}

export interface ResourceOptions {
  /** False skips loading entirely (e.g. no id selected yet). Default true. */
  enabled?: boolean;
  /** Keep showing the last data while `reload()` is in flight instead of
   *  "loading". Default false (the Findings page shows the loading row). */
  keepPreviousOnReload?: boolean;
}

export function useResource<T>(
  key: string,
  loader: (signal: AbortSignal) => Promise<T>,
  { enabled = true, keepPreviousOnReload = false }: ResourceOptions = {},
): Resource<T> {
  const [token, setToken] = useState(0);
  const fullKey = `${key}\u0000${token}`;
  const [stored, setStored] = useState<{ key: string; result: LoadState<T> } | null>(null);
  // Latest loader without making it an effect dependency: callers pass inline
  // arrow functions, and the key is the contract for "what to load".
  const loaderRef = useRef(loader);
  useLayoutEffect(() => {
    loaderRef.current = loader;
  });

  useEffect(() => {
    if (!enabled) return;
    const controller = new AbortController();
    const thisKey = fullKey;
    loaderRef
      .current(controller.signal)
      .then((data) => {
        if (!controller.signal.aborted) setStored({ key: thisKey, result: { kind: "ready", data } });
      })
      .catch((error: unknown) => {
        if (!controller.signal.aborted) setStored({ key: thisKey, result: { kind: "error", message: errorMessage(error), error } });
      });
    return () => controller.abort();
  }, [fullKey, enabled]);

  const state = enabled ? resolveState(stored, fullKey) : ({ kind: "loading" } as LoadState<T>);
  // A reload keeps the previous data visible: the stored key only differs by token.
  const previous = stored && stored.key.startsWith(`${key}\u0000`) && stored.key !== fullKey ? stored.result : null;
  const refreshing = state.kind === "loading" && previous?.kind === "ready";
  const effective: LoadState<T> = keepPreviousOnReload && refreshing && previous ? previous : state;

  const reload = useCallback(() => setToken((n) => n + 1), []);
  const setData = useCallback(
    (updater: T | ((current: T) => T)) =>
      setStored((current) => {
        if (!current || current.result.kind !== "ready") return current;
        const next = typeof updater === "function" ? (updater as (c: T) => T)(current.result.data) : updater;
        return { key: current.key, result: { kind: "ready", data: next } };
      }),
    [],
  );

  return { state: effective, data: effective.kind === "ready" ? effective.data : null, reload, setData, refreshing };
}
