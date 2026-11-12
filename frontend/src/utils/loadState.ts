/** Pure pieces of the data-loading model (no React, no DOM) so they can be unit-tested. */

export type LoadState<T> =
  | { kind: "loading" }
  | { kind: "error"; message: string; error: unknown }
  | { kind: "ready"; data: T };

/** Human message for any thrown value (ApiError carries the server's detail in `message`). */
export const errorMessage = (error: unknown): string =>
  error instanceof Error && error.message ? error.message : "Unexpected error";

/**
 * What to show for `key` given what was last stored: a result is only valid
 * for the key that produced it, so a change of filters/offset/id reads as
 * "loading" and a late response for an old key can never be shown.
 */
export function resolveState<T>(stored: { key: string; result: LoadState<T> } | null, key: string): LoadState<T> {
  return stored !== null && stored.key === key ? stored.result : { kind: "loading" };
}
