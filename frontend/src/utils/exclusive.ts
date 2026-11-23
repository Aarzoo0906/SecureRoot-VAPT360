/**
 * Run `fn` unless a previous call through the same lock is still in flight.
 * React state (`busy`) is not enough for this: two clicks dispatched in the
 * same tick both read the stale value before any re-render, which is how a
 * double-click once queued two scan jobs. The lock is a plain mutable ref
 * (`useRef(false)`), toggled synchronously.
 * Returns true when `fn` ran, false when the call was dropped.
 */
export async function runExclusive(lock: { current: boolean }, fn: () => Promise<void>): Promise<boolean> {
  if (lock.current) return false;
  lock.current = true;
  try {
    await fn();
    return true;
  } finally {
    lock.current = false;
  }
}
