import { useCallback, useEffect, useState } from "react";
import { ApiError, checkBackendHealth, type HealthResponse } from "../services/api";

export type HealthState =
  | { status: "loading" }
  | { status: "connected"; data: HealthResponse }
  | { status: "error"; message: string };

interface HealthSnapshot {
  state: HealthState;
  checkedAt: Date | null;
}

/** Performs one health check and returns the resulting state. */
async function probeHealth(signal?: AbortSignal): Promise<HealthState> {
  try {
    const data = await checkBackendHealth(signal);
    return { status: "connected", data };
  } catch (error) {
    const message = error instanceof ApiError ? error.message : "Unexpected error";
    return { status: "error", message };
  }
}

/**
 * Polls GET /health and exposes a loading / connected / error state.
 * The UI always reflects the real response; nothing is assumed healthy.
 */
export function useBackendHealth(pollIntervalMs = 30000) {
  const [snapshot, setSnapshot] = useState<HealthSnapshot>({
    state: { status: "loading" },
    checkedAt: null,
  });

  useEffect(() => {
    const controller = new AbortController();

    const poll = () => {
      probeHealth(controller.signal).then((state) => {
        if (!controller.signal.aborted) {
          setSnapshot({ state, checkedAt: new Date() });
        }
      });
    };

    poll();
    const timer = setInterval(poll, pollIntervalMs);
    return () => {
      controller.abort();
      clearInterval(timer);
    };
  }, [pollIntervalMs]);

  const refresh = useCallback(() => {
    probeHealth().then((state) => setSnapshot({ state, checkedAt: new Date() }));
  }, []);

  return { state: snapshot.state, checkedAt: snapshot.checkedAt, refresh };
}
