import { useCallback, useEffect, useRef, useState } from "react";
import { getWorkerStatus } from "../services/workers";
import { createWorkerStatusPoller, type WorkerStatusView } from "../utils/workerStatus";

/**
 * Background worker status for the application shell. One request a minute
 * while the tab is visible, paused while hidden, refreshed on return.
 */
export function useWorkerStatus() {
  const [view, setView] = useState<WorkerStatusView>({ kind: "loading" });
  const poller = useRef<ReturnType<typeof createWorkerStatusPoller> | null>(null);

  useEffect(() => {
    const p = createWorkerStatusPoller({
      fetchStatus: (signal) => getWorkerStatus(signal),
      onUpdate: setView,
      setTimer: (fn, ms) => window.setTimeout(fn, ms),
      clearTimer: (h) => window.clearTimeout(h as number),
      isHidden: () => document.visibilityState === "hidden",
    });
    poller.current = p;
    const onVisibility = () => (document.visibilityState === "hidden" ? p.pause() : p.refresh());
    document.addEventListener("visibilitychange", onVisibility);
    p.start();
    return () => {
      document.removeEventListener("visibilitychange", onVisibility);
      p.stop();
      poller.current = null;
    };
  }, []);

  const refresh = useCallback(() => poller.current?.refresh(), []);
  return { view, refresh };
}
