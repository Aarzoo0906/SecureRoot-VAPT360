import { RefreshCw } from "lucide-react";
import type { HealthState } from "../../hooks/useBackendHealth";
import { API_BASE_URL } from "../../services/api";

interface BackendStatusProps {
  state: HealthState;
  checkedAt: Date | null;
  onRefresh: () => void;
}

/** Live indicator for GET /health. Reflects the actual API response only. */
export function BackendStatus({ state, checkedAt, onRefresh }: BackendStatusProps) {
  const dot =
    state.status === "connected"
      ? "bg-success"
      : state.status === "error"
        ? "bg-critical"
        : "bg-warning animate-pulse";

  const label =
    state.status === "connected"
      ? `API ${state.data.status}`
      : state.status === "error"
        ? "API unreachable"
        : "Checking API";

  const title =
    state.status === "error"
      ? `${state.message} (${API_BASE_URL})`
      : state.status === "connected"
        ? `${state.data.application} at ${API_BASE_URL}${
            checkedAt ? `, checked ${checkedAt.toLocaleTimeString()}` : ""
          }`
        : `Contacting ${API_BASE_URL}`;

  return (
    <div
      className="flex items-center gap-2 rounded-lg border border-border bg-surface-card px-2.5 py-1.5 text-xs text-text-muted"
      title={title}
      role="status"
      aria-live="polite"
    >
      <span className={`h-2 w-2 shrink-0 rounded-full ${dot}`} aria-hidden="true" />
      <span className="hidden sm:inline">{label}</span>
      <button
        type="button"
        onClick={onRefresh}
        aria-label="Re-check backend health"
        className="rounded p-0.5 text-text-dim hover:text-text-main"
      >
        <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
      </button>
    </div>
  );
}
