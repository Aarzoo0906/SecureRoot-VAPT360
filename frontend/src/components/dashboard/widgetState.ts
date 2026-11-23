import type { LoadState } from "../../hooks/useResource";
import { ApiError } from "../../services/api";
import type { DashboardQuery } from "../../services/dashboard";
import type { ResolvedRange } from "../../utils/dashboardData";

/** A 403 means "not for your role" (viewers on scan endpoints), not a failure. */
export const isForbidden = (state: LoadState<unknown>): boolean =>
  state.kind === "error" && state.error instanceof ApiError && state.error.status === 403;

/** What every filtered widget receives from the page. */
export interface WidgetQueryProps {
  query: DashboardQuery;
  range: ResolvedRange;
  /** Stable string of `query` (the useResource key prefix). */
  queryKey: string;
}
