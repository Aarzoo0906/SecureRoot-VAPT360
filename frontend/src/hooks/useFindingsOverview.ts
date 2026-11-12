import { useEffect, useState } from "react";
import { ApiError } from "../services/api";
import { getSummary, listFindings, SEVERITIES, type FindingSummaryCounts, type FindingSummaryItem } from "../services/findings";
import type { FindingRecord, SeverityCount } from "../types";
import { scannerLabel, severityLabel, statusLabel } from "../utils/findings";

interface FindingsOverview {
  state: "loading" | "ready" | "error";
  errorMessage?: string;
  total: number;
  activeTotal: number;
  distribution: SeverityCount[];
  recent: FindingRecord[];
}

const EMPTY_DISTRIBUTION: SeverityCount[] = SEVERITIES.map((s) => ({ severity: severityLabel[s], count: 0 }));

const toRecord = (item: FindingSummaryItem): FindingRecord => ({
  id: item.id,
  title: item.title,
  asset: item.asset.target,
  severity: severityLabel[item.severity],
  module: scannerLabel[item.scanner] ?? item.scanner,
  status: statusLabel[item.status],
});

/** Dashboard counts and the most severe active findings, straight from the API. */
export function useFindingsOverview(): FindingsOverview {
  const [overview, setOverview] = useState<FindingsOverview>({
    state: "loading", total: 0, activeTotal: 0, distribution: EMPTY_DISTRIBUTION, recent: [],
  });

  useEffect(() => {
    const controller = new AbortController();
    Promise.all([
      getSummary(undefined, controller.signal),
      listFindings({ status: ["open", "confirmed", "in_progress"], sort: "severity", order: "asc", limit: 6 }, controller.signal),
    ])
      .then(([summary, page]: [FindingSummaryCounts, { items: FindingSummaryItem[] }]) => {
        const active = summary.active_by_severity;
        setOverview({
          state: "ready",
          total: summary.total,
          activeTotal: Object.values(active).reduce((a, b) => a + b, 0),
          distribution: SEVERITIES.map((s) => ({ severity: severityLabel[s], count: active[s] ?? 0 })),
          recent: page.items.map(toRecord),
        });
      })
      .catch((error: unknown) => {
        if (controller.signal.aborted) return;
        setOverview((current) => ({
          ...current, state: "error", errorMessage: error instanceof ApiError ? error.message : "Unexpected error",
        }));
      });
    return () => controller.abort();
  }, []);

  return overview;
}
