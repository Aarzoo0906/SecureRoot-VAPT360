import { useMemo } from "react";
import { useProject } from "./useProject";
import { useResource } from "./useResource";
import { MAX_ASSET_PAGE, listProjectAssets } from "../services/assets";
import { listProjectScanJobs } from "../services/scanJobs";
import type { ScanRecord } from "../types";
import { formatDateTime } from "../utils/findings";
import { jobStatusLabel, moduleLabel } from "../utils/scans";

export interface RecentScanJobs {
  /** null when no project is selected (the dashboard keeps its labelled demo rows then). */
  state: "no-project" | "loading" | "ready" | "error";
  errorMessage?: string;
  projectName: string | null;
  rows: ScanRecord[];
}

/**
 * Real scan jobs of the selected project for the dashboard card (latest 6,
 * `GET /projects/{id}/scan-jobs`). Findings per job are not in the job
 * response, so that column stays empty rather than fabricated.
 */
export function useRecentScanJobs(limit = 6): RecentScanJobs {
  const { projectId, project } = useProject();
  const jobs = useResource(`dashboard-jobs:${projectId ?? ""}`, (signal) => listProjectScanJobs(projectId ?? "", { limit }, signal), { enabled: projectId !== null });
  const assets = useResource(`assets:${projectId ?? ""}`, (signal) => listProjectAssets(projectId ?? "", { limit: MAX_ASSET_PAGE }, signal), { enabled: projectId !== null });
  const assetById = useMemo(() => new Map((assets.data ?? []).map((a) => [a.id, a])), [assets.data]);
  return useMemo<RecentScanJobs>(() => {
    if (!projectId) return { state: "no-project", projectName: null, rows: [] };
    if (jobs.state.kind === "error") return { state: "error", errorMessage: jobs.state.message, projectName: project?.name ?? null, rows: [] };
    if (jobs.state.kind !== "ready") return { state: "loading", projectName: project?.name ?? null, rows: [] };
    return {
      state: "ready", projectName: project?.name ?? null,
      rows: jobs.state.data.slice(0, limit).map((j) => ({
        id: j.id, project: project?.name ?? "", asset: assetById.get(j.asset_id)?.target ?? j.asset_id,
        assessmentType: moduleLabel[j.module], startedAt: formatDateTime(j.started_at ?? j.queued_at ?? j.created_at),
        status: jobStatusLabel[j.status], findings: null,
      })),
    };
  }, [projectId, project?.name, jobs.state, assetById, limit]);
}
