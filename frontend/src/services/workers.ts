/**
 * Background worker status (operational readiness). System-level: any
 * signed-in user may read the summary; `workers` is filled for admins only.
 * Shapes mirror backend/app/schemas/worker.py.
 */
import { request } from "./api.ts";

export type WorkerOverall = "operational" | "stale" | "unavailable";
export type WorkerState = "starting" | "healthy" | "shutting_down" | "stopped" | "stale";

export interface WorkerSummary {
  worker_id: string;
  state: WorkerState;
  started_at: string;
  last_heartbeat_at: string;
  stopped_at: string | null;
  current_job_id: string | null;
  jobs_processed: number;
}

export interface WorkerStatus {
  status: WorkerOverall;
  any_healthy: boolean;
  healthy_workers: number;
  starting_workers: number;
  shutting_down_workers: number;
  stale_workers: number;
  any_stale: boolean;
  last_heartbeat_at: string | null;
  stale_after_seconds: number;
  checked_at: string;
  message: string;
  workers: WorkerSummary[] | null;
}

export const getWorkerStatus = (signal?: AbortSignal) => request<WorkerStatus>("/api/v1/workers/status", { signal });
