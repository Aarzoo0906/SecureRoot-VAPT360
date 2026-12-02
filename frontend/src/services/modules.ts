/**
 * Optional feature module discovery (Phase 1, checkpoint 1). Source of truth:
 * backend/app/modules/discovery.py.
 *
 *   GET /api/v1/modules   any signed-in user → { modules: [{ key, name, description, version }] }
 *
 * The endpoint exists only while at least one module is enabled on the
 * server; a 404 therefore means "no optional modules" and is not an error.
 */
import { ApiError, request } from "./api.ts";
import { parseModuleList, type ModuleInfo } from "../utils/modules.ts";

export async function listEnabledModules(signal?: AbortSignal): Promise<ModuleInfo[]> {
  try {
    return parseModuleList(await request<unknown>("/api/v1/modules", { signal }));
  } catch (error) {
    if (error instanceof ApiError && error.status === 404) return [];
    throw error;
  }
}
