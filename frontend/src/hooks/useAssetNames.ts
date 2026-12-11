import { listProjectAssets } from "../services/assets";
import { useResource } from "./useResource";

// GET /projects/{id}/assets accepts limit 1..200 (backend/app/api/routes/assets.py);
// a larger value is refused with 422 (found by the real integration test, checkpoint 4B).
export const ASSET_PAGE_MAX = 200;

/** asset id -> name for one project's assets (labels only; SBOM pages). */
export function useAssetNames(projectId: string | null): Map<string, string> {
  const assets = useResource(`asset-names:${projectId ?? ""}`, (signal) => listProjectAssets(projectId ?? "", { limit: ASSET_PAGE_MAX }, signal),
                             { enabled: projectId !== null });
  return new Map((assets.data ?? []).map((a) => [a.id, a.name]));
}
