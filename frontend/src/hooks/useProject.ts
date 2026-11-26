import { createContext, useContext } from "react";
import type { Project } from "../services/clients";

/**
 * Current project selection, shared by every project-scoped screen.
 *
 * - `projectId` is what the user chose (persisted per browser).
 * - `project` is that project's record once `GET /projects/{id}` confirmed
 *   it still exists and the user may see it; until then `state` is
 *   "loading". A 404/403 clears the selection rather than keeping a ghost.
 * - `null` selection means "all projects" for screens that support it
 *   (findings list, summary) and "pick a project first" for screens that
 *   need one (assets, authorizations, scan jobs).
 */
export type ProjectState = "none" | "loading" | "ready" | "error";

export interface ProjectContextValue {
  projectId: string | null;
  project: Project | null;
  state: ProjectState;
  errorMessage: string | null;
  /** Choose a project (or null for all). Persists the choice. */
  select: (projectId: string | null) => void;
  /** Re-read the current project (after an edit elsewhere). */
  refresh: () => void;
  /** Whether this user's role may list clients/projects (admin, analyst, viewer: membership-scoped). */
  canBrowse: boolean;
}

export const ProjectContext = createContext<ProjectContextValue | null>(null);

export function useProject(): ProjectContextValue {
  const value = useContext(ProjectContext);
  if (!value) throw new Error("useProject must be used inside <ProjectProvider>");
  return value;
}
