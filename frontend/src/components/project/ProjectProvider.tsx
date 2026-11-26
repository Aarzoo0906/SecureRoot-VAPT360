/**
 * Holds the selected project for the session. See hooks/useProject.ts for
 * the contract. The id is mirrored to localStorage (not sensitive: it is a
 * UUID the user already has access to) so a reload keeps the context.
 *
 * Nothing here creates, lists or guesses projects: the only request is
 * `GET /projects/{id}` for an id the user previously chose, and it runs only
 * while signed in. Selection UI lives in ProjectSwitcher.
 */
import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { useAuth } from "../../hooks/useAuth";
import { ProjectContext, type ProjectContextValue, type ProjectState } from "../../hooks/useProject";
import { errorMessage } from "../../hooks/useResource";
import { ApiError } from "../../services/api";
import { canViewClients } from "../../services/auth";
import { getProject, type Project } from "../../services/clients";

const STORAGE_KEY = "vapt360.project_id";
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const readStored = (): string | null => {
  try {
    const value = window.localStorage.getItem(STORAGE_KEY);
    return value && UUID.test(value) ? value : null;
  } catch {
    return null;
  }
};

const writeStored = (value: string | null) => {
  try {
    if (value) window.localStorage.setItem(STORAGE_KEY, value);
    else window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    /* storage unavailable: memory only */
  }
};

export function ProjectProvider({ children }: { children: ReactNode }) {
  const { status, user } = useAuth();
  const [projectId, setProjectId] = useState<string | null>(readStored);
  const [loaded, setLoaded] = useState<{ id: string; project: Project | null; error: string | null } | null>(null);
  const [attempt, setAttempt] = useState(0);
  const signedIn = status === "signed-in";
  // Every tenant role may list clients/projects; viewers get only the projects they are members of.
  const canBrowse = canViewClients(user);

  useEffect(() => {
    if (!signedIn || !projectId) return;
    const controller = new AbortController();
    const id = projectId;
    getProject(id, controller.signal)
      .then((project) => {
        if (!controller.signal.aborted) setLoaded({ id, project, error: null });
      })
      .catch((error: unknown) => {
        if (controller.signal.aborted) return;
        if (error instanceof ApiError && (error.status === 404 || error.status === 403)) {
          // Gone, or not ours any more: forget it instead of showing a ghost.
          writeStored(null);
          setProjectId(null);
          setLoaded(null);
          return;
        }
        setLoaded({ id, project: null, error: errorMessage(error) });
      });
    return () => controller.abort();
  }, [signedIn, projectId, attempt]);

  const select = useCallback((next: string | null) => {
    writeStored(next);
    setProjectId(next);
  }, []);
  const refresh = useCallback(() => setAttempt((n) => n + 1), []);

  const value = useMemo<ProjectContextValue>(() => {
    let state: ProjectState = "none";
    let project: Project | null = null;
    let error: string | null = null;
    if (projectId) {
      if (loaded?.id === projectId) {
        project = loaded.project;
        error = loaded.error;
        state = error ? "error" : "ready";
      } else state = "loading";
    }
    return { projectId, project, state, errorMessage: error, select, refresh, canBrowse };
  }, [projectId, loaded, select, refresh, canBrowse]);

  return <ProjectContext.Provider value={value}>{children}</ProjectContext.Provider>;
}
