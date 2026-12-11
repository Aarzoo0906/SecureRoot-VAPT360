/** AI assistant availability for the current user (2026-12-11); see components/ai/AiPanels.tsx. */
import { getAiStatus } from "../services/ai";
import { canUseAi } from "../utils/ai";
import { useAuth } from "./useAuth";
import { useModules } from "./useModules";
import { useResource } from "./useResource";

/** Module on? May this role use it? Is the server configured? (status is fetched once and cached). */
export function useAiAssistant() {
  const enabled = useModules().enabled.has("ai-assistant");
  const { user } = useAuth();
  const status = useResource(enabled ? "ai-status" : "ai-status:off",
    (signal) => (enabled ? getAiStatus(signal) : Promise.resolve(null)));
  const data = status.state.kind === "ready" ? status.state.data : null;
  return {
    enabled,
    canUse: canUseAi(user?.role),
    configured: data ? data.configured : null,
    reason: data?.reason ?? null,
  };
}
